//! Multi-layer EROFS bootstrap merging and `nydus optimize` bootstrap rewriting.
//!
//! Merges per-layer EROFS full blobs (chunk-based or `z_erofs`) lazily in
//! lower..upper order without materialising an intermediate tree, applying OCI
//! whiteouts, overlayfs directory/ACL/setgid inheritance, and cross-layer large
//! chunk deduplication.

mod layer;
mod tree;
mod z_erofs;

#[cfg(test)]
mod tests;

pub use layer::WhiteoutSpec;

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use nydus_core::build::bootstrap::{place_z_device_slots, BootstrapBuilder, ZRelocation};
use nydus_core::build::inode::{
    choose_epoch, flatten_tree, packed_inode, set_root_prefetch_blobs_xattr,
};
use nydus_core::{BlobId, ErofsReader};
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataChunkGroupDigest};
use nydus_format::erofs::{ErofsChunkAddr, ErofsDeviceSlot, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE};

use self::layer::MergeLayer;
use self::tree::MergedNode;
use crate::build::ChunkDedupStats;

/// Returns freed glibc heap pages to the OS after consuming the merge tree,
/// preventing arena fragmentation from stacking with render buffers.
fn release_freed_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Deduplicates large single-chunk groups across merged layers, lowest first.
#[derive(Default)]
struct ChunkDeduplicator {
    /// Lowest copy's chunk address keyed by chunk-group digest.
    lowest_by_digest: HashMap<[u8; BlobMetadataChunkGroupDigest::SIZE], ErofsChunkAddr>,

    /// Count and uncompressed size of chunks pointed at a lower layer's copy.
    stats: ChunkDedupStats,
}

impl ChunkDeduplicator {
    /// Returns the layer's large chunks that repeat a lower layer's copy,
    /// keyed by local block address, and records this layer's chunks for upper
    /// layers.
    fn deduplicate(
        &mut self,
        metadata: &BlobMetadata,
        device_id: u16,
    ) -> HashMap<u64, ErofsChunkAddr> {
        let chunk_group_min_size = metadata.bytes_per_chunk_group_index();
        let mut deduplicated_chunks = HashMap::new();

        for (index, group) in metadata.chunk_groups().enumerate() {
            let Some(digest) = metadata.chunk_group_digest(index) else {
                continue;
            };
            if group.chunk_count() != 1 {
                continue;
            }

            let blkaddr = group.logical_block_offset();
            let lowest = *self
                .lowest_by_digest
                .entry(digest.get())
                .or_insert(ErofsChunkAddr { blkaddr, device_id });

            if lowest.device_id != device_id && group.uncompressed_size() >= chunk_group_min_size {
                deduplicated_chunks.insert(blkaddr, lowest);
                self.stats.chunk_count += 1;
                self.stats.uncompressed_size += u64::from(group.uncompressed_size());
            }
        }

        deduplicated_chunks
    }
}

/// Merges the layer blobs in `sources`, lowest first, and streams the
/// flattened bootstrap into `writer`, returning cross-layer chunk dedup stats.
pub fn merge_image(
    sources: &[PathBuf],
    whiteout_spec: WhiteoutSpec,
    writer: &mut impl Write,
) -> Result<ChunkDedupStats> {
    if sources.is_empty() {
        return Err(Error::InvalidParameter(
            "merge requires at least one source".to_string(),
        ));
    }

    let first = ErofsReader::open_metadata_only(&sources[0])
        .with_context(|| format!("failed to load layer: {}", sources[0].display()))?;
    let is_z = first.z_compr_cfgs()?.is_some();

    let mut readers = Vec::with_capacity(sources.len());
    readers.push(first);
    for source in &sources[1..] {
        let reader = ErofsReader::open_metadata_only(source)
            .with_context(|| format!("failed to load layer: {}", source.display()))?;

        if reader.z_compr_cfgs()?.is_some() != is_z {
            return Err(Error::Unsupported(format!(
                "cannot merge mixed chunk-based and z_erofs layers: {} and {} have different data layouts",
                sources[0].display(),
                source.display()
            )));
        }

        readers.push(reader);
    }

    if is_z {
        z_erofs::merge_z_image(sources, readers, whiteout_spec, writer)?;
        return Ok(ChunkDedupStats::default());
    }

    let mut device_slots = Vec::new();
    let mut blob_indexes = HashMap::new();
    let mut layers = Vec::with_capacity(sources.len());
    let mut deduplicator = ChunkDeduplicator::default();

    for (layer_id, (source, reader)) in sources.iter().zip(readers).enumerate() {
        let source_blob_id = parse_source_blob_id(source)
            .with_context(|| format!("invalid merge source: {}", source.display()))?;
        let footer = validate_single_layer_blob_source(source, &reader)?;
        let is_empty_raw_device = footer.is_raw_device() && reader.blob_infos()?[0].blocks == 0;

        let (device_id_map, deduplicated_chunks) = if is_empty_raw_device {
            (HashMap::new(), HashMap::new())
        } else {
            let device_id_map = register_blobs(
                &reader,
                source_blob_id,
                &mut device_slots,
                &mut blob_indexes,
            )?;

            let deduplicated_chunks = match BlobMetadata::from_blob_path(source)
                .with_context(|| format!("failed to load blob meta: {}", source.display()))?
            {
                Some(metadata) => {
                    let &device_id = device_id_map
                        .values()
                        .next()
                        .expect("a chunk-based layer maps its single blob");
                    deduplicator.deduplicate(&metadata, device_id)
                }
                None => HashMap::new(),
            };

            (device_id_map, deduplicated_chunks)
        };

        layers.push(MergeLayer::new(
            layer_id as u32,
            reader,
            device_id_map,
            deduplicated_chunks,
            None,
        ));
    }

    let root = MergedNode::root(&layers, whiteout_spec);
    let mut inodes = flatten_tree(root, &mut ())?;
    drop(layers);
    release_freed_heap();

    let epoch = choose_epoch(&inodes);
    let blob_count = u16::try_from(device_slots.len())
        .map_err(|err| Error::Overflow(format!("device slot count exceeds u16: {err}")))?;
    let prefetch_blob_indexes: Vec<u16> = (1..=blob_count).collect();
    set_root_prefetch_blobs_xattr(&mut inodes[0], &prefetch_blob_indexes)?;

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .flattened()
        .write_to(writer)?;
    Ok(deduplicator.stats)
}

/// Rewrites an existing merged bootstrap for `nydus optimize`: appends an
/// ondemand device slot and puts its index first in the root prefetch xattr.
pub(crate) fn rewrite_bootstrap_with_ondemand_blob(
    parent_bootstrap: &Path,
    ondemand_blob_id: &[u8; EROFS_BLOB_ID_SIZE],
    ondemand_blocks: u64,
) -> Result<Vec<u8>> {
    let reader = ErofsReader::open_metadata_only(parent_bootstrap)
        .with_context(|| format!("failed to open bootstrap: {}", parent_bootstrap.display()))?;
    let blob_infos = reader.blob_infos()?.to_vec();

    if blob_infos.is_empty() {
        return Err(Error::InvalidImage(
            "parent bootstrap contains no blobs".to_string(),
        ));
    }

    if blob_infos
        .iter()
        .any(|info| info.blob_id == *ondemand_blob_id)
    {
        return Err(Error::InvalidImage(
            "parent bootstrap already contains the ondemand blob".to_string(),
        ));
    }

    let identity: HashMap<u16, u16> = blob_infos
        .iter()
        .map(|info| (info.blob_index, info.blob_index))
        .collect();
    let z_cfgs = reader.z_compr_cfgs()?;
    let layers = [MergeLayer::new(
        0,
        reader,
        identity,
        HashMap::new(),
        z_cfgs.map(|_| ZRelocation {
            old_mapped_blkaddr: 0,
            new_mapped_blkaddr: 0,
            packed_base: 0,
        }),
    )];

    let root = MergedNode::root_for_rewrite(&layers);
    let mut inodes = flatten_tree(root, &mut ()).with_context(|| {
        format!(
            "failed to load bootstrap inode tree: {}",
            parent_bootstrap.display()
        )
    })?;
    let [MergeLayer { reader, .. }] = layers;
    release_freed_heap();

    let mut device_slots: Vec<ErofsDeviceSlot> = blob_infos
        .iter()
        .map(|info| {
            let mut slot = ErofsDeviceSlot::with_blob_id(info.blocks, &info.blob_id)?;
            if z_cfgs.is_some() {
                slot.set_mapped_blkaddr(info.mapped_blkaddr)?;
            }
            Ok(slot)
        })
        .collect::<nydus_format::error::Result<_>>()?;

    let ondemand_blob_index = u16::try_from(device_slots.len() + 1).map_err(|err| {
        Error::Overflow(format!(
            "ondemand blob index exceeds u16 device table range: {err}"
        ))
    })?;
    device_slots.push(ErofsDeviceSlot::with_blob_id(
        ondemand_blocks,
        ondemand_blob_id,
    )?);

    let mut prefetch_indexes = vec![ondemand_blob_index];
    let existing = reader.read_prefetch_order();
    if existing.is_empty() {
        prefetch_indexes.extend(blob_infos.iter().map(|info| info.blob_index));
    } else {
        prefetch_indexes.extend(existing);
    }
    set_root_prefetch_blobs_xattr(&mut inodes[0], &prefetch_indexes)?;

    let epoch = choose_epoch(&inodes);
    if let Some(cfgs) = z_cfgs {
        let packed_index = if let Some(nid) = reader.superblock().packed_nid() {
            let packed = reader.inode(nid)?;
            inodes.push(packed_inode(
                &inodes,
                reader.read_z_inode_tail(nid, &packed)?.to_vec(),
                packed.i_u(),
                packed.size(),
                epoch,
            ));
            Some(inodes.len() - 1)
        } else {
            None
        };

        let end_blocks = blob_infos.iter().try_fold(0u64, |end, info| {
            info.mapped_blkaddr
                .checked_add(info.blocks)
                .map(|next| end.max(next))
                .ok_or_else(|| Error::Overflow("z device range overflow".to_string()))
        })?;
        let end_bytes = end_blocks
            .checked_mul(EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| Error::Overflow("z device byte range overflow".to_string()))?;

        place_z_device_slots(&mut device_slots[blob_infos.len()..], end_bytes)?;

        return z_erofs::build_z_bootstrap(
            &mut inodes,
            epoch,
            &mut device_slots,
            cfgs,
            packed_index,
        );
    }

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .flattened()
        .build()
}

fn register_blobs(
    reader: &ErofsReader,
    source_blob_id: [u8; EROFS_BLOB_ID_SIZE],
    device_slots: &mut Vec<ErofsDeviceSlot>,
    blob_indexes: &mut HashMap<[u8; EROFS_BLOB_ID_SIZE], u16>,
) -> Result<HashMap<u16, u16>> {
    let infos = reader.blob_infos()?;
    let [info] = infos else {
        return Err(if infos.is_empty() {
            Error::InvalidImage("merge source does not contain an external blob".to_string())
        } else {
            Error::Unsupported(
                "merge source currently supports exactly one external blob".to_string(),
            )
        });
    };

    // Store the full-blob digest (the merge source file name) rather than the
    // embedded data digest so registry backends address the blob consistently.
    let global_blob_index = if let Some(&existing) = blob_indexes.get(&source_blob_id) {
        existing
    } else {
        let next = u16::try_from(device_slots.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| Error::Overflow("merge device count exceeds u16".to_string()))?;
        device_slots.push(ErofsDeviceSlot::with_blob_id(info.blocks, &source_blob_id)?);
        blob_indexes.insert(source_blob_id, next);
        next
    };

    let mut device_id_map = HashMap::with_capacity(1);
    device_id_map.insert(info.blob_index, global_blob_index);
    Ok(device_id_map)
}

fn parse_source_blob_id(path: &Path) -> Result<[u8; EROFS_BLOB_ID_SIZE]> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            Error::InvalidParameter(
                "merge source file name must be valid UTF-8 sha256 hex".to_string(),
            )
        })?;
    file_name
        .parse::<BlobId>()
        .map(BlobId::into_bytes)
        .context("merge source file name must be a sha256 hex string")
}

fn validate_single_layer_blob_source(path: &Path, reader: &ErofsReader) -> Result<BlobFooter> {
    let footer = BlobFooter::from_blob_path(path)
        .with_context(|| format!("merge source must be a full blob file: {}", path.display()))?;
    if reader.blob_infos()?.len() != 1 {
        return Err(Error::InvalidImage(
            "merge source must contain exactly one external blob".to_string(),
        ));
    }
    Ok(footer)
}
