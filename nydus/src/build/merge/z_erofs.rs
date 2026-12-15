//! Multi-device `z_erofs` merging, packed-inode concatenation, and bootstrap
//! finalization shared between [`super::merge_image`] and
//! [`super::rewrite_bootstrap_with_ondemand_blob`].

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use nydus_core::build::bootstrap::{
    fit_z_devices_past_bootstrap, place_z_device_slots, BootstrapBuilder, ZRelocation,
    FLATTENED_BLOB_ALIGNMENT,
};
use nydus_core::build::inode::{choose_epoch, flatten_tree, packed_inode, InodeInfo};
use nydus_core::ErofsReader;
use nydus_error::{Context, Error, Result};
use nydus_format::blob::BlobFooter;
use nydus_format::erofs::{
    ErofsDeviceSlot, ZErofsComprCfgs, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE, Z_EROFS_MAP_HEADER_SIZE,
};

use super::layer::{MergeLayer, WhiteoutSpec};
use super::tree::MergedNode;
use super::{parse_source_blob_id, release_freed_heap};

/// Byte offset of `h_algorithmtype` inside `z_erofs_map_header`.
const Z_EROFS_MAP_HEADER_ALGO_OFFSET: usize = 6;

/// Byte offset of the first lcluster index in a `z_erofs` inode tail
/// (8-byte `z_erofs_map_header` + 8-byte header alignment).
const Z_EROFS_LCLUSTER_INDEX_OFFSET: usize = Z_EROFS_MAP_HEADER_SIZE + 8;

/// Slice of a concatenated packed inode owned by one deduplicated device slot.
#[derive(Clone, Copy)]
struct PackedSlice {
    base: u64,
    size: u64,
}

/// Concatenated `z_erofs` packed inode accumulated across merged layers.
#[derive(Default)]
struct PackedInodeConcat {
    tail: Vec<u8>,
    size: u64,
    blocks: u64,
    by_slot: HashMap<usize, PackedSlice>,
}

impl PackedInodeConcat {
    /// Appends a layer's packed inode onto the concatenated stream (or verifies
    /// size consistency if `slot_idx` was already concatenated from an identical
    /// earlier layer), returning the fragment base offset for this layer.
    fn append_or_verify_slot(
        &mut self,
        slot_idx: usize,
        old_mapped_blkaddr: u64,
        new_mapped_blkaddr: u64,
        blob_id: &[u8; EROFS_BLOB_ID_SIZE],
        reader: &ErofsReader,
        source: &Path,
    ) -> Result<u64> {
        if let Some(&reused) = self.by_slot.get(&slot_idx) {
            if let Some(packed_nid) = reader.superblock().packed_nid() {
                let packed = reader
                    .inode(packed_nid)
                    .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
                if packed.size() != reused.size {
                    return Err(Error::InvalidImage(format!(
                        "duplicate z_erofs blob {} has conflicting packed inode sizes ({} vs {})",
                        hex::encode(blob_id),
                        reused.size,
                        packed.size()
                    )));
                }
            }
            return Ok(reused.base);
        }

        let base = self.size;
        let Some(packed_nid) = reader.superblock().packed_nid() else {
            return Ok(base);
        };

        let packed = reader
            .inode(packed_nid)
            .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
        if packed.size() % EROFS_BLOCK_SIZE as u64 != 0 {
            return Err(Error::InvalidImage(format!(
                "packed inode of {} is not block padded; rebuild the layer",
                source.display()
            )));
        }

        let relocation = ZRelocation {
            old_mapped_blkaddr,
            new_mapped_blkaddr,
            packed_base: base,
        };
        let tail = relocation.relocate_tail(
            reader.read_z_inode_tail(packed_nid, &packed)?,
            packed.size(),
        )?;

        if self.tail.is_empty() {
            self.tail.extend_from_slice(&tail);
        } else {
            self.tail
                .extend_from_slice(&tail[Z_EROFS_LCLUSTER_INDEX_OFFSET..]);
        }

        self.size += packed.size();
        self.blocks += u64::from(packed.i_u());
        self.by_slot.insert(
            slot_idx,
            PackedSlice {
                base,
                size: packed.size(),
            },
        );

        Ok(base)
    }

    /// Appends the concatenated packed inode to `inodes` when non-empty and
    /// returns its inode index.
    fn finish_into_inodes(self, inodes: &mut Vec<InodeInfo>, epoch: u64) -> Result<Option<usize>> {
        if self.size == 0 {
            return Ok(None);
        }
        let packed_blocks = u32::try_from(self.blocks).map_err(|_| {
            Error::Overflow("merged packed inode block count exceeds u32".to_string())
        })?;
        inodes.push(packed_inode(
            inodes,
            self.tail,
            packed_blocks,
            self.size,
            epoch,
        ));
        Ok(Some(inodes.len() - 1))
    }
}

/// Validates all `z_erofs` source layers, skips empty layers, deduplicates
/// identical layer blobs, and places provisional device slots.
fn collect_z_device_slots(
    sources: &[PathBuf],
    readers: &[ErofsReader],
) -> Result<(Vec<ErofsDeviceSlot>, Vec<Option<usize>>, ZErofsComprCfgs)> {
    let mut device_slots: Vec<ErofsDeviceSlot> = Vec::new();
    let mut blob_to_slot: HashMap<[u8; EROFS_BLOB_ID_SIZE], usize> = HashMap::new();
    let mut layer_slots: Vec<Option<usize>> = Vec::with_capacity(sources.len());
    let mut z_cfgs = ZErofsComprCfgs::default();
    let mut packed_algorithms: Option<(u8, &Path)> = None;

    for (source, reader) in sources.iter().zip(readers) {
        let cfgs = reader.z_compr_cfgs()?.ok_or_else(|| {
            Error::InvalidImage(format!(
                "merge source is not a z_erofs layer: {}",
                source.display()
            ))
        })?;
        z_cfgs = z_cfgs.union(cfgs);

        if let Some(packed_nid) = reader.superblock().packed_nid() {
            let packed = reader
                .inode(packed_nid)
                .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
            let tail = reader.read_z_inode_tail(packed_nid, &packed)?;
            let algorithms = *tail.get(Z_EROFS_MAP_HEADER_ALGO_OFFSET).ok_or_else(|| {
                Error::InvalidImage(format!(
                    "packed inode of {} has no compression algorithm header",
                    source.display()
                ))
            })?;
            if let Some((expected, first_source)) = packed_algorithms {
                if algorithms != expected {
                    return Err(Error::Unsupported(format!(
                        "cannot merge z_erofs layers with different packed inode compression algorithms: {} (0x{expected:02x}) and {} (0x{algorithms:02x})",
                        first_source.display(),
                        source.display()
                    )));
                }
            } else {
                packed_algorithms = Some((algorithms, source));
            }
        }

        let [info] = reader.blob_infos()? else {
            return Err(Error::InvalidImage(format!(
                "z_erofs merge source must reference exactly one device: {}",
                source.display()
            )));
        };

        if info.blocks == 0 && reader.superblock().packed_nid().is_none() {
            layer_slots.push(None);
            continue;
        }

        // Full blobs carry their full-blob digest as the file name; standalone
        // bootstraps already carry that digest in their device slot.
        let blob_id = if BlobFooter::from_blob_path(source).is_ok() {
            parse_source_blob_id(source)
                .with_context(|| format!("invalid merge source: {}", source.display()))?
        } else {
            info.blob_id
        };

        if let Some(&existing_slot) = blob_to_slot.get(&blob_id) {
            if device_slots[existing_slot].blocks() != info.blocks {
                return Err(Error::InvalidImage(format!(
                    "duplicate z_erofs blob {} has conflicting block counts ({} vs {})",
                    hex::encode(blob_id),
                    device_slots[existing_slot].blocks(),
                    info.blocks
                )));
            }
            layer_slots.push(Some(existing_slot));
        } else {
            let slot_idx = device_slots.len();
            device_slots.push(ErofsDeviceSlot::with_blob_id(info.blocks, &blob_id)?);
            blob_to_slot.insert(blob_id, slot_idx);
            layer_slots.push(Some(slot_idx));
        }
    }

    place_z_device_slots(&mut device_slots, FLATTENED_BLOB_ALIGNMENT)?;
    Ok((device_slots, layer_slots, z_cfgs))
}

/// Merges `z_erofs` layers into one multi-device bootstrap, placing non-empty
/// deduplicated blobs back to back in mapped block space and concatenating
/// their packed inodes.
pub(super) fn merge_z_image(
    sources: &[PathBuf],
    readers: Vec<ErofsReader>,
    whiteout_spec: WhiteoutSpec,
    writer: &mut impl Write,
) -> Result<()> {
    let (mut device_slots, layer_slots, z_cfgs) = collect_z_device_slots(sources, &readers)?;
    let mut packed = PackedInodeConcat::default();
    let mut layers = Vec::with_capacity(sources.len());

    for ((layer_id, reader), slot_opt) in readers.into_iter().enumerate().zip(layer_slots) {
        let info = &reader.blob_infos()?[0];
        let (new_mapped_blkaddr, packed_base) = match slot_opt {
            None => (0, packed.size),
            Some(slot_idx) => {
                let mapped = device_slots[slot_idx].mapped_blkaddr();
                let base = packed.append_or_verify_slot(
                    slot_idx,
                    info.mapped_blkaddr,
                    mapped,
                    &info.blob_id,
                    &reader,
                    &sources[layer_id],
                )?;
                (mapped, base)
            }
        };
        let relocation = ZRelocation {
            old_mapped_blkaddr: info.mapped_blkaddr,
            new_mapped_blkaddr,
            packed_base,
        };

        layers.push(MergeLayer::new(
            layer_id as u32,
            reader,
            HashMap::new(),
            HashMap::new(),
            Some(relocation),
        ));
    }

    let root = MergedNode::root(&layers, whiteout_spec);
    let mut inodes = flatten_tree(root, &mut ())?;
    drop(layers);
    release_freed_heap();

    let epoch = choose_epoch(&inodes);
    let packed_index = packed.finish_into_inodes(&mut inodes, epoch)?;
    fit_z_devices_past_bootstrap(&mut inodes, epoch, &mut device_slots)?;

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .z_erofs(z_cfgs, packed_index)
        .write_to(writer)
        .context("failed to write merged bootstrap")?;

    Ok(())
}

/// Fits `device_slots` past the bootstrap and renders a `z_erofs` bootstrap.
pub(super) fn build_z_bootstrap(
    inodes: &mut [InodeInfo],
    epoch: u64,
    device_slots: &mut [ErofsDeviceSlot],
    z_cfgs: ZErofsComprCfgs,
    packed_index: Option<usize>,
) -> Result<Vec<u8>> {
    fit_z_devices_past_bootstrap(inodes, epoch, device_slots)?;
    BootstrapBuilder::new(inodes)
        .epoch(epoch)
        .device_slots(device_slots)
        .z_erofs(z_cfgs, packed_index)
        .build()
}
