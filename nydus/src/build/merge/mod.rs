//! Multi-layer EROFS bootstrap merging and `nydus optimize` bootstrap rewriting.
//!
//! Merges per-layer EROFS full blobs (chunk-based or `z_erofs`) lazily in
//! lower..upper order without materialising an intermediate tree, applying OCI
//! whiteouts, overlayfs directory/ACL/setgid inheritance, and cross-layer large
//! chunk deduplication.

mod layer;
mod tree;
mod z_erofs;

pub use layer::WhiteoutSpec;

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use nydus_core::build::bootstrap::{
    fit_z_devices_past_bootstrap, place_z_device_slots, BootstrapBuilder, ZRelocation,
};
use nydus_core::build::inode::{
    choose_epoch, flatten_tree, packed_inode, set_root_prefetch_blobs_xattr,
};
use nydus_core::{BlobId, ErofsReader};
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataChunkGroupDigest};
use nydus_format::erofs::{
    ErofsChunkAddr, ErofsDeviceSlot, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE,
    EROFS_FEATURE_COMPAT_ISHARE_XATTRS,
};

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

/// Deduplicated EROFS device table accumulated across merged chunk-based layers.
#[derive(Default)]
struct DeviceTable {
    slots: Vec<ErofsDeviceSlot>,
    indexes: HashMap<[u8; EROFS_BLOB_ID_SIZE], u16>,
}

impl DeviceTable {
    /// Registers the single external blob of `reader` under its full-blob
    /// `source_blob_id` and returns the local-to-global device-index map.
    fn register(
        &mut self,
        reader: &ErofsReader,
        source_blob_id: [u8; EROFS_BLOB_ID_SIZE],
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
        let global_blob_index = if let Some(&existing) = self.indexes.get(&source_blob_id) {
            existing
        } else {
            let next = u16::try_from(self.slots.len())
                .ok()
                .and_then(|count| count.checked_add(1))
                .ok_or_else(|| Error::Overflow("merge device count exceeds u16".to_string()))?;
            self.slots
                .push(ErofsDeviceSlot::with_blob_id(info.blocks, &source_blob_id)?);
            self.indexes.insert(source_blob_id, next);
            next
        };

        let mut device_id_map = HashMap::with_capacity(1);
        device_id_map.insert(info.blob_index, global_blob_index);
        Ok(device_id_map)
    }

    fn slots(&self) -> &[ErofsDeviceSlot] {
        &self.slots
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

    let ishare_prefix = merged_ishare_prefix(&readers)?;

    if is_z {
        z_erofs::merge_z_image(sources, readers, whiteout_spec, ishare_prefix, writer)?;
        return Ok(ChunkDedupStats::default());
    }

    let mut device_table = DeviceTable::default();
    let mut layers = Vec::with_capacity(sources.len());
    let mut deduplicator = ChunkDeduplicator::default();

    for (layer_id, (source, reader)) in sources.iter().zip(readers).enumerate() {
        let source_blob_id = BlobId::from_file_name(source)
            .with_context(|| format!("invalid merge source: {}", source.display()))?
            .into_bytes();
        let footer = BlobFooter::from_blob_path(source).with_context(|| {
            format!(
                "merge source must be a full blob file: {}",
                source.display()
            )
        })?;
        let [blob_info] = reader.blob_infos()? else {
            return Err(Error::InvalidImage(
                "merge source must contain exactly one external blob".to_string(),
            ));
        };
        let is_empty_raw_device = footer.is_raw_device() && blob_info.blocks == 0;

        let (device_id_map, deduplicated_chunks) = if is_empty_raw_device {
            (HashMap::new(), HashMap::new())
        } else {
            let device_id_map = device_table.register(&reader, source_blob_id)?;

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
    let blob_count = u16::try_from(device_table.slots().len())
        .map_err(|err| Error::Overflow(format!("device slot count exceeds u16: {err}")))?;
    let prefetch_blob_indexes: Vec<u16> = (1..=blob_count).collect();
    set_root_prefetch_blobs_xattr(&mut inodes[0], &prefetch_blob_indexes)?;

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(device_table.slots())
        .flattened()
        .ishare_prefix(ishare_prefix)
        .write_to(writer)?;
    Ok(deduplicator.stats)
}

/// Whether the merged image keeps the ishare fingerprint prefix table. Every
/// layer must agree: the merged bootstrap carries a single prefix table for the
/// xattrs copied from all of them, so a fingerprint layer merged with a plain
/// one cannot be described by one superblock.
fn merged_ishare_prefix(readers: &[ErofsReader]) -> Result<bool> {
    let mut merged: Option<bool> = None;
    for reader in readers {
        let declared =
            reader.superblock().feature_compat() & EROFS_FEATURE_COMPAT_ISHARE_XATTRS != 0;
        match merged {
            Some(previous) if previous != declared => {
                return Err(Error::Unsupported(
                    "cannot merge layers that disagree on the ishare fingerprint prefix: build them all with --fingerprint, or none".to_string(),
                ));
            }
            _ => merged = Some(declared),
        }
    }

    Ok(merged.unwrap_or(false))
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
    // The rewrite copies the parent's xattrs verbatim, so its ishare prefix
    // table must be re-declared in the new superblock.
    let ishare_prefix =
        reader.superblock().feature_compat() & EROFS_FEATURE_COMPAT_ISHARE_XATTRS != 0;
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
        fit_z_devices_past_bootstrap(&mut inodes, epoch, &mut device_slots, ishare_prefix)?;

        return BootstrapBuilder::new(&mut inodes)
            .epoch(epoch)
            .device_slots(&device_slots)
            .z_erofs(cfgs, packed_index)
            .ishare_prefix(ishare_prefix)
            .build();
    }

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .flattened()
        .ishare_prefix(ishare_prefix)
        .build()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    use nydus_core::build::inode::{
        build_tree, resolve_chunk_addrs, ChildRef, InodeData, InodeInfo,
    };
    use nydus_format::blob::{
        BlobMetadataChunkGroup, BlobMetadataChunkLength, BlobMetadataCompressor,
        BlobMetadataDigester,
    };
    use nydus_format::erofs::{
        ErofsInodeExtended, XattrEntry, ZErofsCompressor, EROFS_FT_DIR, EROFS_FT_REG_FILE,
        EROFS_FT_SYMLINK, EROFS_INODE_COMPACT_SIZE, EROFS_INODE_FLAT_INLINE,
        EROFS_INODE_FLAT_PLAIN, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
        EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    };
    use nydus_test_utils::blob::FullBlob;

    use super::*;
    use crate::build::{build_image, BuildImageOptions, NativeLayout};

    fn set_mtime(path: &Path, secs: i64, nanoseconds: i64) {
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: nanoseconds,
            },
        ];
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }

    fn lookup_path(reader: &ErofsReader, components: &[&[u8]]) -> Option<u64> {
        let mut nid = reader.superblock().root_nid();
        for comp in components {
            let inode = reader.inode(nid).unwrap();
            nid = reader.lookup_dir_entry(nid, &inode, comp).unwrap()?;
        }
        Some(nid)
    }

    #[test]
    fn build_merge_and_optimize_choose_epoch_from_visible_compact_candidates() {
        for algorithm in [None, Some(ZErofsCompressor::Lz4)] {
            let directory = tempfile::tempdir().unwrap();
            let lower = directory.path().join("lower");
            let upper = directory.path().join("upper");
            fs::create_dir(&lower).unwrap();
            fs::create_dir(&upper).unwrap();

            let lower_times = [
                ("a", 100, 0, 1),
                ("b", 100, 0, 1),
                ("c", 100, 0, 1),
                ("d", 200, 0, 1),
                ("e", 200, 0, 1),
                ("outlier", 0, 0, 1),
                ("precise", 100, 123_456_789, 1),
                ("linked", 1000, 0, 2),
                ("survivor", 300, 0, 1),
            ];
            let upper_times = [("a", 300, 0, 1), ("b", 300, 0, 1), ("c", 300, 0, 1)];

            let verify = |path: &Path, expected: &BTreeMap<&str, (u64, u32, u32, u32, u32)>| {
                let mut counts = BTreeMap::<u64, usize>::new();
                for &(seconds, nanoseconds, nlink, uid, gid) in expected.values() {
                    if nanoseconds == 0 && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64)
                    {
                        *counts.entry(seconds).or_default() += 1;
                    }
                }

                let epoch = counts
                    .into_iter()
                    .min_by_key(|&(seconds, count)| (std::cmp::Reverse(count), seconds))
                    .map_or(0, |(seconds, _)| seconds);
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                assert_eq!(reader.superblock().epoch(), epoch, "{}", path.display());

                if BlobFooter::from_blob_path(path).is_err() {
                    assert_eq!(
                        reader.superblock().blocks() * EROFS_BLOCK_SIZE as u64,
                        fs::metadata(path).unwrap().len(),
                        "{}",
                        path.display()
                    );
                }

                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(root.mtime(epoch), 0);
                assert_eq!(root.mtime_nsec(reader.superblock().fixed_nsec()), 0);

                let mut actual = BTreeMap::new();
                for entry in reader.read_dir(root_nid, &root).unwrap() {
                    if entry.is_dot() {
                        continue;
                    }

                    let inode = reader.inode(entry.nid).unwrap();
                    let name = String::from_utf8(entry.name).unwrap();
                    let &(seconds, nanoseconds, nlink, uid, gid) =
                        expected.get(name.as_str()).unwrap();

                    assert_eq!(inode.mtime(epoch), seconds);
                    assert_eq!(
                        inode.mtime_nsec(reader.superblock().fixed_nsec()),
                        nanoseconds
                    );
                    assert_eq!(inode.nlink(), nlink);
                    assert_eq!(inode.uid(), uid);
                    assert_eq!(inode.gid(), gid);
                    assert_eq!(
                        inode.header_size() == EROFS_INODE_COMPACT_SIZE,
                        seconds == epoch
                            && nanoseconds == 0
                            && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64),
                        "{name}"
                    );
                    actual.insert(name, (seconds, nanoseconds, nlink));
                }

                assert_eq!(actual.len(), expected.len());
            };

            let mut expected = BTreeMap::new();
            let mut sources = Vec::new();
            for (index, (source, times)) in [
                (&lower, lower_times.as_slice()),
                (&upper, upper_times.as_slice()),
            ]
            .into_iter()
            .enumerate()
            {
                let mut layer_expected = BTreeMap::new();
                for &(name, seconds, nanoseconds, nlink) in times {
                    let path = source.join(name);
                    fs::write(&path, b"contents").unwrap();
                    set_mtime(&path, seconds, nanoseconds);

                    let metadata = fs::metadata(&path).unwrap();
                    layer_expected.insert(
                        name,
                        (
                            seconds as u64,
                            nanoseconds as u32,
                            nlink,
                            metadata.uid(),
                            metadata.gid(),
                        ),
                    );
                }

                if index == 0 {
                    fs::hard_link(source.join("linked"), source.join("linked-alias")).unwrap();
                    layer_expected.insert("linked-alias", layer_expected["linked"]);
                }

                let blob = directory.path().join(format!("layer-{index}"));
                let mut options = BuildImageOptions::new(
                    source.to_path_buf(),
                    EROFS_BLOCK_SIZE,
                    BlobMetadataCompressor::None,
                    HashSet::new(),
                    true,
                )
                .unwrap();
                if let Some(algorithm) = algorithm {
                    options = options
                        .with_native(NativeLayout::Compressed(algorithm), 0)
                        .unwrap();
                }

                let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
                let standalone = directory.path().join(format!("standalone-{index}"));
                fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();

                verify(&blob, &layer_expected);
                verify(&standalone, &layer_expected);

                let source_blob = directory.path().join(hex::encode(image.full_blob_digest));
                fs::rename(blob, &source_blob).unwrap();
                sources.push(source_blob);
                expected.extend(layer_expected);
            }

            let merged = directory.path().join("merged");
            merge_image(
                &sources,
                WhiteoutSpec::Oci,
                &mut fs::File::create(&merged).unwrap(),
            )
            .unwrap();
            verify(&merged, &expected);

            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();
            verify(&optimized, &expected);
        }
    }

    #[test]
    fn merge_and_optimize_reselect_epoch_and_reencode_parent_inodes() {
        for (uid, gid) in [(0, 0), (u16::MAX as u32 + 1, 0), (0, u16::MAX as u32 + 1)] {
            let directory = tempfile::tempdir().unwrap();
            let target = vec![b'a'; 4040];
            let mut inodes = vec![InodeInfo {
                mode: 0o040755,
                uid,
                gid,
                size: 0,
                mtime: 0,
                mtime_nsec: 0,
                nlink: 2,
                ino: 1,
                nid: 0,
                meta_offset: 0,
                is_extended: true,
                data: InodeData::Directory(Box::default()),
                xattrs: Vec::new(),
            }];
            let mut children = Vec::new();
            for (name, seconds) in [
                ("early", 100),
                ("file-a", 300),
                ("file-b", 300),
                ("link", 300),
            ] {
                let is_symlink = name == "link";
                let size = if is_symlink { target.len() as u64 } else { 0 };
                let index = inodes.len();
                children.push(ChildRef {
                    name: name.as_bytes().to_vec(),
                    file_type: if is_symlink {
                        EROFS_FT_SYMLINK
                    } else {
                        EROFS_FT_REG_FILE
                    },
                    inode_index: index,
                });
                inodes.push(InodeInfo {
                    mode: if is_symlink { 0o120777 } else { 0o100644 },
                    uid,
                    gid,
                    size,
                    mtime: seconds,
                    mtime_nsec: 0,
                    nlink: 1,
                    ino: index as u32 + 1,
                    nid: 0,
                    meta_offset: 0,
                    is_extended: ErofsInodeExtended::is_needed(size, uid, gid, 1),
                    data: if is_symlink {
                        InodeData::Symlink {
                            target: target.clone(),
                            startblk: 0,
                        }
                    } else {
                        InodeData::RegularFile {
                            chunk_index_entries: Vec::new(),
                            chunk_size_bits: 12,
                        }
                    },
                    xattrs: Vec::new(),
                });
            }
            if let InodeData::Directory(dir) = &mut inodes[0].data {
                dir.children = children;
            }
            let slots = [ErofsDeviceSlot::with_blob_id(0, &[0x11; 32]).unwrap()];
            let parent = directory.path().join("parent");
            let parent_bytes = BootstrapBuilder::new(&mut inodes)
                .epoch(100)
                .device_slots(&slots)
                .build()
                .unwrap();
            fs::write(&parent, &parent_bytes).unwrap();
            let blob_writer = crate::build::plain_blob_writer(Vec::new(), EROFS_BLOCK_SIZE);
            let full_blob_id = FullBlob::new(&[])
                .with_bootstrap(&parent_bytes)
                .with_blob_metadata(&blob_writer.blob_metadata().unwrap())
                .save_in(directory.path());
            let source = directory.path().join(hex::encode(full_blob_id));
            let merged = directory.path().join("merged");
            merge_image(
                &[source],
                WhiteoutSpec::Oci,
                &mut fs::File::create(&merged).unwrap(),
            )
            .unwrap();
            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&parent, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();

            let eligible = !ErofsInodeExtended::is_needed(target.len() as u64, uid, gid, 1);
            let chosen_epoch = if eligible { 300 } else { 0 };
            for (path, epoch) in [
                (&parent, 100),
                (&merged, chosen_epoch),
                (&optimized, chosen_epoch),
            ] {
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                assert_eq!(reader.superblock().epoch(), epoch);
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(root.mtime(epoch), 0);
                let entries = reader.read_dir(root_nid, &root).unwrap();
                let entries: Vec<_> = entries.iter().filter(|entry| !entry.is_dot()).collect();
                assert_eq!(entries.len(), 4);
                for entry in entries {
                    let inode = reader.inode(entry.nid).unwrap();
                    let seconds = if entry.name == b"early" { 100 } else { 300 };
                    let compact = eligible && seconds == epoch;
                    assert_eq!(inode.header_size() == EROFS_INODE_COMPACT_SIZE, compact);
                    assert_eq!(inode.mtime(epoch), seconds);
                    assert_eq!(inode.mtime_nsec(reader.superblock().fixed_nsec()), 0);
                    assert_eq!((inode.uid(), inode.gid(), inode.nlink()), (uid, gid, 1));
                    if entry.name == b"link" {
                        assert_eq!(
                            inode.data_layout(),
                            if compact {
                                EROFS_INODE_FLAT_INLINE
                            } else {
                                EROFS_INODE_FLAT_PLAIN
                            }
                        );
                        assert_eq!(reader.read_symlink(entry.nid, &inode).unwrap(), target);
                    }
                }
            }
        }
    }

    #[test]
    fn no_xattr_marker_is_recomputed_after_merge_and_optimize() {
        for (operation, source_has_xattrs, expected_no_xattr) in [
            ("keep", true, false),
            ("without-xattrs", false, true),
            ("whiteout", true, true),
            ("replace", true, true),
            ("opaque", true, true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let lower = directory.path().join("lower");
            let upper = directory.path().join("upper");
            fs::create_dir_all(lower.join("nested")).unwrap();
            fs::create_dir_all(upper.join("nested")).unwrap();
            fs::write(lower.join("nested/entry"), vec![b'x'; 8193]).unwrap();

            if source_has_xattrs {
                xattr::set(lower.join("nested/entry"), "user.test", b"preserved value").unwrap();
                xattr::set(lower.join("nested/entry"), "user.empty", b"").unwrap();
            }

            let upper_entry = match operation {
                "whiteout" => "nested/.wh.entry",
                "replace" => "nested/entry",
                "opaque" => "nested/.wh..wh..opq",
                _ => "unrelated",
            };
            fs::write(upper.join(upper_entry), b"").unwrap();

            let mut sources = Vec::new();
            for (index, source) in [lower, upper].into_iter().enumerate() {
                let blob = directory.path().join(format!("layer-{index}"));
                let image = build_image(
                    &BuildImageOptions::new(
                        source,
                        EROFS_BLOCK_SIZE,
                        BlobMetadataCompressor::None,
                        HashSet::new(),
                        true,
                    )
                    .unwrap(),
                    fs::File::create(&blob).unwrap(),
                )
                .unwrap();

                let standalone = directory.path().join(format!("bootstrap-{index}"));
                fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();

                for path in [&blob, &standalone] {
                    let reader = ErofsReader::open_metadata_only(path).unwrap();
                    let root_nid = reader.superblock().root_nid();
                    let root = reader.inode(root_nid).unwrap();
                    assert_eq!(
                        reader
                            .read_xattrs(root_nid, &root)
                            .unwrap()
                            .iter()
                            .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                        index == 1 || !source_has_xattrs
                    );
                }

                let source = directory.path().join(hex::encode(image.full_blob_digest));
                fs::rename(blob, &source).unwrap();
                sources.push(source);
            }

            let merged = directory.path().join("merged");
            merge_image(
                &sources,
                WhiteoutSpec::Oci,
                &mut fs::File::create(&merged).unwrap(),
            )
            .unwrap();

            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();

            for path in [&merged, &optimized] {
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(
                    reader
                        .read_xattrs(root_nid, &root)
                        .unwrap()
                        .iter()
                        .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                    expected_no_xattr,
                    "{operation}: {}",
                    path.display()
                );

                let mut visible_xattrs = BTreeMap::new();
                let mut pending = vec![(Vec::new(), root_nid)];
                while let Some((relative_path, nid)) = pending.pop() {
                    let inode = reader.inode(nid).unwrap();
                    let mut xattrs: Vec<(Vec<u8>, Vec<u8>)> = reader
                        .read_xattrs(nid, &inode)
                        .unwrap()
                        .into_iter()
                        .filter(|entry| nid != root_nid || !entry.is_nydus())
                        .map(|entry| (entry.name(), entry.value))
                        .collect();

                    if !xattrs.is_empty() {
                        xattrs.sort();
                        visible_xattrs.insert(relative_path.clone(), xattrs);
                    }

                    if inode.file_type() == EROFS_FT_DIR {
                        for entry in reader.read_dir(nid, &inode).unwrap() {
                            if entry.is_dot() {
                                continue;
                            }

                            let mut child_path = relative_path.clone();
                            if !child_path.is_empty() {
                                child_path.push(b'/');
                            }
                            child_path.extend_from_slice(&entry.name);
                            pending.push((child_path, entry.nid));
                        }
                    }
                }

                let expected_xattrs = if expected_no_xattr {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(
                        b"nested/entry".to_vec(),
                        vec![
                            (b"user.empty".to_vec(), Vec::new()),
                            (b"user.test".to_vec(), b"preserved value".to_vec()),
                        ],
                    )])
                };

                assert_eq!(
                    visible_xattrs,
                    expected_xattrs,
                    "{operation}: {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn build_and_single_layer_merge_produce_identical_inodes() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir_all(source.join("dir1").join("subdir")).unwrap();
        fs::write(source.join("dir1").join("file_a"), b"hardlinked contents").unwrap();
        fs::write(source.join("file_b"), vec![b'x'; 5000]).unwrap();
        fs::write(source.join("empty"), b"").unwrap();
        fs::hard_link(source.join("dir1").join("file_a"), source.join("link_a")).unwrap();
        std::os::unix::fs::symlink("file_b", source.join("sym")).unwrap();
        let fifo = std::ffi::CString::new(source.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        fs::hard_link(source.join("fifo"), source.join("link_fifo")).unwrap();
        fs::hard_link(source.join("sym"), source.join("link_sym")).unwrap();
        for (i, rel) in [
            "dir1/subdir",
            "dir1/file_a",
            "dir1",
            "file_b",
            "empty",
            "sym",
            "fifo",
        ]
        .iter()
        .enumerate()
        {
            set_mtime(
                &source.join(rel),
                1_700_000_000 + i as i64,
                i as i64 * 123_456_789,
            );
        }

        let excludes = HashSet::new();
        let scratch_blob = dir.path().join("scratch.blob");
        let mut blob_writer = crate::build::plain_blob_writer(
            fs::File::create(&scratch_blob).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut built = build_tree(&source, &mut blob_writer, EROFS_BLOCK_SIZE, &excludes).unwrap();
        blob_writer.finish().unwrap();
        resolve_chunk_addrs(&mut built, &blob_writer).unwrap();

        let blob_path = dir.path().join("layer.blob");
        let image = build_image(
            &BuildImageOptions::new(
                source.clone(),
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                excludes.clone(),
                false,
            )
            .unwrap()
            .with_chunk_group_min_size(EROFS_BLOCK_SIZE)
            .unwrap(),
            fs::File::create(&blob_path).unwrap(),
        )
        .unwrap();
        let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
        fs::rename(&blob_path, &merge_source).unwrap();

        let source_blob_id = BlobId::from_file_name(&merge_source).unwrap().into_bytes();
        let mut device_table = DeviceTable::default();
        let reader = ErofsReader::open_metadata_only(&merge_source).unwrap();
        BlobFooter::from_blob_path(&merge_source).unwrap();
        let local_to_global = device_table.register(&reader, source_blob_id).unwrap();
        let layers = [MergeLayer::new(
            0,
            reader,
            local_to_global,
            HashMap::new(),
            None,
        )];
        let root = MergedNode::root_for_rewrite(&layers);
        let mut merged = flatten_tree(root, &mut ()).unwrap();

        merged[0]
            .xattrs
            .retain(|entry| !entry.is_nydus_prefetch_blobs());

        assert_eq!(built.len(), merged.len(), "inode count differs");
        for (i, (a, b)) in built.iter().zip(merged.iter()).enumerate() {
            assert_eq!(a.mode, b.mode, "mode differs at inode {i}");
            assert_eq!(a.uid, b.uid, "uid differs at inode {i}");
            assert_eq!(a.gid, b.gid, "gid differs at inode {i}");
            assert_eq!(a.size, b.size, "size differs at inode {i}");
            assert_eq!(a.mtime, b.mtime, "mtime differs at inode {i}");
            assert_eq!(
                a.mtime_nsec, b.mtime_nsec,
                "mtime_nsec differs at inode {i}"
            );
            assert_eq!(a.nlink, b.nlink, "nlink differs at inode {i}");
            assert_eq!(a.ino, b.ino, "ino differs at inode {i}");
            assert_eq!(
                a.is_extended, b.is_extended,
                "is_extended differs at inode {i}"
            );
            assert_eq!(a.xattrs, b.xattrs, "xattrs differ at inode {i}");
            match (&a.data, &b.data) {
                (
                    InodeData::RegularFile {
                        chunk_index_entries: chunks_a,
                        chunk_size_bits: bits_a,
                    },
                    InodeData::RegularFile {
                        chunk_index_entries: chunks_b,
                        chunk_size_bits: bits_b,
                    },
                ) => {
                    assert_eq!(bits_a, bits_b, "chunk_size_bits differ at inode {i}");
                    assert_eq!(
                        chunks_a.len(),
                        chunks_b.len(),
                        "chunk count differs at inode {i}"
                    );
                    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
                        assert_eq!(ca.blkaddr, cb.blkaddr, "chunk blkaddr differs at inode {i}");
                        assert_eq!(
                            ca.device_id, cb.device_id,
                            "chunk device differs at inode {i}"
                        );
                    }
                }
                (InodeData::Directory(dir_a), InodeData::Directory(dir_b)) => {
                    let children_a = &dir_a.children;
                    let children_b = &dir_b.children;
                    assert_eq!(
                        children_a.len(),
                        children_b.len(),
                        "child count differs at inode {i}"
                    );
                    for (ca, cb) in children_a.iter().zip(children_b.iter()) {
                        assert_eq!(ca.name, cb.name, "child name differs at inode {i}");
                        assert_eq!(
                            ca.file_type, cb.file_type,
                            "child type differs at inode {i}"
                        );
                        assert_eq!(
                            ca.inode_index, cb.inode_index,
                            "child index differs at inode {i}"
                        );
                    }
                }
                (
                    InodeData::Symlink {
                        target: target_a,
                        startblk: startblk_a,
                    },
                    InodeData::Symlink {
                        target: target_b,
                        startblk: startblk_b,
                    },
                ) => {
                    assert_eq!(target_a, target_b, "symlink target differs at inode {i}");
                    assert_eq!(
                        startblk_a, startblk_b,
                        "symlink startblk differs at inode {i}"
                    );
                }
                (InodeData::Device { rdev: rdev_a }, InodeData::Device { rdev: rdev_b }) => {
                    assert_eq!(rdev_a, rdev_b, "rdev differs at inode {i}");
                }
                (InodeData::FifoOrSocket, InodeData::FifoOrSocket) => {}
                _ => panic!("inode {i} kind differs between build and merge"),
            }
        }

        let mut directories = 0;
        for (i, inode) in built.iter().enumerate() {
            if let InodeData::Directory(dir) = &inode.data {
                let children = &dir.children;
                directories += 1;
                let subdirs = children
                    .iter()
                    .filter(|child| child.file_type == EROFS_FT_DIR)
                    .count() as u32;
                assert_eq!(
                    inode.nlink,
                    2 + subdirs,
                    "directory nlink policy at inode {i}"
                );
                assert_eq!(
                    inode.is_extended,
                    ErofsInodeExtended::is_needed(0, inode.uid, inode.gid, inode.nlink as u64),
                    "directory format policy at inode {i}"
                );
            }
        }
        assert_eq!(directories, 3);

        let merged_bytes = BootstrapBuilder::new(&mut merged)
            .device_slots(device_table.slots())
            .flattened()
            .build()
            .unwrap();
        let merged_path = dir.path().join("merged.bootstrap");
        fs::write(&merged_path, merged_bytes).unwrap();

        let reader = ErofsReader::open_metadata_only(&merged_path).unwrap();
        for (expected, rendered) in built.iter().zip(&merged) {
            let inode = reader.inode(rendered.nid).unwrap();
            assert_eq!(inode.mtime(reader.superblock().epoch()), expected.mtime);
            assert_eq!(
                inode.mtime_nsec(reader.superblock().fixed_nsec()),
                expected.mtime_nsec
            );
        }

        let optimized_path = dir.path().join("optimized.bootstrap");
        fs::write(
            &optimized_path,
            rewrite_bootstrap_with_ondemand_blob(&merged_path, &[0xab; EROFS_BLOB_ID_SIZE], 1)
                .unwrap(),
        )
        .unwrap();

        let optimized = ErofsReader::open_metadata_only(&optimized_path).unwrap();
        let optimized_layer = [MergeLayer::new(
            0,
            optimized,
            [(1, 1), (2, 2)].into_iter().collect(),
            HashMap::new(),
            None,
        )];
        let optimized_root = MergedNode::root(&optimized_layer, WhiteoutSpec::Oci);
        let optimized_inodes = flatten_tree(optimized_root, &mut ()).unwrap();

        assert_eq!(built.len(), optimized_inodes.len());
        for (expected, actual) in built.iter().zip(optimized_inodes) {
            assert_eq!(actual.mtime, expected.mtime);
            assert_eq!(actual.mtime_nsec, expected.mtime_nsec);
        }
    }

    #[test]
    fn merge_preserves_hardlink_groups_across_layers() {
        let dir = tempfile::tempdir().unwrap();
        let build_layer = |source: &Path, scratch: &str| -> PathBuf {
            let blob_path = dir.path().join(scratch);
            let image = build_image(
                &BuildImageOptions::new(
                    source.to_path_buf(),
                    EROFS_BLOCK_SIZE,
                    BlobMetadataCompressor::None,
                    HashSet::new(),
                    false,
                )
                .unwrap(),
                fs::File::create(&blob_path).unwrap(),
            )
            .unwrap();
            let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
            fs::rename(&blob_path, &merge_source).unwrap();
            merge_source
        };

        let lower = dir.path().join("lower");
        fs::create_dir_all(&lower).unwrap();
        let fifo = std::ffi::CString::new(lower.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        fs::hard_link(lower.join("fifo"), lower.join("fifo_link")).unwrap();
        fs::write(lower.join("shared_a"), b"lower contents").unwrap();
        fs::hard_link(lower.join("shared_a"), lower.join("shared_b")).unwrap();

        let upper = dir.path().join("upper");
        fs::create_dir_all(&upper).unwrap();
        fs::write(upper.join("shared_b"), b"upper replacement").unwrap();
        std::os::unix::fs::symlink("shared_a", upper.join("sym")).unwrap();
        fs::hard_link(upper.join("sym"), upper.join("sym_link")).unwrap();

        let sources = [
            build_layer(&lower, "lower.blob"),
            build_layer(&upper, "upper.blob"),
        ];

        let mut device_table = DeviceTable::default();
        let mut layers = Vec::new();
        for (layer_id, source) in sources.iter().enumerate() {
            let source_blob_id = BlobId::from_file_name(source).unwrap().into_bytes();
            let reader = ErofsReader::open_metadata_only(source).unwrap();
            let local_to_global = device_table.register(&reader, source_blob_id).unwrap();
            layers.push(MergeLayer::new(
                layer_id as u32,
                reader,
                local_to_global,
                HashMap::new(),
                None,
            ));
        }
        let root = MergedNode::root_for_rewrite(&layers);
        let inodes = flatten_tree(root, &mut ()).unwrap();

        let InodeData::Directory(dir) = &inodes[0].data else {
            panic!("root should be a directory")
        };
        let children = &dir.children;
        let index_of = |name: &str| {
            children
                .iter()
                .find(|child| child.name == name.as_bytes())
                .unwrap_or_else(|| panic!("missing root entry {name}"))
                .inode_index
        };

        assert_eq!(
            index_of("fifo"),
            index_of("fifo_link"),
            "hardlinked fifo pair split by merge"
        );
        assert_eq!(
            index_of("sym"),
            index_of("sym_link"),
            "hardlinked symlink pair split by merge"
        );
        assert_ne!(
            index_of("shared_a"),
            index_of("shared_b"),
            "shadowed name must not share the lower group's inode"
        );
        assert_eq!(
            inodes[index_of("shared_b")].size,
            b"upper replacement".len() as u64,
            "shared_b must come from the upper layer"
        );
    }

    #[test]
    fn deduplicate_points_repeated_large_chunks_at_the_lowest_layer() {
        let a = vec![1u8; EROFS_BLOCK_SIZE as usize];
        let b = vec![2u8; EROFS_BLOCK_SIZE as usize];
        let ab = [&a[..], &b[..]].concat();
        let small = [3u8; 100];
        let block = u64::from(EROFS_BLOCK_SIZE);
        let test_cases = vec![
            (
                vec![vec![vec![&a[..]]], vec![vec![&a[..]]], vec![vec![&a[..]]]],
                vec![
                    HashMap::new(),
                    HashMap::from([(
                        0,
                        ErofsChunkAddr {
                            blkaddr: 0,
                            device_id: 1,
                        },
                    )]),
                    HashMap::from([(
                        0,
                        ErofsChunkAddr {
                            blkaddr: 0,
                            device_id: 1,
                        },
                    )]),
                ],
                ChunkDedupStats {
                    chunk_count: 2,
                    uncompressed_size: 2 * block,
                },
            ),
            (
                vec![vec![vec![&b[..]], vec![&a[..]]], vec![vec![&a[..]]]],
                vec![
                    HashMap::new(),
                    HashMap::from([(
                        0,
                        ErofsChunkAddr {
                            blkaddr: 1,
                            device_id: 1,
                        },
                    )]),
                ],
                ChunkDedupStats {
                    chunk_count: 1,
                    uncompressed_size: block,
                },
            ),
            (
                vec![vec![vec![&a[..]], vec![&a[..]]], vec![vec![&a[..]]]],
                vec![
                    HashMap::new(),
                    HashMap::from([(
                        0,
                        ErofsChunkAddr {
                            blkaddr: 0,
                            device_id: 1,
                        },
                    )]),
                ],
                ChunkDedupStats {
                    chunk_count: 1,
                    uncompressed_size: block,
                },
            ),
            (
                vec![vec![vec![&small[..]]], vec![vec![&small[..]]]],
                vec![HashMap::new(), HashMap::new()],
                ChunkDedupStats::default(),
            ),
            (
                vec![
                    vec![vec![&a[..], &b[..]]],
                    vec![vec![&ab[..]]],
                    vec![vec![&ab[..]]],
                ],
                vec![
                    HashMap::new(),
                    HashMap::new(),
                    HashMap::from([(
                        0,
                        ErofsChunkAddr {
                            blkaddr: 0,
                            device_id: 2,
                        },
                    )]),
                ],
                ChunkDedupStats {
                    chunk_count: 1,
                    uncompressed_size: 2 * block,
                },
            ),
        ];

        for (layers, expected_deduplicated_chunks, expected_stats) in test_cases {
            let mut deduplicator = ChunkDeduplicator::default();
            let mut deduplicated_chunks = Vec::new();

            for (index, groups) in layers.iter().enumerate() {
                let mut chunk_groups = Vec::new();
                let mut chunk_lengths = Vec::new();
                let mut chunk_group_digests = Vec::new();
                let (mut compressed_offset, mut logical_block_offset, mut first_chunk_index) =
                    (0, 0, 0);

                for chunks in groups {
                    let payload = chunks.concat();
                    chunk_groups.push(BlobMetadataChunkGroup::new(
                        compressed_offset,
                        logical_block_offset,
                        first_chunk_index,
                        payload.len() as u32,
                        crc32c::crc32c(&payload),
                    ));
                    chunk_lengths.extend(
                        chunks
                            .iter()
                            .map(|chunk| BlobMetadataChunkLength::new(chunk.len() as u32)),
                    );
                    chunk_group_digests.push(BlobMetadataChunkGroupDigest::from_chunks(
                        chunks.iter().copied(),
                    ));
                    compressed_offset += payload.len() as u64;
                    logical_block_offset += chunks
                        .iter()
                        .map(|chunk| (chunk.len() as u32).div_ceil(EROFS_BLOCK_SIZE))
                        .sum::<u32>();
                    first_chunk_index += chunks.len() as u32;
                }

                chunk_groups.push(BlobMetadataChunkGroup::new(
                    compressed_offset,
                    logical_block_offset,
                    first_chunk_index,
                    0,
                    0,
                ));

                let metadata = BlobMetadata::new(
                    2,
                    1,
                    BlobMetadataCompressor::None,
                    Some(BlobMetadataDigester::Blake3),
                    chunk_groups,
                    chunk_lengths,
                    chunk_group_digests,
                    Vec::new(),
                )
                .unwrap();

                deduplicated_chunks.push(deduplicator.deduplicate(&metadata, index as u16 + 1));
            }

            assert_eq!(deduplicated_chunks, expected_deduplicated_chunks);
            assert_eq!(deduplicator.stats, expected_stats);
        }
    }

    #[test]
    fn rewrite_bootstrap_preserves_acl_cleared_subdir() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(src.join("p/sub")).unwrap();
        fs::write(src.join("p/sub/f"), b"hello").unwrap();

        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(dir.path().join("data.blob")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes = build_tree(&src, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();

        let mut def_acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 7u16, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            def_acl.extend_from_slice(&tag.to_le_bytes());
            def_acl.extend_from_slice(&perm.to_le_bytes());
            def_acl.extend_from_slice(&id.to_le_bytes());
        }
        let p_idx = match &inodes[0].data {
            InodeData::Directory(dir) => {
                dir.children
                    .iter()
                    .find(|c| c.name == b"p")
                    .unwrap()
                    .inode_index
            }
            _ => panic!("root must be a directory"),
        };
        inodes[p_idx].xattrs.push(XattrEntry {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            suffix: Vec::new(),
            value: def_acl.clone(),
        });

        let boot_path = dir.path().join("parent.boot");
        let slot = ErofsDeviceSlot::with_blob_id(1, &[0x11; 32]).unwrap();
        let boot_bytes = BootstrapBuilder::new(&mut inodes)
            .device_slots(&[slot])
            .build()
            .unwrap();
        fs::write(&boot_path, &boot_bytes).unwrap();

        let rewritten = rewrite_bootstrap_with_ondemand_blob(&boot_path, &[0x22; 32], 1).unwrap();
        let rewritten_path = dir.path().join("rewritten.boot");
        fs::write(&rewritten_path, &rewritten).unwrap();
        let reader = ErofsReader::open_metadata_only(&rewritten_path).unwrap();

        let p_nid = lookup_path(&reader, &[b"p"]).unwrap();
        let p_xattrs = reader
            .read_xattrs(p_nid, &reader.inode(p_nid).unwrap())
            .unwrap();
        assert!(p_xattrs
            .iter()
            .any(|e| e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT && e.value == def_acl));

        let sub_nid = lookup_path(&reader, &[b"p", b"sub"]).unwrap();
        let sub_xattrs = reader
            .read_xattrs(sub_nid, &reader.inode(sub_nid).unwrap())
            .unwrap();
        assert!(
            sub_xattrs.iter().all(|e| {
                e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                    && e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
            }),
            "rewriting an already-merged bootstrap must not inject parent default ACLs onto child dirs"
        );
    }
}
