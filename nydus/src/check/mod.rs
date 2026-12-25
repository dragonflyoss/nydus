//! Offline nydus image inspection: walk an image's inode tree, gather
//! per-image and per-blob statistics, resolve and verify the referenced
//! blobs, and report format violations such as inline data crossing a
//! metadata block.

use memmap2::Mmap;
use nydus_core::reader::RawBlobInfo;
use nydus_core::{CacheOptions, ErofsReader, Metrics};
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataCompressor};
use nydus_format::erofs::{
    ErofsInode, ErofsSuperblock, ZErofsCompressor, ZErofsLclusterIndex, EROFS_BLOB_ID_SIZE,
    EROFS_BLOCK_SIZE, EROFS_FEATURE_COMPAT_ISHARE_XATTRS, EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES,
    EROFS_FT_BLKDEV, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_FIFO, EROFS_FT_REG_FILE,
    EROFS_FT_SOCK, EROFS_FT_SYMLINK, EROFS_INODE_CHUNK_BASED, EROFS_INODE_COMPRESSED_FULL,
    EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN, EROFS_NULL_ADDR, EROFS_SLOTSIZE,
    Z_EROFS_ADVISE_FRAGMENT_PCLUSTER, Z_EROFS_LCLUSTER_INDEX_SIZE, Z_EROFS_LCLUSTER_TYPE_HEAD1,
    Z_EROFS_LCLUSTER_TYPE_NONHEAD, Z_EROFS_MAP_HEADER_SIZE,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What kind of image file is being inspected.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ImageKind {
    /// A nydus full blob (data + bootstrap + blob meta + footer).
    Blob,
    /// A standalone bootstrap referencing external blobs.
    Bootstrap,
}

/// The full inspection result for one image.
pub struct CheckReport {
    /// Size of the image file on disk.
    pub image_file_bytes: u64,
    /// Size declared by the superblock (`blocks * block_size`).
    pub primary_image_bytes: u64,
    /// Copy of the image's EROFS superblock.
    pub superblock: ErofsSuperblock,
    /// Aggregate statistics from walking the inode tree.
    pub stats: ImageStats,
    /// Per-blob summaries keyed by blob index.
    pub blobs: BTreeMap<u16, BlobSummary>,
    /// The most blocks the superblock lets an LZ4 pcluster span, for images
    /// declaring LZ4.
    pub lz4_max_pclusterblks: Option<u16>,
    /// Name of the ishare fingerprint xattr resolved from the superblock prefix
    /// table, `None` when the image declares no fingerprint prefix.
    pub fingerprint_name: Option<Vec<u8>>,
}

/// Implements the verdict of a check report.
impl CheckReport {
    /// Fails when a mount cannot read every file of the image.
    pub fn validate(&self) -> Result<()> {
        let stats = &self.stats;
        if !stats.inline_overflows.is_empty() {
            return Err(Error::InvalidImage(format!(
                "{} inode(s) have inline data crossing a metadata block (the kernel cannot read them)",
                stats.inline_overflows.len()
            )));
        }
        if stats.other_layout_files != 0 {
            return Err(Error::InvalidImage(format!(
                "{} file(s) use a data layout nydus cannot read, such as compact compressed indexes",
                stats.other_layout_files
            )));
        }
        if stats.z_pclusters_out_of_range != 0 {
            return Err(Error::InvalidImage(format!(
                "{} compressed cluster(s) reference blocks outside the image devices",
                stats.z_pclusters_out_of_range
            )));
        }
        if self.fingerprint_name.is_some()
            && stats.fingerprint_files != stats.fingerprint_required_files
        {
            return Err(Error::InvalidImage(format!(
                "{} of {} regular file(s) are missing the ishare fingerprint xattr",
                stats.fingerprint_required_files - stats.fingerprint_files,
                stats.fingerprint_required_files
            )));
        }

        // The kernel reads a limit of 0 as one block.
        let Some(limit) = self
            .lz4_max_pclusterblks
            .map(|limit| u64::from(limit.max(1)))
        else {
            return Ok(());
        };
        if stats.z_lz4_largest_pcluster_blocks > limit {
            return Err(Error::InvalidImage(format!(
                "an LZ4 compressed cluster spans {} blocks, the superblock allows {limit}",
                stats.z_lz4_largest_pcluster_blocks
            )));
        }

        Ok(())
    }

    /// Share of the tree's regular files carrying the fingerprint xattr, in
    /// `0.0..=1.0`; `None` when the image declares no fingerprint prefix.
    pub fn fingerprint_coverage(&self) -> Option<f64> {
        self.fingerprint_name.as_ref()?;
        let required = self.stats.fingerprint_required_files;
        if required == 0 {
            return Some(1.0);
        }
        Some(self.stats.fingerprint_files as f64 / required as f64)
    }
}

#[derive(Default)]
pub struct ImageStats {
    pub visited_inodes: u64,
    pub max_depth: u32,
    pub directory_entries: u64,
    pub regular_files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub char_devices: u64,
    pub block_devices: u64,
    pub fifos: u64,
    pub sockets: u64,
    pub chunked_files: u64,
    pub flat_plain_files: u64,
    pub flat_inline_files: u64,
    pub other_layout_files: u64,
    /// z_erofs COMPRESSED_FULL files (compressed pclusters), including whole-file
    /// fragments.
    pub z_compressed_files: u64,
    /// z_erofs files stored entirely in the packed inode.
    pub z_fragment_files: u64,
    /// z_erofs files whose final extent lives in the packed inode.
    pub z_tail_fragment_files: u64,
    /// HEAD/PLAIN lcluster indexes whose block address lies in no device.
    pub z_pclusters_out_of_range: u64,
    /// Blocks of the largest LZ4 pcluster.
    pub z_lz4_largest_pcluster_blocks: u64,
    pub xattr_entries: u64,
    /// Regular files in the directory tree that must carry the fingerprint.
    pub fingerprint_required_files: u64,
    /// Regular files carrying a well-formed fingerprint xattr.
    pub fingerprint_files: u64,
    /// Regular files whose content could not be read to recompute it.
    pub fingerprint_unverifiable: u64,
    pub hardlink_inodes: u64,
    pub hardlink_paths: u64,
    pub total_chunks: u64,
    pub hole_chunks: u64,
    pub total_logical_bytes: u64,
    pub chunk_sizes: BTreeSet<u64>,
    pub inline_overflows: Vec<InlineOverflow>,
}

/// An inode whose tail-packed inline data crosses its metadata block, which
/// the kernel rejects with `-EFSCORRUPTED` when the inode is read.
pub struct InlineOverflow {
    pub nid: u64,
    pub offset_in_block: u64,
    pub header_size: u64,
    pub xattr_size: u64,
    pub inline_size: u64,
}

#[derive(Default)]
pub struct BlobSummary {
    pub slot_sha256: [u8; EROFS_BLOB_ID_SIZE],
    pub slot_sha256_kind: SlotSha256Kind,
    pub declared_blocks: u64,
    pub mapped_blkaddr: u64,
    pub mapped_offset: u64,
    pub declared_data_size: u64,
    pub resolved_path: Option<PathBuf>,
    pub blob_size: Option<u64>,
    pub blob_sha256: Option<[u8; EROFS_BLOB_ID_SIZE]>,
    pub data_sha256: Option<[u8; EROFS_BLOB_ID_SIZE]>,
    pub data_size: Option<u64>,
    pub blob_metadata: Option<BlobMetadataSummary>,
    pub verified: bool,
    /// Chunk index entries (chunk-based) or HEAD/PLAIN lcluster indexes
    /// (z_erofs) addressing this blob.
    pub chunk_refs: u64,
    pub unique_blkaddrs: HashSet<u64>,
    pub logical_bytes: u64,
    pub chunk_sizes: BTreeSet<u64>,
}

impl BlobSummary {
    fn new(blob: &RawBlobInfo) -> Self {
        Self {
            slot_sha256: blob.blob_id,
            declared_blocks: blob.blocks,
            mapped_blkaddr: blob.mapped_blkaddr,
            mapped_offset: blob.mapped_blkaddr * EROFS_BLOCK_SIZE as u64,
            declared_data_size: blob.blocks * EROFS_BLOCK_SIZE as u64,
            ..Self::default()
        }
    }

    pub fn data_size_for_display(&self) -> u64 {
        self.data_size.unwrap_or(self.declared_data_size)
    }
}

#[derive(Clone)]
struct ResolvedBlob {
    path: PathBuf,
    blob_size: u64,
    blob_sha256: [u8; EROFS_BLOB_ID_SIZE],
    data_sha256: [u8; EROFS_BLOB_ID_SIZE],
    data_size: u64,
    blob_metadata: Option<BlobMetadataSummary>,
    slot_sha256_kind: SlotSha256Kind,
    verified: bool,
}

struct BlobInspection {
    data_sha256: [u8; EROFS_BLOB_ID_SIZE],
    data_size: u64,
    blob_sha256: [u8; EROFS_BLOB_ID_SIZE],
    blob_size: u64,
    blob_metadata: Option<BlobMetadataSummary>,
}

#[derive(Clone)]
pub struct BlobMetadataSummary {
    pub chunk_group_count: usize,
    /// The most bytes of the address space a chunk group covers.
    pub max_bytes_per_chunk_group: u32,
    /// Bytes of the logical address space each ChunkGroupIndexTable entry covers.
    pub bytes_per_chunk_group_index: u32,
    pub compressor: BlobMetadataCompressor,
    pub total_uncompressed_size: u64,
    pub is_ondemand: bool,
    pub is_incremental: bool,
    pub total_compressed_size: u64,
    /// Bytes the chunk groups decode to: the padded size minus the tail
    /// padding the encoding leaves out.
    pub total_payload_size: u64,
    /// Chunk table entries.
    pub chunk_count: usize,
    /// The chunk group digester, `none` without one, or why the reader
    /// cannot tell.
    pub digester: String,
    /// Redirect table entries: every chunk group of an ondemand
    /// blob, zero otherwise.
    pub redirect_count: usize,
}

/// Which digest the device slot's blob ID turned out to be.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum SlotSha256Kind {
    Blob,
    Data,
    /// The slot ID is not a digest of the blob's bytes; the blob was located
    /// by filename only (built with an explicit `--blob-id`).
    Named,
    /// A z_erofs layer device: the raw compressed data file, named by the
    /// slot ID, which is its SHA256 unless built with `--blob-id`.
    ZDevice,
    #[default]
    Unknown,
}

impl SlotSha256Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "full_blob",
            Self::Data => "data_blob",
            Self::Named => "named",
            Self::ZDevice => "z_erofs_device",
            Self::Unknown => "unknown",
        }
    }
}

/// Inspect the image at `path`, resolving and verifying referenced blobs from
/// `blob_dir` when provided.
pub fn check_image(kind: ImageKind, path: &Path, blob_dir: Option<&Path>) -> Result<CheckReport> {
    let reader = ErofsReader::open_metadata_only(path)
        .with_context(|| format!("failed to open image for inspection: {}", path.display()))?;
    let sb = reader.superblock();
    let image_file_bytes = fs::metadata(path)
        .with_context(|| format!("failed to stat image: {}", path.display()))?
        .len();
    let primary_image_bytes = sb.blocks() * EROFS_BLOCK_SIZE as u64;
    let blob_infos = reader.blob_infos().context("failed to read device slots")?;
    let z_cfgs = reader.z_compr_cfgs()?;
    let z_image = z_cfgs.is_some();
    // A single z full blob (`--blob`) verifies like a chunk-based one: the
    // embedded slot names the data region. Store-resolved z devices verify
    // against their full-blob names.
    let resolved_blobs = if z_image && kind == ImageKind::Bootstrap {
        resolve_z_devices(blob_dir, blob_infos)?
    } else {
        resolve_blobs(kind, path, blob_dir, blob_infos)?
    };
    let mut blobs = blob_infos
        .iter()
        .map(|blob| {
            let mut summary = BlobSummary::new(blob);
            if let Some(resolved) = resolved_blobs.get(&blob.blob_index) {
                summary.resolved_path = Some(resolved.path.clone());
                summary.blob_size = Some(resolved.blob_size);
                summary.blob_sha256 = Some(resolved.blob_sha256);
                summary.data_sha256 = Some(resolved.data_sha256);
                summary.data_size = Some(resolved.data_size);
                summary.blob_metadata = resolved.blob_metadata.clone();
                summary.slot_sha256_kind = resolved.slot_sha256_kind;
                summary.verified = resolved.verified;
            }
            (blob.blob_index, summary)
        })
        .collect::<BTreeMap<_, _>>();

    let mut stats = ImageStats::default();
    let epoch = sb.epoch();
    let mut visited = HashSet::new();
    walk_inode(
        &reader,
        sb.root_nid(),
        epoch,
        0,
        true,
        &mut visited,
        &mut stats,
        &mut blobs,
    )?;
    // The packed inode hangs off the superblock, not the tree: it is a
    // synthetic fragment container, not a user file, so it must not count
    // towards the fingerprint requirement.
    if let Some(packed_nid) = sb.packed_nid() {
        walk_inode(
            &reader,
            packed_nid,
            epoch,
            0,
            false,
            &mut visited,
            &mut stats,
            &mut blobs,
        )?;
    }

    Ok(CheckReport {
        image_file_bytes,
        primary_image_bytes,
        superblock: *sb,
        stats,
        blobs,
        lz4_max_pclusterblks: z_cfgs.and_then(|cfgs| cfgs.lz4_max_pclusterblks),
        fingerprint_name: fingerprint_name(&reader, sb)?,
    })
}

/// Resolves the ishare fingerprint xattr name from the superblock prefix table,
/// `None` when the superblock declares no ishare prefix.
fn fingerprint_name(reader: &ErofsReader, sb: &ErofsSuperblock) -> Result<Option<Vec<u8>>> {
    if sb.feature_compat() & EROFS_FEATURE_COMPAT_ISHARE_XATTRS == 0 {
        return Ok(None);
    }

    let prefixes = reader
        .read_xattr_prefixes()
        .context("failed to read the long xattr prefix table")?;
    Ok(prefixes.get(sb.ishare_xattr_prefix_id() as usize).cloned())
}

/// Report an inode whose tail-packed inline data would cross its metadata
/// block. EROFS requires that tail to stay inside the inode's own block; the
/// kernel fails `erofs_map_blocks()` with `-EFSCORRUPTED` otherwise, making the
/// inode unreadable.
fn inline_overflow(nid: u64, inode: &ErofsInode<'_>) -> Option<InlineOverflow> {
    if inode.data_layout() != EROFS_INODE_FLAT_INLINE {
        return None;
    }
    check_inline_fit(
        nid,
        inode.header_size() as u64,
        inode.xattr_size() as u64,
        inode.size(),
    )
}

fn check_inline_fit(
    nid: u64,
    header_size: u64,
    xattr_size: u64,
    file_size: u64,
) -> Option<InlineOverflow> {
    let block = EROFS_BLOCK_SIZE as u64;
    let offset_in_block = (nid * EROFS_SLOTSIZE as u64) % block;
    // Full blocks live in the data area; only the remainder is packed inline.
    let inline_size = file_size % block;
    if offset_in_block + header_size + xattr_size + inline_size > block {
        Some(InlineOverflow {
            nid,
            offset_in_block,
            header_size,
            xattr_size,
            inline_size,
        })
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_inode(
    reader: &ErofsReader,
    nid: u64,
    epoch: u64,
    depth: u32,
    in_tree: bool,
    visited: &mut HashSet<u64>,
    stats: &mut ImageStats,
    blobs: &mut BTreeMap<u16, BlobSummary>,
) -> Result<()> {
    if !visited.insert(nid) {
        return Ok(());
    }

    let inode = reader
        .inode(nid)
        .with_context(|| format!("failed to read inode: {nid}"))?;
    let file_type = inode.file_type();

    stats.visited_inodes += 1;
    stats.max_depth = stats.max_depth.max(depth);
    let xattrs = reader.read_xattrs(nid, &inode)?;
    stats.xattr_entries += xattrs.len() as u64;
    // Empty files share no data pages, so they carry no fingerprint and are
    // not required to.
    if in_tree && file_type == EROFS_FT_REG_FILE && inode.size() > 0 {
        stats.fingerprint_required_files += 1;
        if xattrs
            .iter()
            .any(|entry| entry.fingerprint_digest().is_some())
        {
            stats.fingerprint_files += 1;
        }
    }
    if file_type != EROFS_FT_DIR && inode.nlink() > 1 {
        stats.hardlink_inodes += 1;
        stats.hardlink_paths += inode.nlink() as u64;
    }
    if let Some(overflow) = inline_overflow(nid, &inode) {
        stats.inline_overflows.push(overflow);
    }

    match file_type {
        EROFS_FT_DIR => {
            stats.directories += 1;
            for entry in reader.read_dir(nid, &inode)? {
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                stats.directory_entries += 1;
                walk_inode(
                    reader,
                    entry.nid,
                    epoch,
                    depth + 1,
                    in_tree,
                    visited,
                    stats,
                    blobs,
                )?;
            }
        }
        EROFS_FT_REG_FILE => {
            stats.regular_files += 1;
            match inode.data_layout() {
                EROFS_INODE_CHUNK_BASED => {
                    stats.chunked_files += 1;
                    let chunk_size = reader.chunk_size(&inode);
                    stats.chunk_sizes.insert(chunk_size);
                    let chunk_index_entries = reader.read_chunk_index_entries(nid, &inode)?;
                    stats.total_chunks += chunk_index_entries.len() as u64;
                    stats.total_logical_bytes += inode.size();

                    for (index, chunk) in chunk_index_entries.iter().enumerate() {
                        let remaining = inode.size().saturating_sub(index as u64 * chunk_size);
                        let logical_bytes = remaining.min(chunk_size);
                        // Hole chunks reference no blob at all (their on-disk
                        // device_id bits are part of the null sentinel), so
                        // they must not fabricate a blob summary entry.
                        if chunk.blkaddr == EROFS_NULL_ADDR {
                            stats.hole_chunks += 1;
                            continue;
                        }
                        let blob = blobs.entry(chunk.device_id).or_default();
                        blob.chunk_refs += 1;
                        blob.logical_bytes += logical_bytes;
                        blob.chunk_sizes.insert(chunk_size);
                        blob.unique_blkaddrs.insert(chunk.blkaddr);
                    }
                }
                EROFS_INODE_FLAT_PLAIN => {
                    stats.flat_plain_files += 1;
                }
                EROFS_INODE_FLAT_INLINE => {
                    stats.flat_inline_files += 1;
                }
                EROFS_INODE_COMPRESSED_FULL => {
                    stats.z_compressed_files += 1;
                    stats.total_logical_bytes += inode.size();
                    let tail = reader.read_z_inode_tail(nid, &inode)?;
                    if inode.size() > 0 && tail.len() == Z_EROFS_MAP_HEADER_SIZE {
                        stats.z_fragment_files += 1;
                    } else if tail.len() > Z_EROFS_MAP_HEADER_SIZE + 8 {
                        account_z_pclusters(tail, inode.size(), stats, blobs)?;
                    }
                }
                _ => {
                    stats.other_layout_files += 1;
                }
            }
        }
        EROFS_FT_SYMLINK => {
            let _ = inode.mtime(epoch);
            stats.symlinks += 1;
        }
        EROFS_FT_CHRDEV => {
            stats.char_devices += 1;
        }
        EROFS_FT_BLKDEV => {
            stats.block_devices += 1;
        }
        EROFS_FT_FIFO => {
            stats.fifos += 1;
        }
        EROFS_FT_SOCK => {
            stats.sockets += 1;
        }
        _ => {}
    }

    Ok(())
}

/// Credits every lcluster index in `tail` that addresses data (see
/// [`ZErofsLclusterIndex::addresses_data`]) to the device whose mapped range
/// contains its block address; addresses in no device are counted as out of
/// range.
fn account_z_pclusters(
    tail: &[u8],
    size: u64,
    stats: &mut ImageStats,
    blobs: &mut BTreeMap<u16, BlobSummary>,
) -> Result<()> {
    let indexes = &tail[Z_EROFS_MAP_HEADER_SIZE + 8..];
    // The last HEAD of a tail-fragment inode addresses the packed inode.
    let advise = u16::from_le_bytes([tail[4], tail[5]]);
    let tail_fragment_head = (advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER != 0)
        .then(|| ZErofsLclusterIndex::last_data(indexes, size))
        .flatten();
    let lz4 = ZErofsCompressor::from_code(tail[6] & 0x0f)? == ZErofsCompressor::Lz4;
    for (i, index) in indexes
        .chunks_exact(Z_EROFS_LCLUSTER_INDEX_SIZE)
        .enumerate()
    {
        if Some(i) == tail_fragment_head {
            stats.z_tail_fragment_files += 1;
            continue;
        }
        let lcluster = ZErofsLclusterIndex::from_bytes(index)?;
        if !lcluster.addresses_data(i, size) {
            continue;
        }
        if lz4 && lcluster.lcluster_type() == Z_EROFS_LCLUSTER_TYPE_HEAD1 {
            // A pcluster of several blocks holds their count in the next index.
            let blocks = indexes
                .get((i + 1) * Z_EROFS_LCLUSTER_INDEX_SIZE..)
                .map(ZErofsLclusterIndex::from_bytes)
                .transpose()?
                .filter(|next| next.lcluster_type() == Z_EROFS_LCLUSTER_TYPE_NONHEAD)
                .and_then(ZErofsLclusterIndex::pcluster_blocks)
                .map_or(1, u64::from);
            stats.z_lz4_largest_pcluster_blocks = stats.z_lz4_largest_pcluster_blocks.max(blocks);
        }
        let blkaddr = u64::from(lcluster.blkaddr());
        let device = blobs.values_mut().find(|blob| {
            blkaddr >= blob.mapped_blkaddr && blkaddr < blob.mapped_blkaddr + blob.declared_blocks
        });
        match device {
            Some(blob) => {
                blob.chunk_refs += 1;
                blob.unique_blkaddrs.insert(blkaddr);
            }
            None => stats.z_pclusters_out_of_range += 1,
        }
    }

    Ok(())
}

/// z_erofs layers are full blobs whose data region is the raw layer device,
/// named by the slot ID (their SHA256) in the store. A device verifies when
/// the footer's data region spans the declared block count and the file's
/// SHA256 reproduces the slot ID (it cannot when the layer was built with
/// `--blob-id`). A bare data file without a footer is accepted as well.
fn resolve_z_devices(
    blob_dir: Option<&Path>,
    blob_infos: &[RawBlobInfo],
) -> Result<HashMap<u16, ResolvedBlob>> {
    let mut resolved = HashMap::new();
    let Some(blob_dir) = blob_dir else {
        return Ok(resolved);
    };
    for blob in blob_infos {
        let path = blob_dir.join(hex::encode(blob.blob_id));
        if !path.is_file() {
            continue;
        }
        let declared = blob.blocks * EROFS_BLOCK_SIZE as u64;
        let resolved_blob = match inspect_blob(&path)? {
            Some(inspection) => ResolvedBlob {
                path,
                verified: inspection.data_size == declared
                    && inspection.blob_sha256 == blob.blob_id,
                blob_size: inspection.blob_size,
                blob_sha256: inspection.blob_sha256,
                data_sha256: inspection.data_sha256,
                data_size: inspection.data_size,
                blob_metadata: inspection.blob_metadata,
                slot_sha256_kind: SlotSha256Kind::ZDevice,
            },
            None => {
                let file = fs::File::open(&path)
                    .with_context(|| format!("failed to open layer device: {}", path.display()))?;
                let mmap = unsafe { Mmap::map(&file) }
                    .with_context(|| format!("failed to map layer device: {}", path.display()))?;
                let sha256 = Sha256::digest(&mmap).into();
                let size = mmap.len() as u64;
                ResolvedBlob {
                    path,
                    blob_size: size,
                    blob_sha256: sha256,
                    data_sha256: sha256,
                    data_size: size,
                    blob_metadata: None,
                    slot_sha256_kind: SlotSha256Kind::ZDevice,
                    verified: size == declared && sha256 == blob.blob_id,
                }
            }
        };
        resolved.insert(blob.blob_index, resolved_blob);
    }
    Ok(resolved)
}

fn resolve_blobs(
    kind: ImageKind,
    image_path: &Path,
    blob_dir: Option<&Path>,
    blob_infos: &[RawBlobInfo],
) -> Result<HashMap<u16, ResolvedBlob>> {
    let mut resolved = HashMap::new();

    if kind == ImageKind::Blob && blob_infos.len() == 1 {
        if let Some(inspection) = inspect_blob(image_path)? {
            resolved.insert(
                blob_infos[0].blob_index,
                ResolvedBlob {
                    path: image_path.to_path_buf(),
                    blob_size: inspection.blob_size,
                    blob_sha256: inspection.blob_sha256,
                    data_sha256: inspection.data_sha256,
                    data_size: inspection.data_size,
                    blob_metadata: inspection.blob_metadata,
                    slot_sha256_kind: SlotSha256Kind::Data,
                    verified: inspection.data_sha256 == blob_infos[0].blob_id,
                },
            );
        }
    }

    let Some(blob_dir) = blob_dir else {
        return Ok(resolved);
    };

    let mut blob_sha_matches = HashMap::new();

    for entry in fs::read_dir(blob_dir)
        .with_context(|| format!("failed to read blob-dir: {}", blob_dir.display()))?
    {
        let entry = entry
            .with_context(|| format!("failed to read blob-dir entry: {}", blob_dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let Some(inspection) = inspect_blob(&path)? else {
            continue;
        };

        blob_sha_matches
            .entry(inspection.blob_sha256)
            .or_insert_with(|| ResolvedBlob {
                path: path.clone(),
                blob_size: inspection.blob_size,
                blob_sha256: inspection.blob_sha256,
                data_sha256: inspection.data_sha256,
                data_size: inspection.data_size,
                blob_metadata: inspection.blob_metadata.clone(),
                slot_sha256_kind: SlotSha256Kind::Blob,
                verified: true,
            });
    }

    for blob in blob_infos {
        if let Some(match_by_blob) = blob_sha_matches.get(&blob.blob_id) {
            resolved
                .entry(blob.blob_index)
                .or_insert_with(|| match_by_blob.clone());
            continue;
        }
        if resolved.contains_key(&blob.blob_index) {
            continue;
        }
        // Blobs built with `--blob-id` carry a caller-chosen ID (e.g. the OCI
        // layer digest) that no digest of the file reproduces; fall back to
        // the store entry of that name and report it as unverified.
        let named = blob_dir.join(hex::encode(blob.blob_id));
        if !named.is_file() {
            continue;
        }
        if let Some(inspection) = inspect_blob(&named)? {
            resolved.insert(
                blob.blob_index,
                ResolvedBlob {
                    path: named,
                    blob_size: inspection.blob_size,
                    blob_sha256: inspection.blob_sha256,
                    data_sha256: inspection.data_sha256,
                    data_size: inspection.data_size,
                    blob_metadata: inspection.blob_metadata,
                    slot_sha256_kind: SlotSha256Kind::Named,
                    verified: false,
                },
            );
        }
    }

    Ok(resolved)
}

fn inspect_blob(path: &Path) -> Result<Option<BlobInspection>> {
    let file = fs::File::open(path)
        .with_context(|| format!("failed to open blob candidate: {}", path.display()))?;
    let mmap = unsafe { Mmap::map(&file) }
        .with_context(|| format!("failed to map blob candidate: {}", path.display()))?;
    if !mmap
        .last_chunk::<{ BlobFooter::SIZE }>()
        .is_some_and(|tail| BlobFooter::has_magic(tail))
    {
        return Ok(None);
    }
    let footer = BlobFooter::from_blob_bytes(&mmap)?;
    let data_start = usize::try_from(footer.compressed_data_offset())
        .map_err(|err| Error::Overflow(format!("compressed data offset too large: {err}")))?;
    let data_size = usize::try_from(footer.compressed_data_size())
        .map_err(|err| Error::Overflow(format!("compressed data size too large: {err}")))?;
    let data_end = data_start
        .checked_add(data_size)
        .ok_or_else(|| Error::Overflow("data range overflow".to_string()))?;
    let meta_start = usize::try_from(footer.blob_metadata_offset())
        .map_err(|err| Error::Overflow(format!("blob meta offset too large: {err}")))?;
    let meta_end = meta_start
        .checked_add(footer.blob_metadata_size() as usize)
        .ok_or_else(|| Error::Overflow("blob meta range overflow".to_string()))?;

    let data_digest: [u8; EROFS_BLOB_ID_SIZE] = Sha256::digest(&mmap[data_start..data_end]).into();
    let blob_sha256: [u8; EROFS_BLOB_ID_SIZE] = Sha256::digest(&mmap).into();
    // A raw device blob (native layer) carries no blob meta to summarize.
    let blob_metadata = if footer.is_raw_device() {
        None
    } else {
        Some(blob_metadata_summary_from_bytes(
            &mmap[meta_start..meta_end],
        )?)
    };
    Ok(Some(BlobInspection {
        data_sha256: data_digest,
        data_size: footer.compressed_data_size(),
        blob_sha256,
        blob_size: mmap.len() as u64,
        blob_metadata,
    }))
}

fn blob_metadata_summary_from_bytes(data: &[u8]) -> Result<BlobMetadataSummary> {
    let blob_metadata = BlobMetadata::from_bytes(data.to_vec())?;
    Ok(BlobMetadataSummary {
        chunk_group_count: blob_metadata.chunk_group_count(),
        max_bytes_per_chunk_group: blob_metadata.max_bytes_per_chunk_group(),
        bytes_per_chunk_group_index: blob_metadata.bytes_per_chunk_group_index(),
        compressor: blob_metadata.compressor(),
        total_uncompressed_size: blob_metadata.logical_size(),
        total_compressed_size: blob_metadata.compressed_size(),
        is_ondemand: blob_metadata.is_ondemand(),
        is_incremental: blob_metadata.is_incremental(),
        total_payload_size: blob_metadata.uncompressed_size(),
        chunk_count: blob_metadata.chunk_count(),
        digester: match blob_metadata.digester() {
            Ok(Some(digester)) => digester.to_string(),
            Ok(None) => "none".to_string(),
            Err(err) => err.to_string(),
        },
        redirect_count: if blob_metadata.is_ondemand() {
            blob_metadata.chunk_group_count()
        } else {
            0
        },
    })
}

/// SHA-256 sink streaming file data through `write_file_data_to`.
struct Sha256Writer(Sha256);

impl Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Verifies the ishare fingerprint contract of `report`: the superblock
/// declares the prefix table and the ishare prefix id, and every regular file
/// of the tree carries a 32-byte fingerprint xattr. For a full blob the
/// fingerprint is also recomputed from the file's plaintext data and compared;
/// a standalone bootstrap carries no data, so its files are counted as
/// unverifiable instead.
pub fn verify_fingerprints(kind: ImageKind, path: &Path, report: &mut CheckReport) -> Result<()> {
    let sb = &report.superblock;
    if sb.feature_compat() & EROFS_FEATURE_COMPAT_ISHARE_XATTRS == 0 {
        return Err(Error::InvalidImage(
            "superblock does not declare the ishare fingerprint xattr prefix (COMPAT_ISHARE_XATTRS)"
                .to_string(),
        ));
    }
    if sb.feature_incompat() & EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES == 0 {
        return Err(Error::InvalidImage(
            "superblock does not declare the long xattr prefix table (INCOMPAT_XATTR_PREFIXES)"
                .to_string(),
        ));
    }
    if sb.xattr_prefix_count() == 0 {
        return Err(Error::InvalidImage(
            "superblock has no long xattr prefix table entries".to_string(),
        ));
    }
    if sb.ishare_xattr_prefix_id() >= sb.xattr_prefix_count() {
        return Err(Error::InvalidImage(format!(
            "ishare xattr prefix id {} is out of range (prefix count {})",
            sb.ishare_xattr_prefix_id(),
            sb.xattr_prefix_count()
        )));
    }

    let stats = &report.stats;
    if stats.fingerprint_files != stats.fingerprint_required_files {
        return Err(Error::InvalidImage(format!(
            "{} of {} regular file(s) are missing the ishare fingerprint xattr",
            stats.fingerprint_required_files - stats.fingerprint_files,
            stats.fingerprint_required_files
        )));
    }

    if kind == ImageKind::Bootstrap {
        report.stats.fingerprint_unverifiable = stats.fingerprint_required_files;
        return Ok(());
    }

    verify_blob_fingerprints(path)
}

/// Recomputes the SHA-256 of every regular file of a self-contained full blob
/// and compares it with the stored fingerprint xattr.
fn verify_blob_fingerprints(path: &Path) -> Result<()> {
    let reader = ErofsReader::open_blob(
        path,
        None,
        None,
        Arc::new(Metrics::new()),
        CacheOptions::default(),
    )
    .with_context(|| format!("failed to open nydus blob: {}", path.display()))?;

    let mut components: Vec<Vec<u8>> = Vec::new();
    let mut visited = HashSet::new();
    verify_blob_inode(
        &reader,
        reader.superblock().root_nid(),
        &mut components,
        &mut visited,
    )
}

/// Recursively verifies the fingerprints of the regular files under `nid`.
fn verify_blob_inode(
    reader: &ErofsReader,
    nid: u64,
    components: &mut Vec<Vec<u8>>,
    visited: &mut HashSet<u64>,
) -> Result<()> {
    if !visited.insert(nid) {
        return Ok(());
    }

    let inode = reader
        .inode(nid)
        .with_context(|| format!("failed to read inode: {nid}"))?;
    let display_path = || {
        components
            .iter()
            .map(|component| String::from_utf8_lossy(component).into_owned())
            .collect::<Vec<_>>()
            .join("/")
    };

    match inode.file_type() {
        EROFS_FT_DIR => {
            for entry in reader
                .read_dir(nid, &inode)
                .with_context(|| format!("failed to read directory inode: {nid}"))?
            {
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                components.push(entry.name);
                verify_blob_inode(reader, entry.nid, components, visited)?;
                components.pop();
            }
        }
        EROFS_FT_REG_FILE if inode.size() == 0 => {}
        EROFS_FT_REG_FILE => {
            let xattrs = reader
                .read_xattrs(nid, &inode)
                .with_context(|| format!("failed to read xattrs of nid {nid}"))?;
            let fingerprint = xattrs
                .iter()
                .find_map(|entry| entry.fingerprint_digest())
                .ok_or_else(|| {
                    Error::InvalidImage(format!(
                        "file {} (nid {nid}) is missing the fingerprint xattr",
                        display_path()
                    ))
                })?;

            let size = inode.size();
            let mut writer = Sha256Writer(Sha256::new());
            let mut offset = 0u64;
            while offset < size {
                let len = (size - offset).min(1 << 20) as u32;
                let read = reader
                    .write_file_data_to(nid, &inode, offset, len, &mut writer)
                    .with_context(|| {
                        format!(
                            "failed to read data of file {} (nid {nid}) at offset {offset}",
                            display_path()
                        )
                    })?;
                if read == 0 {
                    return Err(Error::InvalidImage(format!(
                        "short read of file {} (nid {nid}) at offset {offset}",
                        display_path()
                    )));
                }
                offset += read as u64;
            }

            if writer.0.finalize().as_slice() != fingerprint {
                return Err(Error::InvalidImage(format!(
                    "fingerprint mismatch for file {} (nid {nid})",
                    display_path()
                )));
            }
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_core::Metrics;
    use nydus_test_utils::blob::FullBlob;
    use nydus_test_utils::metadata;
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn inline_fit_flags_only_block_crossing_inodes() {
        // nid 2557 sits 4000 bytes into its block; a 65-byte symlink target
        // behind a 32-byte header ends one byte past the block.
        let overflow = check_inline_fit(2557, 32, 0, 65).expect("should overflow");
        assert_eq!(overflow.offset_in_block, 4000);
        assert_eq!(overflow.inline_size, 65);

        // 64 bytes exactly fills the block tail.
        assert!(check_inline_fit(2557, 32, 0, 64).is_none());
        // An inode at the start of a block has room to spare.
        assert!(check_inline_fit(128, 32, 0, 4000).is_none());
    }

    #[test]
    fn inline_fit_accounts_for_xattrs_and_full_blocks() {
        // xattrs push the tail past the block end.
        assert!(check_inline_fit(2557, 32, 0, 60).is_none());
        assert!(check_inline_fit(2557, 32, 12, 60).is_some());

        // Only the remainder is inline: a whole-block file packs nothing.
        assert!(check_inline_fit(2557, 32, 0, EROFS_BLOCK_SIZE as u64).is_none());
    }

    #[test]
    fn validate_rejects_an_image_no_mount_reads_whole() {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};
        use nydus_format::erofs::{ZErofsComprCfgs, EROFS_SB_BASE_SIZE, EROFS_SUPER_OFFSET};

        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        let content: Vec<u8> = (0..300_000u32)
            .map(|i| match i % 4096 {
                0..2048 => (i.wrapping_mul(2_654_435_761) >> 13) as u8,
                _ => 0,
            })
            .collect();
        fs::write(source.join("file"), content).unwrap();
        let options = BuildImageOptions::new(
            source,
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
        .unwrap();
        let mut blob = Vec::new();
        let layer = build_image(&options, &mut blob).unwrap();
        fs::write(dir.path().join(hex::encode(layer.full_blob_digest)), blob).unwrap();
        let bootstrap = layer.standalone_bootstrap.unwrap();
        let path = dir.path().join("bootstrap");
        let check = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            check_image(ImageKind::Bootstrap, &path, Some(dir.path())).unwrap()
        };

        let sound = check(&bootstrap);
        sound.validate().unwrap();
        let limit = sound.lz4_max_pclusterblks.unwrap();
        let largest = sound.stats.z_lz4_largest_pcluster_blocks;
        assert!(largest > 1 && largest <= u64::from(limit), "{largest}");

        let limit_at = EROFS_SUPER_OFFSET as usize + EROFS_SB_BASE_SIZE + 4;
        assert!(
            limit_at + 2
                <= EROFS_SUPER_OFFSET as usize + EROFS_SB_BASE_SIZE + ZErofsComprCfgs::MAX_SIZE
        );
        for (declared, defect) in [
            (largest as u16, false),
            (largest as u16 - 1, true),
            (0, true),
        ] {
            let mut image = bootstrap.clone();
            assert_eq!(image[limit_at..limit_at + 2], limit.to_le_bytes());
            image[limit_at..limit_at + 2].copy_from_slice(&declared.to_le_bytes());
            let report = check(&image);
            assert_eq!(report.lz4_max_pclusterblks, Some(declared));
            let allowed = declared.max(1);
            assert_eq!(
                report.validate().err().map(|err| err.to_string()),
                defect.then(|| format!(
                    "an LZ4 compressed cluster spans {largest} blocks, the superblock allows {allowed}"
                )),
            );
        }

        let reader = ErofsReader::open_metadata_only(&path).unwrap();
        let root = reader.superblock().root_nid();
        let nid = reader
            .lookup_dir_entry(root, &reader.inode(root).unwrap(), b"file")
            .unwrap()
            .unwrap();
        let inode_at = reader.superblock().meta_blkaddr() as usize * EROFS_BLOCK_SIZE as usize
            + nid as usize * EROFS_SLOTSIZE as usize;
        drop(reader);
        let mut image = bootstrap.clone();
        assert_eq!(
            (image[inode_at] >> 1) & 7,
            EROFS_INODE_COMPRESSED_FULL as u8
        );
        image[inode_at] = (image[inode_at] & !0x0e) | (3 << 1);
        let report = check(&image);
        assert_eq!(report.stats.other_layout_files, 1);
        assert!(report
            .validate()
            .unwrap_err()
            .to_string()
            .contains("1 file(s) use a data layout"));
    }

    #[test]
    fn resolve_bootstrap_blob_dir_by_full_blob_digest_only() {
        let dir = tempdir().unwrap();
        let (full_blob_digest, data_blob_digest) = write_minimal_blob(dir.path());

        let full_blob_info = RawBlobInfo {
            blob_index: 1,
            blob_id: full_blob_digest,
            blocks: 1,
            mapped_blkaddr: 0,
        };
        let resolved = resolve_blobs(
            ImageKind::Bootstrap,
            Path::new("bootstrap.boot"),
            Some(dir.path()),
            &[full_blob_info],
        )
        .unwrap();
        let resolved_blob = resolved.get(&1).unwrap();

        assert_eq!(resolved_blob.slot_sha256_kind, SlotSha256Kind::Blob);
        assert_eq!(resolved_blob.blob_sha256, full_blob_digest);
        assert!(resolved_blob.verified);

        let data_blob_info = RawBlobInfo {
            blob_index: 2,
            blob_id: data_blob_digest,
            blocks: 1,
            mapped_blkaddr: 0,
        };
        let resolved = resolve_blobs(
            ImageKind::Bootstrap,
            Path::new("bootstrap.boot"),
            Some(dir.path()),
            &[data_blob_info],
        )
        .unwrap();

        assert!(!resolved.contains_key(&2));
    }

    #[test]
    fn resolve_blobs_reports_incremental_blob_metadata_flag() {
        let dir = tempdir().unwrap();
        let (full_blob_digest, _) = write_minimal_blob_with_kind(dir.path(), BlobKind::Incremental);
        let blob_info = RawBlobInfo {
            blob_index: 1,
            blob_id: full_blob_digest,
            blocks: 1,
            mapped_blkaddr: 0,
        };
        let resolved = resolve_blobs(
            ImageKind::Bootstrap,
            Path::new("bootstrap.boot"),
            Some(dir.path()),
            &[blob_info],
        )
        .unwrap();
        let metadata = resolved.get(&1).unwrap().blob_metadata.as_ref().unwrap();
        assert!(metadata.is_incremental);
        assert!(!metadata.is_ondemand);
    }

    #[test]
    fn reader_rejects_data_only_blobs_as_standalone() {
        for (kind, expected) in [
            (BlobKind::Incremental, "incremental blob"),
            (BlobKind::Ondemand, "ondemand blob"),
        ] {
            let dir = tempdir().unwrap();
            let (full_blob_digest, _) = write_minimal_blob_with_kind(dir.path(), kind);
            let blob_path = dir.path().join(hex::encode(full_blob_digest));
            let err = ErofsReader::open_blob(
                &blob_path,
                None,
                None,
                Arc::new(Metrics::new()),
                nydus_core::CacheOptions::default(),
            )
            .err()
            .expect("data-only blob must be rejected");
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    fn write_minimal_blob(dir: &Path) -> ([u8; EROFS_BLOB_ID_SIZE], [u8; EROFS_BLOB_ID_SIZE]) {
        write_minimal_blob_with_kind(dir, BlobKind::Full)
    }

    #[derive(Clone, Copy)]
    enum BlobKind {
        Full,
        Incremental,
        Ondemand,
    }

    fn write_minimal_blob_with_kind(
        dir: &Path,
        kind: BlobKind,
    ) -> ([u8; EROFS_BLOB_ID_SIZE], [u8; EROFS_BLOB_ID_SIZE]) {
        let data = [0x5au8; EROFS_BLOCK_SIZE as usize];
        let blob_metadata = match kind {
            BlobKind::Full => metadata::single_chunk_group(&data),
            BlobKind::Incremental => metadata::single_chunk_group_upper(&data),
            BlobKind::Ondemand => metadata::single_chunk_group_ondemand(&data, 1),
        };
        let full_blob_id = FullBlob::new(&data)
            .without_bootstrap()
            .with_blob_metadata(&blob_metadata)
            .save_in(dir);
        (full_blob_id, Sha256::digest(data).into())
    }

    /// Builds a chunked, uncompressed image with fingerprints from a small
    /// tree: a file, a file in a subdirectory, an empty file and a symlink.
    fn fingerprinted_image(dir: &Path) -> (Vec<u8>, PathBuf) {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};

        let source = dir.join("source");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("file"), b"fingerprint me\n").unwrap();
        fs::write(source.join("sub").join("nested"), b"nested content\n").unwrap();
        fs::write(source.join("empty"), b"").unwrap();
        std::os::unix::fs::symlink("file", source.join("link")).unwrap();

        let options = BuildImageOptions::new(
            source,
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Plain, 0)
        .unwrap()
        .with_fingerprint(true);
        let mut blob = Vec::new();
        let layer = build_image(&options, &mut blob).unwrap();
        let blob_path = dir.join(hex::encode(layer.full_blob_digest));
        fs::write(&blob_path, &blob).unwrap();
        (layer.standalone_bootstrap.unwrap(), blob_path)
    }

    #[test]
    fn fingerprint_check_reports_the_contract_and_verifies_a_bootstrap() {
        use nydus_format::erofs::EROFS_FINGERPRINT_XATTR_NAME;

        let dir = tempdir().unwrap();
        let (bootstrap, _blob) = fingerprinted_image(dir.path());
        let path = dir.path().join("image.boot");
        fs::write(&path, &bootstrap).unwrap();

        let mut report = check_image(ImageKind::Bootstrap, &path, None).unwrap();
        assert_eq!(
            report.fingerprint_name.as_deref(),
            Some(EROFS_FINGERPRINT_XATTR_NAME)
        );
        // The empty file and the symlink carry none and are not required to.
        assert_eq!(report.stats.fingerprint_required_files, 2);
        assert_eq!(report.stats.fingerprint_files, 2);
        assert_eq!(report.fingerprint_coverage(), Some(1.0));
        assert!(report.validate().is_ok());

        verify_fingerprints(ImageKind::Bootstrap, &path, &mut report).unwrap();
        assert_eq!(report.stats.fingerprint_unverifiable, 2);
    }

    #[test]
    fn fingerprint_check_verifies_a_full_blob_and_rejects_tampered_data() {
        let dir = tempdir().unwrap();
        let (_bootstrap, blob_path) = fingerprinted_image(dir.path());

        let mut report = check_image(ImageKind::Blob, &blob_path, None).unwrap();
        verify_fingerprints(ImageKind::Blob, &blob_path, &mut report).unwrap();
        assert_eq!(report.stats.fingerprint_unverifiable, 0);

        // Tampered file data no longer verifies: the blob itself fails to
        // open, or the recomputed digest differs from the stored one.
        let mut blob = fs::read(&blob_path).unwrap();
        let at = blob
            .windows(b"fingerprint me".len())
            .position(|window| window == b"fingerprint me")
            .expect("file data in the blob");
        blob[at] ^= 1;
        fs::write(&blob_path, blob).unwrap();

        let mut report = check_image(ImageKind::Blob, &blob_path, None).unwrap();
        let err = verify_fingerprints(ImageKind::Blob, &blob_path, &mut report)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("fingerprint mismatch") || err.contains("failed to open nydus blob"),
            "{err}"
        );
    }

    #[test]
    fn fingerprint_verification_rejects_a_missing_contract() {
        use crate::build::{build_image, BuildImageOptions};
        use nydus_format::erofs::{
            EROFS_FEATURE_COMPAT_ISHARE_XATTRS, EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES,
        };

        let dir = tempdir().unwrap();
        let (bootstrap, _blob) = fingerprinted_image(dir.path());
        let path = dir.path().join("image.boot");
        fs::write(&path, &bootstrap).unwrap();

        // An image built without fingerprints has no name or coverage to
        // report and fails the contract at the superblock.
        let plain = dir.path().join("plain");
        fs::create_dir(&plain).unwrap();
        fs::write(plain.join("file"), b"plain").unwrap();
        let options = BuildImageOptions::new(
            plain,
            1 << 20,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap();
        let mut blob = Vec::new();
        let layer = build_image(&options, &mut blob).unwrap();
        let plain_boot = dir.path().join("plain.boot");
        fs::write(&plain_boot, layer.standalone_bootstrap.unwrap()).unwrap();
        let mut report = check_image(ImageKind::Bootstrap, &plain_boot, None).unwrap();
        assert!(report.fingerprint_name.is_none());
        assert_eq!(report.fingerprint_coverage(), None);
        assert!(report.validate().is_ok());
        let err = verify_fingerprints(ImageKind::Bootstrap, &plain_boot, &mut report)
            .unwrap_err()
            .to_string();
        assert!(err.contains("COMPAT_ISHARE_XATTRS"), "{err}");

        // The remaining superblock rules, on a fingerprinted report.
        let check = |mutate: &dyn Fn(&mut ErofsSuperblock)| {
            let mut report = check_image(ImageKind::Bootstrap, &path, None).unwrap();
            mutate(&mut report.superblock);
            verify_fingerprints(ImageKind::Bootstrap, &path, &mut report)
                .unwrap_err()
                .to_string()
        };
        let err = check(&|sb| {
            sb.feature_incompat =
                (sb.feature_incompat() & !EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES).to_le_bytes();
        });
        assert!(err.contains("INCOMPAT_XATTR_PREFIXES"), "{err}");
        let err = check(&|sb| sb.xattr_prefix_count = 0);
        assert!(err.contains("no long xattr prefix table entries"), "{err}");
        let err = check(&|sb| sb.ishare_xattr_prefix_id = 9);
        assert!(err.contains("out of range"), "{err}");
        let err = check(&|sb| {
            sb.feature_compat =
                (sb.feature_compat() & !EROFS_FEATURE_COMPAT_ISHARE_XATTRS).to_le_bytes();
        });
        assert!(err.contains("COMPAT_ISHARE_XATTRS"), "{err}");
    }

    #[test]
    fn fingerprint_contract_counts_missing_files() {
        use nydus_format::erofs::EROFS_FINGERPRINT_XATTR_NAME;

        let dir = tempdir().unwrap();
        let (bootstrap, _blob) = fingerprinted_image(dir.path());
        let path = dir.path().join("image.boot");
        fs::write(&path, &bootstrap).unwrap();

        let mut report = check_image(ImageKind::Bootstrap, &path, None).unwrap();
        report.stats.fingerprint_files -= 1;
        assert_eq!(report.fingerprint_coverage(), Some(0.5));
        let err = report.validate().unwrap_err().to_string();
        assert!(
            err.contains("missing the ishare fingerprint xattr"),
            "{err}"
        );
        let err = verify_fingerprints(ImageKind::Bootstrap, &path, &mut report)
            .unwrap_err()
            .to_string();
        assert!(err.contains("1 of 2 regular file(s) are missing"), "{err}");

        // An image without the prefix is not held to the requirement.
        report.fingerprint_name = None;
        assert!(report.validate().is_ok());
        report.fingerprint_name = Some(EROFS_FINGERPRINT_XATTR_NAME.to_vec());
        report.stats.fingerprint_required_files = 0;
        report.stats.fingerprint_files = 0;
        assert_eq!(report.fingerprint_coverage(), Some(1.0));
    }

    #[test]
    fn sha256_writer_streams_into_the_digest() {
        let mut writer = Sha256Writer(Sha256::new());
        writer.write_all(b"ab").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"c").unwrap();
        let got = writer.0.finalize();
        assert_eq!(got.as_slice(), Sha256::digest(b"abc").as_slice());
    }
}
