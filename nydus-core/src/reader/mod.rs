pub(crate) mod data;
mod metadata;
mod z_cache;

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use memmap2::Mmap;

use nydus_backend::{Backend, Local, ReadKind};
use nydus_format::blob::{BlobFooter, BlobMetadata};
use nydus_format::erofs::{
    ErofsDeviceSlot, ErofsSuperblock, ZErofsComprCfgs, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE,
    EROFS_DEVICESLOT_SIZE, EROFS_SB_BASE_SIZE, EROFS_SLOTSIZE, EROFS_SUPER_OFFSET,
};
use nydus_storage::cache::{BlobCaches, CacheOptions};
use nydus_storage::ondemand::OndemandRecorder;
use nydus_telemetry::metrics::Metrics;
use sha2::{Digest, Sha256};

/// Parsed directory entry (name must be owned since it is sliced from mmap).
pub struct RawDirEntry {
    pub nid: u64,
    pub file_type: u8,
    pub name: Vec<u8>,
}

impl RawDirEntry {
    /// Returns whether this entry is `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.name == b"." || self.name == b".."
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawBlobInfo {
    /// 1-based index of the blob in the bootstrap device table.
    pub blob_index: u16,
    pub blob_id: [u8; EROFS_BLOB_ID_SIZE],
    pub blocks: u64,
    pub mapped_blkaddr: u64,
}

/// Parse a `trusted.nydus.prefetch.blobs` xattr value such as `"2,5,1"` into an
/// ordered list of blob indexes, skipping empty, zero, or non-numeric tokens.
pub(crate) fn parse_prefetch_blobs_value(value: &[u8]) -> Vec<u16> {
    let text = match std::str::from_utf8(value) {
        Ok(text) => text,
        Err(_) => return Vec::new(),
    };
    text.split(',')
        .filter_map(|token| {
            let token = token.trim();
            if token.is_empty() {
                None
            } else {
                token.parse::<u16>().ok().filter(|id| *id != 0)
            }
        })
        .collect()
}

/// EROFS metadata reader with blob caches and bounded decoded-pcluster reuse.
///
/// Both the image and blob device are memory-mapped for zero-copy access.
/// On-disk structs are cast directly from the mapped memory.
pub struct ErofsReader {
    pub(crate) mmap: Mmap,
    blobs: Arc<BlobCaches>,
    z_pclusters: z_cache::PclusterCache,
    /// Memoised device table. Pre-populated by the open paths that already
    /// parse it; metadata-only readers fill it on first use.
    blob_infos: OnceLock<Vec<RawBlobInfo>>,
    image_offset: usize,
    pub(crate) sb_offset: usize,
}

impl ErofsReader {
    /// Open a nydus blob / bootstrap file for metadata-only inspection.
    pub fn open_metadata_only(path: &Path) -> io::Result<Self> {
        let mmap = Self::mmap_file(path, false)?;
        let (mmap, image_offset) = match Self::unpack_embedded_image(mmap, path)? {
            (mmap, Some(image_offset)) => (mmap, image_offset),
            (mmap, None) => (mmap, 0),
        };
        let sb_offset = image_offset
            .checked_add(EROFS_SUPER_OFFSET as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "superblock offset overflow")
            })?;
        let sb = Self::superblock_from(&mmap, sb_offset)?;
        Self::validate_superblock(sb)?;

        Ok(Self {
            mmap,
            blobs: Arc::new(BlobCaches::empty()),
            z_pclusters: z_cache::PclusterCache::default(),
            blob_infos: OnceLock::new(),
            image_offset,
            sb_offset,
        })
    }

    /// Open a self-contained full blob (`payload + bootstrap + blob meta +
    /// footer`): everything is served from the file itself, no remote
    /// backend is involved, and reads record into `metrics`. `cache_dir`,
    /// when given, caches the decoded chunk groups so repeat reads skip
    /// re-decoding from the blob; `ondemand_recorder`, when given, records
    /// on-demand chunk group accesses for `nydus optimize`; `options` is the
    /// `storage` section the caches follow.
    pub fn open_blob(
        blob_path: &Path,
        cache_dir: Option<&Path>,
        ondemand_recorder: Option<Arc<OndemandRecorder>>,
        metrics: Arc<Metrics>,
        options: CacheOptions,
    ) -> io::Result<Self> {
        let mmap = Self::mmap_file(blob_path, false)?;
        let (mmap, image_offset) = match Self::unpack_embedded_image(mmap, blob_path)? {
            (mmap, Some(image_offset)) => (mmap, image_offset),
            (_, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "nydus blob footer not found",
                ))
            }
        };
        let sb_offset = image_offset
            .checked_add(EROFS_SUPER_OFFSET as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "superblock offset overflow")
            })?;
        let sb = Self::superblock_from(&mmap, sb_offset)?;
        Self::validate_superblock(sb)?;

        let blob_infos = Self::blob_infos_from(&mmap, sb_offset)?;
        let blob_dir = blob_path.parent().unwrap_or_else(|| Path::new("."));
        let backend: Arc<dyn Backend> = match blob_infos.as_slice() {
            [info] => Arc::new(Local::from_full_blob(info.blob_id, blob_path, metrics)?),
            _ => Arc::new(Local::new(blob_dir.to_path_buf(), metrics)),
        };
        let blobs = BlobCaches::new(
            blob_infos
                .iter()
                .map(|info| (info.blob_index, info.blob_id)),
            backend,
            cache_dir,
            ondemand_recorder,
            options,
        )?;

        Ok(Self {
            mmap,
            blobs: Arc::new(blobs),
            z_pclusters: z_cache::PclusterCache::default(),
            blob_infos: OnceLock::from(blob_infos),
            image_offset,
            sb_offset,
        })
    }

    /// Open a standalone bootstrap whose blob data is served by `backend`
    /// through per-blob caches under `cache_dir` (a temporary directory when
    /// `None`) following `options`. `ondemand_recorder`, when given, records
    /// on-demand chunk group accesses for `nydus optimize`.
    pub fn open_bootstrap(
        bootstrap_path: &Path,
        backend: Arc<dyn Backend>,
        cache_dir: Option<&Path>,
        ondemand_recorder: Option<Arc<OndemandRecorder>>,
        options: CacheOptions,
    ) -> io::Result<Self> {
        let mmap = Self::mmap_file(bootstrap_path, true)?;
        let sb_offset = EROFS_SUPER_OFFSET as usize;
        let sb = Self::superblock_from(&mmap, sb_offset)?;
        Self::validate_superblock(sb)?;

        let blob_infos = Self::blob_infos_from(&mmap, sb_offset)?;

        let blobs = BlobCaches::new(
            blob_infos
                .iter()
                .map(|info| (info.blob_index, info.blob_id)),
            backend,
            cache_dir,
            ondemand_recorder,
            options,
        )?;

        Ok(Self {
            mmap,
            blobs: Arc::new(blobs),
            z_pclusters: z_cache::PclusterCache::default(),
            blob_infos: OnceLock::from(blob_infos),
            image_offset: 0,
            sb_offset,
        })
    }

    fn mmap_file(path: &Path, readahead: bool) -> io::Result<Mmap> {
        let file = fs::File::open(path)?;
        let mmap = unsafe { memmap2::MmapOptions::new().map(&file) }?;
        // Readahead is only for standalone bootstraps: a few MiB that every
        // metadata operation resolves against, so the read is started up front
        // and a cold folio costs a minor fault instead of disk I/O. WILLNEED
        // fills the page cache without mapping the pages, so unlike populate
        // only the metadata actually touched counts toward RSS. Full blobs
        // must NOT be read ahead — they carry the entire data region, and
        // pulling in a multi-GiB blob just to read its metadata tail is
        // wasted I/O (as `nydus merge` over large layers showed).
        if readahead {
            let _ = mmap.advise(memmap2::Advice::WillNeed);
        }
        Ok(mmap)
    }

    /// Resolve the EROFS image inside `mmap`: `(mmap, None)` for a bare
    /// bootstrap without a footer, `(mmap, Some(offset))` for a full blob
    /// with a raw embedded bootstrap, and a file-backed read-only mapping
    /// holding the decompressed bytes (offset 0) when the footer declares the
    /// bootstrap region zstd-compressed.
    fn unpack_embedded_image(mmap: Mmap, source_path: &Path) -> io::Result<(Mmap, Option<usize>)> {
        if !mmap
            .last_chunk::<{ BlobFooter::SIZE }>()
            .is_some_and(|tail| BlobFooter::has_magic(tail))
        {
            return Ok((mmap, None));
        }
        let footer = BlobFooter::from_blob_bytes(&mmap).map_err(io::Error::other)?;
        if !footer.is_raw_device() {
            let start = usize::try_from(footer.blob_metadata_offset()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "blob metadata offset too large")
            })?;
            let len = usize::try_from(footer.blob_metadata_size()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "blob metadata size too large")
            })?;
            let end = start.checked_add(len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "blob metadata range overflow")
            })?;
            let metadata = mmap.get(start..end).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "blob metadata beyond blob end",
                )
            })?;
            let (incremental, ondemand) =
                BlobMetadata::artifact_features_from_bytes(metadata).map_err(io::Error::other)?;
            if incremental {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incremental blob is not mountable as a standalone image; use a bootstrap with parent blobs",
                ));
            }
            if ondemand {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ondemand blob is not mountable as a standalone image; use the rewritten bootstrap with source blobs",
                ));
            }
        }

        let bootstrap_offset = usize::try_from(footer.bootstrap_offset()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "bootstrap offset too large")
        })?;
        // `from_blob_bytes` anchored the layout, so the region lies within `mmap`.
        let region = &mmap[bootstrap_offset..bootstrap_offset + footer.bootstrap_size() as usize];
        if crc32c::crc32c(region) != footer.bootstrap_crc32() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nydus bootstrap crc32 mismatch",
            ));
        }

        let Some(compressed_size) = footer.bootstrap_compressed_size() else {
            return Ok((mmap, Some(bootstrap_offset)));
        };
        let compressed_size = usize::try_from(compressed_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bootstrap frame too large"))?;
        let end = bootstrap_offset
            .checked_add(compressed_size)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "bootstrap region overflow")
            })?;
        if end > mmap.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "compressed bootstrap region beyond blob end",
            ));
        }

        let compressed = &mmap[bootstrap_offset..end];
        let unpacked = Self::decompress_bootstrap_to_mmap(compressed, source_path)?;
        Ok((unpacked, Some(0)))
    }

    /// Stream-decompress an embedded zstd bootstrap into an unlinked temp
    /// file and map it read-only, so the image sits in reclaimable page cache
    /// rather than anonymous memory. The blob's own directory is tried first,
    /// then the system temp dir; with neither writable the bytes go to an
    /// anonymous mapping.
    fn decompress_bootstrap_to_mmap(compressed: &[u8], source_path: &Path) -> io::Result<Mmap> {
        let temp_file = source_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .and_then(|dir| tempfile::tempfile_in(dir).ok())
            .or_else(|| tempfile::tempfile().ok());
        let Some(mut file) = temp_file else {
            let decoded = zstd::stream::decode_all(compressed)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let mut anon = memmap2::MmapOptions::new().len(decoded.len()).map_anon()?;
            anon.copy_from_slice(&decoded);
            return anon.make_read_only();
        };

        let mut decoder = zstd::stream::Decoder::with_buffer(compressed)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut writer = io::BufWriter::with_capacity(64 * 1024, &mut file);
        let decoded_len = io::copy(&mut decoder, &mut writer)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        writer.flush()?;
        drop(writer);
        if decoded_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed bootstrap is empty",
            ));
        }

        // SAFETY: the temp file is unlinked and only this process holds it,
        // so nothing can truncate or rewrite it while it is mapped.
        unsafe { memmap2::MmapOptions::new().map(&file) }
    }

    fn superblock_from(mmap: &[u8], sb_offset: usize) -> io::Result<&ErofsSuperblock> {
        let end = sb_offset + EROFS_SB_BASE_SIZE;
        if mmap.len() < end {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "image too small for superblock",
            ));
        }
        ErofsSuperblock::from_bytes(&mmap[sb_offset..])
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    /// Validate the superblock; see [`ErofsSuperblock::validate`] for the
    /// supported-incompat contract (single source of truth).
    fn validate_superblock(sb: &ErofsSuperblock) -> io::Result<()> {
        sb.validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    fn blob_infos_from(mmap: &[u8], sb_offset: usize) -> io::Result<Vec<RawBlobInfo>> {
        let sb = Self::superblock_from(mmap, sb_offset)?;
        let mut infos = Vec::with_capacity(sb.extra_devices() as usize);
        for index in 0..sb.extra_devices() as usize {
            let slot = Self::device_slot_from(mmap, sb_offset, index)?;
            infos.push(RawBlobInfo {
                blob_index: index as u16 + 1,
                blob_id: slot.blob_id().map_err(io::Error::other)?,
                blocks: slot.blocks(),
                mapped_blkaddr: slot.mapped_blkaddr(),
            });
        }
        Ok(infos)
    }

    fn device_slot_from(
        mmap: &[u8],
        sb_offset: usize,
        index: usize,
    ) -> io::Result<&ErofsDeviceSlot> {
        let sb = Self::superblock_from(mmap, sb_offset)?;
        if sb.extra_devices() == 0 || index >= sb.extra_devices() as usize {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "blob device slot not found in bootstrap",
            ));
        }

        let image_offset = sb_offset - EROFS_SUPER_OFFSET as usize;
        let slot_offset = image_offset
            + sb.devt_slotoff() as usize * EROFS_DEVICESLOT_SIZE
            + index * EROFS_DEVICESLOT_SIZE;
        let slot_end = slot_offset + EROFS_DEVICESLOT_SIZE;
        if slot_end > mmap.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "device slot out of bounds",
            ));
        }

        ErofsDeviceSlot::from_bytes(&mmap[slot_offset..])
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    /// Get a zero-copy reference to the on-disk superblock.
    pub fn superblock(&self) -> &ErofsSuperblock {
        ErofsSuperblock::from_bytes(&self.mmap[self.sb_offset..])
            .expect("superblock bounds were checked when the image was opened")
    }

    /// The z_erofs compression configs (COMPR_CFGS records after the
    /// superblock), or `None` for images without compressed data.
    pub fn z_compr_cfgs(&self) -> io::Result<Option<ZErofsComprCfgs>> {
        let sb = self.superblock();
        let Some(algs) = sb.available_compr_algs() else {
            return Ok(None);
        };
        let bytes = self.mmap_slice(
            EROFS_SUPER_OFFSET as usize + sb.size(),
            ZErofsComprCfgs::MAX_SIZE,
        )?;
        let (cfgs, _) = ZErofsComprCfgs::from_bytes(bytes, algs)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some(cfgs))
    }

    /// Hashes mapped image metadata, excluding the blob payload.
    /// Raw full blobs include the metadata tail and footer; compressed
    /// bootstraps use the decoded mapping.
    pub fn image_digest(&self) -> [u8; EROFS_BLOB_ID_SIZE] {
        Sha256::digest(&self.mmap[self.image_offset..]).into()
    }

    pub fn blob_infos(&self) -> io::Result<&[RawBlobInfo]> {
        if let Some(infos) = self.blob_infos.get() {
            return Ok(infos);
        }
        let infos = Self::blob_infos_from(&self.mmap, self.sb_offset)?;
        Ok(self.blob_infos.get_or_init(|| infos))
    }

    /// The storage-side cache set shared with the read and prefetch paths,
    /// e.g. to construct a [`nydus_storage::prefetch::BlobPrefetcher`].
    pub fn blob_caches(&self) -> Arc<BlobCaches> {
        self.blobs.clone()
    }

    /// The metrics of the image: the backend's, which the caches and the
    /// prefetch record into too, and the filesystem above the reader should.
    pub fn metrics(&self) -> &Arc<Metrics> {
        self.blobs.metrics()
    }

    /// The (lazily opened) blob cache for the blob identified by `blob_index`,
    /// shared with the read and prefetch paths.
    pub(crate) fn blob_cache(
        &self,
        blob_index: u16,
    ) -> io::Result<std::sync::Arc<dyn nydus_storage::cache::BlobCache>> {
        self.blobs.cache(blob_index, ReadKind::Ondemand)
    }

    /// Return whether the blob identified by `blob_index` is an "ondemand"
    /// blob (an ondemand blob produced by `nydus optimize`). Opens the blob
    /// cache, which reads the local blob meta but performs no data prefetch.
    pub fn is_ondemand(&self, blob_index: u16) -> io::Result<bool> {
        self.blobs.is_ondemand(blob_index)
    }

    /// Prefetch every chunk group of the blob identified by `blob_index`
    /// with up to `workers` concurrent batch fetches. A non-zero `timeout`
    /// bounds the whole blob's prefetch.
    pub fn prefetch_blob(
        &self,
        blob_index: u16,
        workers: usize,
        timeout: std::time::Duration,
    ) -> io::Result<()> {
        self.blobs
            .prefetch_blob(blob_index, workers, timeout, &AtomicBool::new(false))
    }

    /// Returns all blob indexes ordered for prefetch: blobs listed in the root
    /// prefetch xattr first (in declared order, deduplicated, filtered to
    /// existing blobs), followed by the remaining blob indexes in ascending order.
    pub fn prefetch_blob_indexes(&self) -> Vec<u16> {
        let mut blob_indexes = Vec::new();
        let mut seen = HashSet::new();
        for blob_index in self.read_prefetch_order() {
            if self.blobs.contains(blob_index) && seen.insert(blob_index) {
                blob_indexes.push(blob_index);
            }
        }

        let mut remaining: Vec<u16> = self
            .blobs
            .indexes()
            .filter(|id| !seen.contains(id))
            .collect();
        remaining.sort_unstable();
        blob_indexes.extend(remaining);
        blob_indexes
    }

    /// Ordered blob indexes from the root `trusted.nydus.prefetch.blobs` xattr,
    /// unfiltered. Empty when the xattr is missing or unreadable.
    pub fn read_prefetch_order(&self) -> Vec<u16> {
        let root_nid = self.superblock().root_nid();
        let inode = match self.inode(root_nid) {
            Ok(inode) => inode,
            Err(_) => return Vec::new(),
        };

        let xattrs = match self.read_xattrs(root_nid, &inode) {
            Ok(xattrs) => xattrs,
            Err(_) => return Vec::new(),
        };

        xattrs
            .iter()
            .find(|entry| entry.is_nydus_prefetch_blobs())
            .map_or_else(Vec::new, |entry| parse_prefetch_blobs_value(&entry.value))
    }

    pub(crate) fn mmap_slice(&self, offset: usize, len: usize) -> io::Result<&[u8]> {
        let mapped_offset = self
            .image_offset
            .checked_add(offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "image offset overflow"))?;
        let end = mapped_offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset + len overflow"))?;
        if end > self.mmap.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "mmap read out of bounds: offset={}, len={}, mmap_len={}",
                    mapped_offset,
                    len,
                    self.mmap.len()
                ),
            ));
        }
        Ok(&self.mmap[mapped_offset..end])
    }

    pub(crate) fn read_blob_into(
        &self,
        blob_index: u16,
        blob_offset: u64,
        chunk_off: u64,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let cache = self
            .blobs
            .try_cache(blob_index, ReadKind::Ondemand)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("blob {blob_index} not available"),
                )
            })??;
        let absolute_offset = blob_offset.checked_add(chunk_off).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "blob read offset overflow")
        })?;
        cache.read_at(absolute_offset, dst)
    }

    pub(crate) fn write_blob_to(
        &self,
        blob_index: u16,
        blob_offset: u64,
        chunk_off: u64,
        len: usize,
        writer: &mut dyn Write,
    ) -> io::Result<()> {
        let cache = self
            .blobs
            .try_cache(blob_index, ReadKind::Ondemand)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("blob {blob_index} not available"),
                )
            })??;
        let absolute_offset = blob_offset.checked_add(chunk_off).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "blob write offset overflow")
        })?;
        cache.write_data_to(absolute_offset, len, writer)
    }

    /// Returns the offset of the inode `nid` in the bootstrap, an error when
    /// it overflows.
    pub(crate) fn nid_to_offset(&self, nid: u64) -> io::Result<usize> {
        nid.checked_mul(EROFS_SLOTSIZE as u64)
            .and_then(|offset| {
                offset
                    .checked_add(self.superblock().meta_blkaddr() as u64 * EROFS_BLOCK_SIZE as u64)
            })
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("inode offset of nid {nid} overflows"),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::parse_prefetch_blobs_value;

    #[test]
    fn parse_prefetch_blobs_value_keeps_order_and_skips_invalid_tokens() {
        assert_eq!(parse_prefetch_blobs_value(b"2,5,1"), vec![2, 5, 1]);
        assert_eq!(
            parse_prefetch_blobs_value(b" 3 , ,4, 0 ,x,7"),
            vec![3, 4, 7]
        );
        assert_eq!(parse_prefetch_blobs_value(b""), Vec::<u16>::new());
        assert_eq!(parse_prefetch_blobs_value(b"0,0"), Vec::<u16>::new());
    }
}
