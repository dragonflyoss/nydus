use nydus_backend::{Backend, ReadKind};
use nydus_format::blob::{BlobMetadata, BlobMetadataChunkGroupExtent};
use nydus_format::erofs::EROFS_BLOCK_SIZE;
use nydus_format::utils::SHA256_DIGEST_SIZE;
use nydus_telemetry::metrics::WriteKind;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::marker::PhantomData;
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::chunk_group_map::{current_boot_tag, ChunkGroupMap};
use crate::io::{pread_aligned, pwrite_all, AlignedBuf, DIRECT_ALIGN};
use crate::ondemand::OndemandRecorder;

use super::chunk_group_lock::ChunkGroupLocks;
use super::gc_lock::GcLock;
use super::remote::copy_group_chunks;
use super::{
    cached_chunk_group_is_intact, plan_prefetch_batches, validate_decoded_chunk_group,
    write_failure_reason, BlobCache, CacheOptions, CacheWriteFailure, ChunkGroupBuffers,
    ChunkGroupReader,
};

/// The interval between two attempts to take the prefetch lock.
const PREFETCH_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// The longest wait for the prefetch lock another process holds, after which
/// the prefetch runs without it.
const PREFETCH_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// The most times the prefetch lock file is opened again after cache GC
/// removed it.
const MAX_PREFETCH_LOCK_REOPENS: usize = 8;

/// Prefix of temporary files used to publish a blob meta into the cache; stale
/// ones left by a crash are swept by cache GC.
const BLOB_METADATA_TEMP_PREFIX: &str = ".blob-meta-";

/// The zeros written into the gaps between the chunks of a run.
static ZERO_BLOCK: [u8; EROFS_BLOCK_SIZE as usize] = [0u8; EROFS_BLOCK_SIZE as usize];

/// The blob cache on local disk: a sparse data file mirroring the blob's
/// padded address space, filled chunk group by chunk group from the backend,
/// with a ready bit per chunk group shared by the processes using the cache
/// directory.
///
/// ```text
/// <cache_dir>/<blob>.blob.meta      chunk groups, chunks and digests
/// <cache_dir>/<blob>.blob.data      chunk group i at its logical range
/// <cache_dir>/<blob>.group.map      ready bit of chunk group i, its fetch claim at byte i
/// <cache_dir>/<blob>.prefetch.lock  held by the process prefetching the blob
/// ```
pub struct LocalBlobCache {
    /// The id the backend reads the blob by.
    blob_id: [u8; SHA256_DIGEST_SIZE],

    /// The index of the blob in the image, which the ondemand record names.
    blob_index: u32,

    /// The blob meta.
    blob_metadata: BlobMetadata,

    /// The ready bit of each chunk group.
    chunk_group_map: ChunkGroupMap,

    /// The claims that keep processes from fetching the same chunk group.
    chunk_group_locks: ChunkGroupLocks,

    /// Whether each chunk group is in the ondemand record, so a read takes the
    /// record lock once per chunk group.
    recorded_chunk_groups: Box<[AtomicBool]>,

    /// The path of the data file.
    data_path: PathBuf,

    /// The data file, held open for the cache's lifetime: a file removed and
    /// created again at the path would otherwise inherit the ready bits of the
    /// old one, and [`Self::ensure_data_file_linked`] stops publishing into a
    /// removed one. It is the only handle on the file: the cache's own reads
    /// and writes and the `cache_fd()` consumers (fileio, NBD, ublk,
    /// userfaultfd) all go through it, so none of them can bypass the
    /// `direct_io` setting.
    data_file: File,

    /// Whether `data_file` is open with `O_DIRECT`: requested through
    /// `cache_direct_io` and supported by the cache directory's filesystem.
    /// Direct I/O keeps the raw cache bytes out of the page cache. It is
    /// cleared if the filesystem rejects a direct write, see
    /// [`Self::reopen_buffered`].
    direct_io: AtomicBool,

    /// The path of the prefetch lock file.
    prefetch_lock_path: PathBuf,

    /// The backend the chunk groups are fetched from.
    backend: Arc<dyn Backend>,

    /// The ondemand record of the image, if any.
    ondemand_recorder: Option<Arc<OndemandRecorder>>,

    /// The fill in flight of each chunk group; one fill covers its window.
    inflight: Mutex<HashMap<usize, Arc<Flight>>>,

    /// The fetch size and checksum options.
    options: CacheOptions,

    /// Whether reads are served from the backend, the data file refusing writes.
    uncached: AtomicBool,

    /// Shared cache GC lock guarding this blob's cache files for the cache's
    /// lifetime, `None` when `cache_dir` is read-only.
    _gc_lock: Option<Arc<GcLock>>,
}

/// Implements the local disk blob cache.
impl LocalBlobCache {
    /// Opens the blob's cache under `cache_dir`, fetching the blob meta as an
    /// on-demand read when the directory lacks it.
    pub fn open(
        blob_id: [u8; SHA256_DIGEST_SIZE],
        blob_index: u32,
        cache_dir: &Path,
        backend: Arc<dyn Backend>,
        options: CacheOptions,
    ) -> io::Result<Self> {
        Self::open_with_ondemand_recorder(
            blob_id,
            blob_index,
            cache_dir,
            backend,
            None,
            ReadKind::Ondemand,
            options,
            None,
        )
    }

    /// Opens the blob's cache, recording reads to `ondemand_recorder`, fetching
    /// a missing blob meta as a `kind` read, and reusing a caller-held
    /// `gc_lock` when provided (otherwise acquiring one for the cache's
    /// lifetime).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_ondemand_recorder(
        blob_id: [u8; SHA256_DIGEST_SIZE],
        blob_index: u32,
        cache_dir: &Path,
        backend: Arc<dyn Backend>,
        ondemand_recorder: Option<Arc<OndemandRecorder>>,
        kind: ReadKind,
        options: CacheOptions,
        gc_lock: Option<Arc<GcLock>>,
    ) -> io::Result<Self> {
        fs::create_dir_all(cache_dir)?;
        let hex = hex::encode(backend.full_blob_id(&blob_id)?);
        let gc_lock = match gc_lock {
            Some(lock) => Some(lock),
            None => match GcLock::acquire(cache_dir, &hex) {
                Ok(lock) => Some(Arc::new(lock)),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    warn!(
                        "cache dir {} is not writable for gc lock {hex}, continuing unlocked: {err}",
                        cache_dir.display()
                    );
                    None
                }
                Err(err) => return Err(err),
            },
        };
        let path = |suffix: &str| cache_dir.join(format!("{hex}{suffix}"));

        let blob_metadata = Self::load_or_fetch_blob_metadata(
            blob_id,
            cache_dir,
            &path(BlobMetadata::SUFFIX),
            &backend,
            kind,
        )?;
        let chunk_group_map_path = path(".group.map");
        let chunk_group_map_existed = chunk_group_map_path.exists();
        let chunk_group_map =
            ChunkGroupMap::open(&chunk_group_map_path, blob_metadata.chunk_group_count())?;
        let data_path = path(".blob.data");
        // Creates and sizes the file; the handle it returns is replaced below
        // by one opened with the configured I/O mode.
        Self::open_data_file(
            &chunk_group_map,
            &data_path,
            blob_metadata.logical_size(),
            chunk_group_map_existed,
        )?;
        let (data_file, direct_io) = Self::open_data_handle(&data_path, options.cache_direct_io)?;
        let recorded_chunk_groups = (0..blob_metadata.chunk_group_count())
            .map(|_| AtomicBool::new(false))
            .collect();

        Ok(Self {
            blob_id,
            blob_index,
            blob_metadata,
            chunk_group_map,
            // Claim chunk group i by locking byte i of the group map file: the
            // locked bytes and the stored bits are unrelated.
            chunk_group_locks: ChunkGroupLocks::new(chunk_group_map_path),
            recorded_chunk_groups,
            data_path,
            data_file,
            direct_io: AtomicBool::new(direct_io),
            prefetch_lock_path: path(".prefetch.lock"),
            backend,
            ondemand_recorder,
            inflight: Mutex::new(HashMap::new()),
            options,
            uncached: AtomicBool::new(false),
            _gc_lock: gc_lock,
        })
    }

    /// Loads the blob meta kept at `blob_metadata_path`, fetching it from the
    /// backend as a `kind` read when there is none or it is invalid.
    fn load_or_fetch_blob_metadata(
        blob_id: [u8; SHA256_DIGEST_SIZE],
        cache_dir: &Path,
        blob_metadata_path: &Path,
        backend: &Arc<dyn Backend>,
        kind: ReadKind,
    ) -> io::Result<BlobMetadata> {
        // Map the file rather than read it, to keep it in the page cache rather
        // than private memory.
        let map_blob_metadata = || {
            let file = File::open(blob_metadata_path)?;

            // SAFETY: the file is only ever replaced by a rename, never rewritten.
            let mmap = unsafe { memmap2::Mmap::map(&file)? };
            BlobMetadata::from_bytes(mmap).map_err(io::Error::other)
        };

        let mut replace_existing = false;
        match map_blob_metadata() {
            Ok(blob_metadata) => return Ok(blob_metadata),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                replace_existing = true;
                warn!(
                    "cached blob meta {} is invalid, fetching it again: {err}",
                    blob_metadata_path.display()
                );
            }
        }

        let blob_metadata = match kind {
            ReadKind::Ondemand => backend.get_blob_metadata(&blob_id)?,
            ReadKind::Prefetch => backend.prefetch_blob_metadata(&blob_id)?,
        };

        // Create the temporary file with O_EXCL only after the backend fetch
        // succeeds, unique among the processes sharing the directory and
        // removed on an early return.
        let mut temp_file = tempfile::Builder::new()
            .prefix(BLOB_METADATA_TEMP_PREFIX)
            .suffix(".tmp")
            .tempfile_in(cache_dir)?;
        blob_metadata
            .write_to(temp_file.as_file_mut())
            .map_err(io::Error::other)?;

        if replace_existing {
            temp_file
                .persist(blob_metadata_path)
                .map_err(|err| err.error)?;
        } else {
            // Prefer `persist_noclobber` on cold creation so racing openers
            // share one published inode and one page-cache copy instead of
            // replacing each other's mappings. If an existing file turned out
            // invalid in the meantime, replace it atomically via `persist`.
            match temp_file.persist_noclobber(blob_metadata_path) {
                Ok(_) => {}
                Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(existing) = map_blob_metadata() {
                        return Ok(existing);
                    }
                    err.file
                        .persist(blob_metadata_path)
                        .map_err(|err| err.error)?;
                }
                Err(err) => return Err(err.error),
            }
        }

        map_blob_metadata()
    }

    /// Opens the data file, first clearing the ready bits of `chunk_group_map`
    /// when they cannot vouch for its bytes:
    ///
    /// - the file is missing: the cache is new, or the bytes the bits name are gone;
    /// - the file is not the size of the blob's address space;
    /// - the bits were published in an earlier boot: writeback reaches the disk on
    ///   no schedule, so a crash may have kept a bit and lost its bytes.
    ///
    /// Clearing keeps the bytes: an intact chunk group is checked and published
    /// again on its next read without a fetch. The checks run again under the
    /// map's reset lock, so after a restart only the first opener clears the bits,
    /// and the file is only created under that lock.
    fn open_data_file(
        chunk_group_map: &ChunkGroupMap,
        path: &Path,
        logical_size: u64,
        chunk_group_map_existed: bool,
    ) -> io::Result<File> {
        let boot_tag = current_boot_tag();
        let earlier_boot = || boot_tag.is_some_and(|tag| chunk_group_map.boot_tag() != tag);
        if let DataFile::Sized(file) = DataFile::open(path, logical_size)? {
            if !earlier_boot() {
                return Ok(file);
            }
        }

        let guard = chunk_group_map.lock_for_reset()?;

        // Check again: another process may have rebuilt the file or cleared the
        // bits while this one waited.
        let (file, reason) = match DataFile::open(path, logical_size)? {
            DataFile::Sized(file) if !earlier_boot() => return Ok(file),
            DataFile::Sized(file) => (file, "the machine restarted since they were published"),
            DataFile::Resized(file) => (file, "the cache data file was resized"),
            DataFile::Missing => (
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)?,
                "the cache data file is missing",
            ),
        };
        guard.reset();
        file.set_len(logical_size)?;
        if let Some(tag) = boot_tag {
            chunk_group_map.set_boot_tag(tag);
        }

        if chunk_group_map_existed {
            info!(
                "cleared the chunk group ready bits of {}: {reason}",
                path.display()
            );
        }

        Ok(file)
    }

    /// Opens the data file for reading and writing, with `O_DIRECT` when
    /// `direct` is requested. A filesystem without `O_DIRECT` support (e.g.
    /// tmpfs) rejects that open, in which case the file is opened buffered and
    /// the caller is told so.
    fn open_data_handle(path: &Path, direct: bool) -> io::Result<(File, bool)> {
        if direct {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)
            {
                Ok(file) => return Ok((file, true)),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                    ) =>
                {
                    warn!(
                        "cache data file {} does not support O_DIRECT ({err}); using buffered I/O",
                        path.display()
                    );
                }
                Err(err) => return Err(err),
            }
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(|file| (file, false))
    }

    /// Reads `dst.len()` bytes at `offset` from the data file. With
    /// `O_DIRECT` the read goes through an aligned window; a buffered read is
    /// issued as is.
    fn read_cache_data(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        if self.direct_io.load(Ordering::Acquire) {
            let buf = pread_aligned(self.data_file.as_raw_fd(), offset, dst.len())?;
            dst.copy_from_slice(&buf.as_slice()[..dst.len()]);
            Ok(())
        } else {
            self.data_file.read_exact_at(dst, offset)
        }
    }

    /// Replaces the `O_DIRECT` open file description behind `data_file` by a
    /// buffered one, after the filesystem rejected a direct write. `dup3`
    /// swaps the description behind the descriptor number itself, so every
    /// consumer holding the descriptor from [`Self::cache_fd`] switches with
    /// it; a read already in flight on the old description completes normally.
    fn reopen_buffered(&self) -> io::Result<()> {
        let buffered = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.data_path)?;
        // SAFETY: both descriptors are open and `dup3` does not take ownership
        // of either; `buffered` is closed when it is dropped here.
        let ret = unsafe {
            libc::dup3(
                buffered.as_raw_fd(),
                self.data_file.as_raw_fd(),
                libc::O_CLOEXEC,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        self.direct_io.store(false, Ordering::Release);
        Ok(())
    }

    /// Returns the blob meta: chunk groups, chunks, digests and compressor.
    pub fn blob_metadata(&self) -> &BlobMetadata {
        &self.blob_metadata
    }

    /// Returns chunk group `index` of the blob meta.
    fn chunk_group(&self, index: usize) -> BlobMetadataChunkGroupExtent {
        self.blob_metadata
            .chunk_group(index)
            .expect("chunk group index within the blob meta")
    }

    /// Returns the chunk groups overlapping the bytes `[offset, end)`.
    fn chunk_groups(&self, offset: u64, end: u64) -> io::Result<Range<usize>> {
        let index = |offset| {
            self.blob_metadata.chunk_group_index(offset).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "blob chunk group not found")
            })
        };

        Ok(index(offset)?..index(end - 1)? + 1)
    }

    /// Counts the chunk groups a read found in the cache, with their bytes.
    fn collect_read_metrics(&self, groups: Range<usize>) {
        let metrics = &self.backend.metrics().cache;
        for index in groups {
            metrics.collect_read_metrics(u64::from(self.chunk_group(index).uncompressed_size()));
        }
    }

    /// Fails when the data file was removed: writes through the descriptor
    /// still succeed but reach no other process, while the shared ready bits
    /// would advertise them.
    fn ensure_data_file_linked(&self) -> io::Result<()> {
        if self.data_file.metadata()?.nlink() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "cache data file was removed while in use: {}",
                    self.data_path.display()
                ),
            ));
        }

        Ok(())
    }

    /// Records each chunk group overlapping `[offset, offset + len)` in the
    /// ondemand record once, hit or miss, as the record names what the
    /// workload read. A range the read rejects is left to the read.
    fn record_ondemand_range(&self, offset: u64, len: usize) {
        let Some(recorder) = self.ondemand_recorder.as_ref() else {
            return;
        };
        let Some(end) = offset.checked_add(len as u64).filter(|_| len > 0) else {
            return;
        };
        let Ok(groups) = self.chunk_groups(offset, end) else {
            return;
        };

        for index in groups {
            if !self.recorded_chunk_groups[index].swap(true, Ordering::Relaxed) {
                recorder.record_chunk_group_access(self.blob_index, index as u32);
            }
        }
    }

    /// Fills every chunk group overlapping `[offset, offset + len)` into the
    /// data file, a missed one with its window.
    fn ensure_bytes(&self, offset: u64, len: u64) -> io::Result<()> {
        self.ensure_data_file_linked()?;
        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "blob read range overflow")
        })?;
        if end > self.blob_metadata.logical_size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob read range beyond the blob",
            ));
        }

        let groups = self.chunk_groups(offset, end)?;
        if self.chunk_group_map.is_all_ready() {
            self.collect_read_metrics(groups);
            return Ok(());
        }

        for index in groups {
            if self.chunk_group_map.is_ready(index)? {
                self.collect_read_metrics(index..index + 1);
            } else {
                self.fill_window(index)?;
            }
        }

        Ok(())
    }

    /// Returns the window a miss on chunk group `first` fetches: the chunk
    /// groups whose payloads overlap the aligned fetch-size cell holding the
    /// start of `first`'s payload, cut at a chunk group that is ready or in
    /// flight. Misses in one cell plan the same window and join one fill; a
    /// zero fetch size fetches `first` alone. Called with `inflight` locked.
    ///
    /// ```text
    /// payloads   |-------- cell 0 --------|-------- cell 1 --------|
    ///            [ 0 ][   1   ][  2  ][    3    ][ 4 ][   5   ]
    /// miss on 1  window 0..4: 0, 1 and 2 start in cell 0, 3 ends in it
    /// ```
    fn plan_window(
        &self,
        first: usize,
        inflight: &HashMap<usize, Arc<Flight>>,
    ) -> io::Result<Range<usize>> {
        let fetch_size = self.options.fetch_size;
        if fetch_size == 0 {
            return Ok(first..first + 1);
        }

        let cell_start = self.chunk_group(first).compressed_offset() / fetch_size * fetch_size;
        let cell_end = cell_start + fetch_size;
        let taken = |index: usize| -> io::Result<bool> {
            Ok(inflight.contains_key(&index) || self.chunk_group_map.is_ready(index)?)
        };

        let mut start = first;
        while start > 0
            && self.chunk_group(start - 1).compressed_range().end > cell_start
            && !taken(start - 1)?
        {
            start -= 1;
        }

        let mut end = first + 1;
        while end < self.blob_metadata.chunk_group_count()
            && self.chunk_group(end).compressed_offset() < cell_end
            && !taken(end)?
        {
            end += 1;
        }

        Ok(start..end)
    }

    /// Fills chunk group `first` and its window into the data file, or waits
    /// for the fill in flight that covers it.
    fn fill_window(&self, first: usize) -> io::Result<()> {
        let (flight, window) = {
            let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(flight) = inflight.get(&first).cloned() {
                drop(inflight);
                return flight.wait();
            }

            let window = self.plan_window(first, &inflight)?;
            let flight = Arc::new(Flight::new());
            for index in window.clone() {
                inflight.insert(index, flight.clone());
            }

            (flight, window)
        };
        let _guard = LeaderGuard {
            flight: flight.clone(),
            groups: window.clone(),
            inflight: &self.inflight,
        };

        let result = self.lead_window(first, window);
        flight.complete(&result);
        result
    }

    /// Fills `window` as the leader of its fill: claims it across processes,
    /// skips what others published, adopts the intact chunk groups and fetches
    /// the rest.
    fn lead_window(&self, first: usize, window: Range<usize>) -> io::Result<()> {
        // Skip only a whole ready window: a prefetch or another process may
        // have published `first` alone since the miss, and the waiters need
        // every chunk group of the window.
        if self.chunk_group_map.is_range_ready(window.clone())? {
            self.collect_read_metrics(first..first + 1);
            return Ok(());
        }

        // Claim the window across processes. Another process missing a chunk
        // group of the same cell plans the same window, waits here and finds
        // it published.
        let _claim = self.chunk_group_locks.acquire(window.clone());
        let window = self.trim_ready(window)?;
        if window.is_empty() {
            self.collect_read_metrics(first..first + 1);
            return Ok(());
        }

        self.adopt_intact(window.clone())?;
        let mut buffers = ChunkGroupBuffers::default();
        if !self.fill_unready(window, ReadKind::Ondemand, &mut buffers)? {
            self.collect_read_metrics(first..first + 1);
        }

        Ok(())
    }

    /// Returns `groups` without the ready chunk groups at either end.
    fn trim_ready(&self, mut groups: Range<usize>) -> io::Result<Range<usize>> {
        while groups.start < groups.end && self.chunk_group_map.is_ready(groups.start)? {
            groups.start += 1;
        }

        while groups.end > groups.start && self.chunk_group_map.is_ready(groups.end - 1)? {
            groups.end -= 1;
        }

        Ok(groups)
    }

    /// Prefetches the chunk groups of `batch` that are not ready, adopting the
    /// intact ones and fetching the rest.
    fn prefetch_batch(&self, batch: Range<usize>) -> io::Result<()> {
        let batch = self.trim_ready(batch)?;
        if batch.is_empty() {
            return Ok(());
        }

        self.adopt_intact(batch.clone())?;

        // Take fresh buffers per batch, so a worker never keeps the largest
        // chunk group it saw.
        let mut buffers = ChunkGroupBuffers::default();
        self.fill_unready(batch, ReadKind::Prefetch, &mut buffers)?;
        Ok(())
    }

    /// Sends one backend read for the payloads of `groups`, returning their
    /// reader and a decode scratch.
    fn fetch<'b>(
        &self,
        groups: &Range<usize>,
        kind: ReadKind,
        buffers: &'b mut ChunkGroupBuffers,
    ) -> io::Result<(ChunkGroupReader<'b>, &'b mut [u8])> {
        let range = self.chunk_group(groups.start).compressed_offset()
            ..self.chunk_group(groups.end - 1).compressed_range().end;
        let len = usize::try_from(range.end - range.start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "fetch size exceeds usize"))?;
        let (encoded, decoded) =
            buffers.split(self.blob_metadata.max_bytes_per_chunk_group() as usize)?;
        let stream = match kind {
            ReadKind::Ondemand => self.backend.get(&self.blob_id, range.start, len)?,
            ReadKind::Prefetch => self.backend.prefetch(&self.blob_id, range.start, len)?,
        };

        Ok((ChunkGroupReader::new(stream, range, encoded), decoded))
    }

    /// Decodes and validates `group` off `reader`: an uncompressed chunk group
    /// borrows its bytes, a compressed one decodes into `decoded`.
    fn decode_chunk_group<'p>(
        &self,
        group: &BlobMetadataChunkGroupExtent,
        reader: &'p mut ChunkGroupReader<'_>,
        decoded: &'p mut [u8],
    ) -> io::Result<&'p [u8]> {
        let payload: &[u8] = if group.is_uncompressed(&self.blob_metadata) {
            reader.read(group)?
        } else {
            let decoded = &mut decoded[..u64::from(group.uncompressed_size()) as usize];
            reader.decode_into(&self.blob_metadata, group, decoded)?;
            decoded
        };

        validate_decoded_chunk_group(group, payload, self.options.skip_verify_checksums)?;
        Ok(payload)
    }

    /// Fetches `groups` in one backend read and writes each chunk group that is
    /// still not ready as its bytes arrive.
    fn fill_groups(
        &self,
        groups: Range<usize>,
        kind: ReadKind,
        buffers: &mut ChunkGroupBuffers,
    ) -> io::Result<()> {
        let (mut reader, decoded) = self.fetch(&groups, kind, buffers)?;
        let metrics = &self.backend.metrics().cache;
        for index in groups {
            // Skip a chunk group another process published since the plan.
            if self.chunk_group_map.is_ready(index)? {
                continue;
            }

            let group = self.chunk_group(index);
            let payload = self
                .decode_chunk_group(&group, &mut reader, decoded)
                .inspect_err(|err| {
                    // Count only a malformed chunk group as a failed write.
                    if err.kind() == io::ErrorKind::InvalidData {
                        metrics
                            .collect_write_failure_metrics(kind.into(), write_failure_reason(err))
                    }
                })?;
            self.write_chunk_group(&group, payload)
                .inspect(|()| {
                    metrics.collect_write_finished_metrics(
                        kind.into(),
                        u64::from(group.uncompressed_size()),
                    )
                })
                .inspect_err(|err| {
                    metrics.collect_write_failure_metrics(kind.into(), write_failure_reason(err))
                })?;
        }

        Ok(())
    }

    /// Fetches the chunk groups of `groups` that are not ready, one backend
    /// read per run of them. Returns whether anything was fetched.
    fn fill_unready(
        &self,
        groups: Range<usize>,
        kind: ReadKind,
        buffers: &mut ChunkGroupBuffers,
    ) -> io::Result<bool> {
        let mut fetched = false;
        let mut index = groups.start;
        while index < groups.end {
            if self.chunk_group_map.is_ready(index)? {
                index += 1;
                continue;
            }

            // Look for the end of the run from the next chunk group: the first
            // may have been published since, which would leave the run empty.
            let start = index;
            index += 1;
            while index < groups.end && !self.chunk_group_map.is_ready(index)? {
                index += 1;
            }

            self.fill_groups(start..index, kind, buffers)?;
            fetched = true;
        }

        Ok(fetched)
    }

    /// Publishes the chunk groups of `groups` that are not ready but intact in
    /// the data file, as after a restart cleared the ready bits; one that fails
    /// the check is left to be fetched.
    fn adopt_intact(&self, groups: Range<usize>) -> io::Result<()> {
        for index in groups {
            if self.chunk_group_map.is_ready(index)? {
                continue;
            }

            let group = self.chunk_group(index);
            let range = group.logical_range();
            if !self.may_hold_data(&range) {
                continue;
            }

            let mut bytes = vec![0u8; group.logical_size() as usize];
            self.read_cache_data(range.start, &mut bytes)?;
            if cached_chunk_group_is_intact(&self.blob_metadata, &group, &bytes) {
                self.ensure_data_file_linked()?;
                self.chunk_group_map.set_ready(index)?;
            }
        }

        Ok(())
    }

    /// Returns whether the data file may hold data in `range`, so a chunk group
    /// never written, all hole, needs no read back. A wrong answer costs one
    /// check or one fetch, never wrong bytes; without `SEEK_DATA` every range
    /// may hold data.
    fn may_hold_data(&self, range: &Range<u64>) -> bool {
        let Ok(start) = libc::off_t::try_from(range.start) else {
            return true;
        };

        // SAFETY: lseek takes no pointers. The file offset it moves is unused,
        // as the data file is only read and written at explicit offsets.
        let data = unsafe { libc::lseek(self.data_file.as_raw_fd(), start, libc::SEEK_DATA) };
        if data < 0 {
            return io::Error::last_os_error().raw_os_error() != Some(libc::ENXIO);
        }

        (data as u64) < range.end
    }

    /// Streams `batch` of an ondemand blob without the chunk groups at either
    /// end that `skip` accepts, handing each decoded chunk group to `callback`.
    /// A malformed chunk group is logged and skipped; an error of `callback`
    /// stops the stream. Returns the bytes read and the chunk groups skipped as
    /// malformed.
    fn stream_batch(
        &self,
        mut batch: Range<usize>,
        skip: &(dyn Fn(&BlobMetadataChunkGroupExtent) -> bool + Sync),
        callback: &(dyn Fn(&BlobMetadataChunkGroupExtent, &[u8]) -> io::Result<()> + Sync),
    ) -> io::Result<(u64, u64)> {
        while batch.start < batch.end && skip(&self.chunk_group(batch.start)) {
            batch.start += 1;
        }

        while batch.end > batch.start && skip(&self.chunk_group(batch.end - 1)) {
            batch.end -= 1;
        }

        if batch.is_empty() {
            return Ok((0, 0));
        }

        // Take fresh buffers per batch, so a worker never keeps the largest
        // chunk group it saw.
        let mut buffers = ChunkGroupBuffers::default();
        let (mut reader, decoded) = self.fetch(&batch, ReadKind::Prefetch, &mut buffers)?;
        let mut failed = 0;
        for index in batch.clone() {
            let group = self.chunk_group(index);
            if skip(&group) {
                continue;
            }

            match self.decode_chunk_group(&group, &mut reader, decoded) {
                Ok(payload) => callback(&group, payload)?,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    failed += 1;
                    self.backend.metrics().cache.collect_write_failure_metrics(
                        WriteKind::Redirect,
                        write_failure_reason(&err),
                    );
                    warn!(
                        "skipping redirect chunk group {index} of blob {}: {err}",
                        self.blob_index
                    );
                }
                Err(err) => return Err(err),
            }
        }

        let bytes = self.chunk_group(batch.end - 1).compressed_range().end
            - self.chunk_group(batch.start).compressed_offset();
        Ok((bytes, failed))
    }

    /// Runs `job` over `batches` in blob order on up to `workers` threads,
    /// checking `timeout` and `interrupt` before each batch. The first error
    /// stops every worker after its current batch.
    fn run_batches(
        &self,
        batches: &[Range<usize>],
        workers: usize,
        timeout: Duration,
        interrupt: &AtomicBool,
        job: &(dyn Fn(&Range<usize>) -> io::Result<()> + Sync),
    ) -> io::Result<()> {
        let now = Instant::now();
        if workers <= 1 || batches.len() == 1 {
            for batch in batches {
                super::check_prefetch(now.elapsed(), timeout, interrupt)?;
                job(batch)?;
            }

            return Ok(());
        }

        let next = AtomicUsize::new(0);
        let failure: Mutex<Option<io::Error>> = Mutex::new(None);
        thread::scope(|scope| {
            let mut spawned = 0usize;
            for _ in 0..workers.min(batches.len()) {
                let run_worker = || {
                    while let Some(batch) = batches.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let result = super::check_prefetch(now.elapsed(), timeout, interrupt)
                            .and_then(|()| job(batch));
                        if let Err(err) = result {
                            failure
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get_or_insert(err);
                            next.store(batches.len(), Ordering::Relaxed);
                            break;
                        }
                    }
                };
                match thread::Builder::new()
                    .name("nydus_prefetch_batch".to_string())
                    .spawn_scoped(scope, run_worker)
                {
                    Ok(_) => spawned += 1,
                    Err(err) => {
                        warn!("failed to spawn nydus_prefetch_batch: {err}");
                        break;
                    }
                }
            }

            if spawned == 0 {
                while let Some(batch) = batches.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let result = super::check_prefetch(now.elapsed(), timeout, interrupt)
                        .and_then(|()| job(batch));
                    if let Err(err) = result {
                        failure
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert(err);
                        break;
                    }
                }
            }
        });

        failure
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .map_or(Ok(()), Err)
    }

    /// Writes `group` through an aligned bounce buffer on the `O_DIRECT` data
    /// file.
    fn write_chunk_group_direct(
        &self,
        group: &BlobMetadataChunkGroupExtent,
        payload: &[u8],
    ) -> io::Result<()> {
        let range = group.logical_range();
        let len = usize::try_from(range.end - range.start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chunk group too large"))?;
        // A chunk group is not necessarily a multiple of the direct I/O
        // alignment, so write it through a block-aligned buffer padded to the
        // next boundary.
        let aligned_len = len
            .checked_next_multiple_of(DIRECT_ALIGN)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chunk group too large"))?;
        let mut buffer = AlignedBuf::zeroed(aligned_len)?;
        for (offset, bytes) in group
            .chunks(&self.blob_metadata, payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
        {
            let rel = usize::try_from(offset - range.start).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "chunk offset underflow")
            })?;
            let end = rel.checked_add(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "chunk range overflow")
            })?;
            buffer
                .as_mut_slice()
                .get_mut(rel..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chunk outside group"))?
                .copy_from_slice(bytes);
        }

        pwrite_all(self.data_file.as_raw_fd(), buffer.as_slice(), range.start)
    }

    /// Writes `group` through the buffered data file using `pwritev`.
    fn write_chunk_group_buffered(
        &self,
        group: &BlobMetadataChunkGroupExtent,
        payload: &[u8],
    ) -> io::Result<()> {
        let chunks = group
            .chunks(&self.blob_metadata, payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut writer = ChunkWriter::new(&self.data_file);
        chunks
            .into_iter()
            .try_for_each(|(offset, bytes)| writer.push(offset, bytes))
            .and_then(|()| writer.flush())
    }

    /// Writes the validated `payload` of `group` at its chunks' offsets in the
    /// data file and publishes the chunk group.
    fn write_chunk_group(
        &self,
        group: &BlobMetadataChunkGroupExtent,
        payload: &[u8],
    ) -> io::Result<()> {
        self.ensure_data_file_linked()?;
        let write_result = if self.direct_io.load(Ordering::Acquire) {
            self.write_chunk_group_direct(group, payload)
        } else {
            self.write_chunk_group_buffered(group, payload)
        };
        match write_result {
            Ok(()) => {}
            // A filesystem that accepted O_DIRECT at open may still reject an
            // individual direct write. Reopen the data file buffered, which
            // also switches every consumer of its descriptor, and retry rather
            // than marking the whole cache uncached.
            Err(err)
                if self.direct_io.load(Ordering::Acquire)
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                    ) =>
            {
                warn!(
                    "O_DIRECT write of chunk group {} failed ({err}); reopening the cache data file buffered and retrying",
                    group.index()
                );
                self.reopen_buffered()?;
                self.write_chunk_group_buffered(group, payload)
                    .map_err(|err| {
                        io::Error::new(
                            err.kind(),
                            CacheWriteFailure(format!("failed to write the cache file: {err}")),
                        )
                    })?;
            }
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    CacheWriteFailure(format!("failed to write the cache file: {err}")),
                ));
            }
        }

        // Check again: the file may have been removed during the write.
        self.ensure_data_file_linked()?;
        self.chunk_group_map.set_ready(group.index() as usize)
    }

    /// Reads `[offset, offset + dst.len())` without writing the data file: the
    /// ready chunk groups from the file, the others from the backend.
    fn read_uncached(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        let end = offset + dst.len() as u64;

        // Zero the padding between the chunks of a fetched chunk group.
        dst.fill(0);
        let mut buffers = ChunkGroupBuffers::default();
        for index in self.chunk_groups(offset, end)? {
            let group = self.chunk_group(index);
            if self.chunk_group_map.is_ready(index)? {
                let range = group.logical_range();
                let start = range.start.max(offset);
                let stop = range.end.min(end);
                self.read_cache_data(
                    start,
                    &mut dst[(start - offset) as usize..(stop - offset) as usize],
                )?;
                continue;
            }

            let (mut reader, decoded) =
                self.fetch(&(index..index + 1), ReadKind::Ondemand, &mut buffers)?;
            let payload = self.decode_chunk_group(&group, &mut reader, decoded)?;
            copy_group_chunks(&self.blob_metadata, &group, payload, offset, dst)?;
        }

        Ok(())
    }

    /// Opens the prefetch lock file, creating it, `None` when it cannot be
    /// opened.
    fn open_prefetch_lock(&self) -> Option<File> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.prefetch_lock_path)
            .inspect_err(|err| {
                warn!(
                    "failed to open prefetch lock {}: {err} (prefetching without cross-process lock)",
                    self.prefetch_lock_path.display()
                )
            })
            .ok()
    }
}

/// Implements [`BlobCache`] for [`LocalBlobCache`].
impl BlobCache for LocalBlobCache {
    /// Prefetches every missing chunk group of the blob into the local cache.
    fn prefetch_all(
        &self,
        workers: usize,
        timeout: Duration,
        interrupt: &AtomicBool,
    ) -> io::Result<()> {
        // Skip a blob another process or an earlier run filled.
        if self.blob_metadata.chunk_group_count() == 0 || self.chunk_group_map.is_all_ready() {
            return Ok(());
        }

        // Check the data file once, as the prefetch writes most of it.
        self.ensure_data_file_linked()?;

        // Fetch batches of the on-demand fetch size, the first ones single
        // chunk groups when several workers run, so the head of the blob lands
        // in the first round trip. Prefetch takes no fetch claims and never
        // blocks an on-demand read; racing one at worst fetches a chunk group
        // twice and writes the same bytes.
        let workers = workers.max(1);
        let ramp = if workers > 1 { workers } else { 0 };
        let batches = plan_prefetch_batches(&self.blob_metadata, self.options.fetch_size, ramp);
        self.run_batches(&batches, workers, timeout, interrupt, &|batch| {
            self.prefetch_batch(batch.clone())
        })?;

        // Latch every chunk group ready from the bitmap: a writer that crashed
        // between its bit and the ready count leaves the count short.
        self.chunk_group_map.latch_all_ready();
        Ok(())
    }

    /// Reads `dst.len()` bytes starting at logical `offset`.
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        if dst.is_empty() {
            return Ok(());
        }

        self.record_ondemand_range(offset, dst.len());
        match self.ensure_bytes(offset, dst.len() as u64) {
            // Read the data file at the offset, as it mirrors the padded
            // address space.
            Ok(()) => self.read_cache_data(offset, dst),
            // Serve the read from the backend when the data file refuses the
            // write.
            Err(err) if CacheWriteFailure::is(&err) => {
                if !self.uncached.swap(true, Ordering::Relaxed) {
                    warn!(
                        "serving reads of blob {} from the backend, uncached: {err}",
                        self.blob_index
                    );
                }

                self.read_uncached(offset, dst)
            }
            Err(err) => Err(err),
        }
    }

    /// Streams `len` bytes starting at logical `offset` into `writer`.
    fn write_data_to(&self, offset: u64, len: usize, writer: &mut dyn io::Write) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }

        super::write_data_via_scratch(self, offset, len, writer)
    }

    /// Returns the path of the backing data file.
    fn prepare(&self) -> io::Result<PathBuf> {
        // The open created the data file and sized it to the address space.
        Ok(self.data_path.clone())
    }

    /// Returns the raw file descriptor of the data file, the cache's only
    /// handle on it: opened with `O_DIRECT` when `cache_direct_io` is enabled,
    /// so consumers that copy ranges out of the cache file (fileio, NBD, ublk,
    /// userfaultfd) keep the raw cache bytes out of the page cache as well.
    /// They read through [`pread_aligned`](nydus_storage::io::pread_aligned),
    /// whose aligned window satisfies `O_DIRECT`.
    fn cache_fd(&self) -> io::Result<RawFd> {
        Ok(self.data_file.as_raw_fd())
    }

    /// Ensures `len` bytes at `offset` are present in the cache.
    fn ensure_range(&self, offset: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }

        self.record_ondemand_range(offset, usize::try_from(len).unwrap_or(usize::MAX));
        self.ensure_bytes(offset, len)
    }

    /// Ensures the chunk groups covering `offset..offset + len` are ready and
    /// returns their spanned logical byte range.
    fn ensure_chunk_group_range(&self, offset: u64, len: u64) -> io::Result<Range<u64>> {
        self.ensure_range(offset, len)?;
        if len == 0 {
            return Ok(offset..offset);
        }

        let groups = self.chunk_groups(offset, offset + len)?;
        Ok(self.chunk_group(groups.start).logical_range().start
            ..self.chunk_group(groups.end - 1).logical_range().end)
    }

    /// Returns the merged subranges of `offset..offset + len` already cached.
    fn ready_ranges(&self, offset: u64, len: u64) -> io::Result<Vec<Range<u64>>> {
        if len == 0 {
            return Ok(Vec::new());
        }

        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "blob probe range overflow")
        })?;
        let groups = self.chunk_groups(offset, end)?;
        let mut ready: Vec<Range<u64>> = Vec::new();
        if self.chunk_group_map.is_all_ready() {
            ready.push(offset..end);
            return Ok(ready);
        }

        for index in groups {
            if !self.chunk_group_map.is_ready(index)? {
                continue;
            }

            let range = self.chunk_group(index).logical_range();
            let range = range.start.max(offset)..range.end.min(end);
            match ready.last_mut() {
                Some(last) if last.end == range.start => last.end = range.end,
                _ => ready.push(range),
            }
        }

        Ok(ready)
    }

    /// Returns whether the blob is an ondemand blob.
    fn is_ondemand(&self) -> bool {
        self.blob_metadata.is_ondemand()
    }

    /// Returns whether `chunk_group_index` is ready in the local cache.
    fn is_chunk_group_ready(&self, chunk_group_index: usize) -> bool {
        self.chunk_group_map
            .is_ready(chunk_group_index)
            .unwrap_or(false)
    }

    /// Streams decoded chunk groups of an ondemand blob into `callback`.
    fn for_each_ondemand_blob_chunk_group(
        &self,
        workers: usize,
        timeout: Duration,
        interrupt: &AtomicBool,
        skip: &(dyn Fn(&BlobMetadataChunkGroupExtent) -> bool + Sync),
        callback: &(dyn Fn(&BlobMetadataChunkGroupExtent, &[u8]) -> io::Result<()> + Sync),
    ) -> io::Result<(u64, u64)> {
        if !self.blob_metadata.is_ondemand() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob is not an ondemand blob",
            ));
        }

        if self.blob_metadata.chunk_group_count() == 0 {
            return Ok((0, 0));
        }

        // Batch as a blob's own prefetch does; a batch the sources already
        // hold is trimmed away before any backend read.
        let workers = workers.max(1);
        let ramp = if workers > 1 { workers } else { 0 };
        let batches = plan_prefetch_batches(&self.blob_metadata, self.options.fetch_size, ramp);
        let bytes = AtomicU64::new(0);
        let failed = AtomicU64::new(0);
        self.run_batches(&batches, workers, timeout, interrupt, &|batch| {
            let (batch_bytes, batch_failed) = self.stream_batch(batch.clone(), skip, callback)?;
            bytes.fetch_add(batch_bytes, Ordering::Relaxed);
            failed.fetch_add(batch_failed, Ordering::Relaxed);
            Ok(())
        })?;

        Ok((bytes.into_inner(), failed.into_inner()))
    }

    /// Writes a validated redirect chunk group payload into this blob's cache.
    fn fill_chunk_group_from_redirect(
        &self,
        chunk_group_index: usize,
        payload: &[u8],
    ) -> io::Result<()> {
        let group = self
            .blob_metadata
            .chunk_group(chunk_group_index)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "redirect fill chunk group index out of range",
                )
            })?;
        if self.chunk_group_map.is_ready(chunk_group_index)? {
            return Ok(());
        }

        // Check the payload against this blob's own meta, which the redirect
        // copied at optimize time, so a stale or corrupt one never reaches the
        // cache.
        validate_decoded_chunk_group(&group, payload, self.options.skip_verify_checksums)?;
        self.write_chunk_group(&group, payload)?;
        self.backend.metrics().cache.collect_write_finished_metrics(
            WriteKind::Redirect,
            u64::from(group.uncompressed_size()),
        );
        Ok(())
    }

    /// Takes the blob's cross-process prefetch lock, polling while another
    /// process holds it until every chunk group is ready, `interrupt` is
    /// raised or [`PREFETCH_LOCK_TIMEOUT`], or a shorter non-zero `timeout`,
    /// passes. Every failure returns `None` and the prefetch runs without the
    /// lock. The lock goes with the returned file, also when the process dies.
    fn prefetch_lock(&self, timeout: Duration, interrupt: &AtomicBool) -> Option<File> {
        let wait = if timeout.is_zero() {
            PREFETCH_LOCK_TIMEOUT
        } else {
            timeout.min(PREFETCH_LOCK_TIMEOUT)
        };
        let now = Instant::now();
        let mut file = self.open_prefetch_lock()?;
        let mut reopens = 0;
        let mut waiting = false;
        loop {
            // SAFETY: flock takes no pointers and `file` keeps the descriptor
            // open.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                // Hold the lock only on the file at the path: cache GC may have
                // removed the one opened.
                let linked = file
                    .metadata()
                    .and_then(|locked| {
                        let current = fs::symlink_metadata(&self.prefetch_lock_path)?;
                        Ok(locked.dev() == current.dev() && locked.ino() == current.ino())
                    })
                    .unwrap_or(false);
                if linked {
                    if waiting {
                        info!("acquired prefetch lock for blob {}", self.blob_index);
                    }

                    return Some(file);
                }

                reopens += 1;
                if reopens > MAX_PREFETCH_LOCK_REOPENS {
                    warn!(
                        "prefetch lock {} was unlinked repeatedly (prefetching without cross-process lock)",
                        self.prefetch_lock_path.display()
                    );
                    return None;
                }

                file = self.open_prefetch_lock()?;
                continue;
            }

            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
                warn!(
                    "failed to acquire prefetch lock for blob {}: {err} (prefetching without cross-process lock)",
                    self.blob_index
                );
                return None;
            }

            // Stop waiting once the holder filled every chunk group or the
            // prefetch is interrupted.
            if self.chunk_group_map.latch_all_ready() || interrupt.load(Ordering::Acquire) {
                return None;
            }

            let remaining = wait.saturating_sub(now.elapsed());
            if remaining.is_zero() {
                warn!(
                    "prefetch lock wait for blob {} timed out after {:?} (prefetching without cross-process lock)",
                    self.blob_index, wait
                );
                return None;
            }

            if !waiting {
                info!(
                    "prefetch lock for blob {} is held by another process (waiting)",
                    self.blob_index
                );
                waiting = true;
            }

            thread::sleep(PREFETCH_LOCK_POLL_INTERVAL.min(remaining));
        }
    }

    /// Returns whether every chunk group of the blob is cached.
    fn is_all_ready(&self) -> bool {
        self.chunk_group_map.is_all_ready()
    }

    /// Returns the cached and total uncompressed bytes of the blob.
    fn cached_bytes(&self) -> Option<(u64, u64)> {
        if self.blob_metadata.is_ondemand() {
            return None;
        }

        let cached = (0..self.blob_metadata.chunk_group_count())
            .filter(|&index| self.is_chunk_group_ready(index))
            .map(|index| u64::from(self.chunk_group(index).uncompressed_size()))
            .sum();
        Some((cached, self.blob_metadata.uncompressed_size()))
    }
}

/// The failure of a fill, kept so that every waiter gets the error, as
/// `io::Error` is not `Clone`.
#[derive(Clone)]
struct FlightError {
    /// The kind of the error.
    kind: io::ErrorKind,

    /// The message of the error.
    message: Arc<str>,

    /// Whether the data file refused the write.
    cache_write: bool,
}

/// Implements [`FlightError`].
impl FlightError {
    /// Creates the failure from `err`.
    fn new(err: &io::Error) -> Self {
        Self {
            kind: err.kind(),
            message: Arc::from(err.to_string()),
            cache_write: CacheWriteFailure::is(err),
        }
    }

    /// Returns the error a waiter gets.
    fn to_io_error(&self) -> io::Error {
        let message = self.message.to_string();
        if self.cache_write {
            return io::Error::new(self.kind, CacheWriteFailure(message));
        }

        io::Error::new(self.kind, message)
    }
}

/// A fill in flight: its leader sets the result, every reader of the same
/// chunk groups waits for it.
struct Flight {
    /// The result, `None` while the fill runs.
    result: Mutex<Option<Result<(), FlightError>>>,

    /// Wakes the waiters once the result is set.
    done: Condvar,
}

/// Implements [`Flight`].
impl Flight {
    /// Creates a fill in flight.
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            done: Condvar::new(),
        }
    }

    /// Sets the result and wakes every waiter; only the first call counts.
    fn complete(&self, result: &io::Result<()>) {
        let mut slot = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(result.as_ref().copied().map_err(FlightError::new));
            self.done.notify_all();
        }
    }

    /// Waits for the result.
    fn wait(&self) -> io::Result<()> {
        let result = self
            .done
            .wait_while(
                self.result.lock().unwrap_or_else(PoisonError::into_inner),
                |result| result.is_none(),
            )
            .unwrap_or_else(PoisonError::into_inner);
        result
            .as_ref()
            .expect("a completed fill has a result")
            .as_ref()
            .copied()
            .map_err(FlightError::to_io_error)
    }
}

/// Completes the fill of a leader and frees its chunk groups in the in-flight
/// map when dropped, so a leader that panics never leaves its waiters stuck.
struct LeaderGuard<'a> {
    /// The fill the leader runs.
    flight: Arc<Flight>,

    /// The chunk groups the leader registered.
    groups: Range<usize>,

    /// The in-flight map the chunk groups are registered in.
    inflight: &'a Mutex<HashMap<usize, Arc<Flight>>>,
}

/// Implements cleanup of [`LeaderGuard`] on drop.
impl Drop for LeaderGuard<'_> {
    /// Fails the fill unless the leader completed it, and frees its chunk
    /// groups.
    fn drop(&mut self) {
        self.flight.complete(&Err(io::Error::other(
            "chunk group leader panicked or was abandoned",
        )));
        let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        for index in self.groups.clone() {
            inflight.remove(&index);
        }
    }
}

/// Writes chunks at their offsets in a file, gathering the chunks of a run and
/// the zero gaps between them into one `pwritev`.
struct ChunkWriter<'a> {
    /// The file written.
    file: &'a File,

    /// The buffers of the run, the chunks and the gaps.
    iov: Vec<libc::iovec>,

    /// Ties the chunks the buffers point at to `'a`.
    chunks: PhantomData<&'a [u8]>,

    /// The file offset of the run.
    run_start: u64,

    /// The file offset just past the run.
    run_end: u64,

    /// The most buffers one `pwritev` takes.
    max_iov: usize,
}

/// Implements [`ChunkWriter`].
impl<'a> ChunkWriter<'a> {
    /// Creates a writer of `file`.
    fn new(file: &'a File) -> Self {
        // SAFETY: sysconf takes no pointers; a failure returns -1.
        let iov_max = unsafe { libc::sysconf(libc::_SC_IOV_MAX) };
        Self {
            file,
            iov: Vec::new(),
            chunks: PhantomData,
            run_start: 0,
            run_end: 0,
            max_iov: usize::try_from(iov_max).unwrap_or(1024).clamp(2, 1024),
        }
    }

    /// Adds `bytes` at `offset` to the run, starting a new run when it does
    /// not follow the run within a block or the run is full.
    fn push(&mut self, offset: u64, bytes: &'a [u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }

        // Leave room for a gap and the chunk in the run.
        let gap = offset.saturating_sub(self.run_end);
        if self.iov.is_empty()
            || offset < self.run_end
            || gap >= EROFS_BLOCK_SIZE as u64
            || self.iov.len() + 2 > self.max_iov
        {
            self.flush()?;
            self.run_start = offset;
            self.run_end = offset;
        } else if gap > 0 {
            self.iov.push(libc::iovec {
                iov_base: ZERO_BLOCK.as_ptr() as *mut libc::c_void,
                iov_len: gap as usize,
            });
        }

        self.iov.push(libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        });
        self.run_end = offset + bytes.len() as u64;
        Ok(())
    }

    /// Writes the run, retrying short writes.
    fn flush(&mut self) -> io::Result<()> {
        let mut offset = self.run_start;
        let mut iov = std::mem::take(&mut self.iov);
        let mut first = 0usize;
        while first < iov.len() {
            // SAFETY: every buffer borrows a chunk for 'a or the static zero
            // block, valid for the whole call.
            let written = unsafe {
                libc::pwritev(
                    self.file.as_raw_fd(),
                    iov[first..].as_ptr(),
                    (iov.len() - first) as libc::c_int,
                    offset as libc::off_t,
                )
            };
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }

                return Err(err);
            }

            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "cache file write returned zero",
                ));
            }

            // Skip the buffers written, and the written part of the last one.
            offset += written as u64;
            let mut remaining = written as usize;
            while remaining > 0 {
                let entry = &mut iov[first];
                if remaining >= entry.iov_len {
                    remaining -= entry.iov_len;
                    first += 1;
                } else {
                    // SAFETY: `remaining` is shorter than the buffer.
                    entry.iov_base = unsafe { (entry.iov_base as *mut u8).add(remaining) }.cast();
                    entry.iov_len -= remaining;
                    remaining = 0;
                }
            }
        }

        iov.clear();
        self.iov = iov;
        Ok(())
    }
}

/// The data file as an open finds it.
enum DataFile {
    /// No data file exists.
    Missing,

    /// The data file is not the size of the blob's address space: someone
    /// truncated or grew it.
    Resized(File),

    /// The data file is the size of the blob's address space.
    Sized(File),
}

/// Implements [`DataFile`].
impl DataFile {
    /// Opens the data file at `path` of a blob whose address space is
    /// `logical_size` bytes.
    fn open(path: &Path, logical_size: u64) -> io::Result<Self> {
        match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) if file.metadata()?.len() == logical_size => Ok(Self::Sized(file)),
            Ok(file) => Ok(Self::Resized(file)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::Missing),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::super::{is_chunk_group_crc_mismatch, BlobCaches};
    use super::*;
    use nydus_backend::Local;
    use nydus_format::blob::{BlobMetadataCompressor, BlobMetadataDigester};
    use nydus_telemetry::metrics::Metrics;
    use nydus_test_utils::blob::{uncompressed_data, FullBlob};
    use nydus_test_utils::fault::{Fault, FaultBackend, FaultRule};
    use nydus_test_utils::metadata::{
        from_chunk_groups, single_chunk_group, with_wrong_chunk_group_checksum,
        with_wrong_chunk_group_digest,
    };
    use sha2::{Digest, Sha256};
    use std::sync::{mpsc, Barrier};
    use tempfile::tempdir;

    const BLOB_ID: [u8; SHA256_DIGEST_SIZE] = [7; SHA256_DIGEST_SIZE];

    #[test]
    fn read_at_reads_data_region_relative_compressed_offsets() {
        let payload = vec![0x3du8; 4096];
        let backend_dir = tempdir().unwrap();
        let blob_id = FullBlob::new(&payload)
            .with_blob_metadata(&single_chunk_group(&payload))
            .save_in(backend_dir.path());
        let backend = Arc::new(Local::new(
            backend_dir.path().to_path_buf(),
            Arc::new(Metrics::new()),
        ));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            blob_id,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();

        let mut buf = vec![0u8; 512];
        cache.read_at(256, &mut buf).unwrap();
        assert_eq!(buf, payload[256..768]);
        assert!(cache.is_chunk_group_ready(0));
        assert!(!cache.is_ondemand());
        assert!(cache.read_at(4096, &mut buf).is_err());
        for suffix in [".blob.data", ".blob.meta", ".group.map"] {
            let path = cache_dir
                .path()
                .join(format!("{}{suffix}", hex::encode(blob_id)));
            assert!(path.is_file(), "path: {}", path.display());
        }

        let data_blob_id: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(&payload).into();
        assert!(!cache_dir
            .path()
            .join(format!("{}.blob.data", hex::encode(data_blob_id)))
            .exists());
    }

    #[test]
    fn read_at_fetches_the_window_of_a_miss() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let cell = meta.chunk_group(1).unwrap().compressed_range().end;
        let test_cases = vec![
            (
                0,
                vec![
                    (16394, 1, vec![1]),
                    (32668, 1, vec![1]),
                    (4096, 2, vec![0, 1]),
                ],
            ),
            (
                cell,
                vec![
                    (0, 1, vec![0, 1]),
                    (16384, 1, vec![0, 1]),
                    (49152, 2, vec![0, 1, 2, 3]),
                ],
            ),
            (
                CacheOptions::default().fetch_size,
                vec![(0, 1, vec![0, 1, 2, 3])],
            ),
        ];

        for (fetch_size, reads) in test_cases {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let options = CacheOptions {
                fetch_size,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();

            for (offset, read_calls, ready) in reads {
                let mut buf = vec![0u8; 100];
                cache.read_at(offset, &mut buf).unwrap();
                assert_eq!(buf, image[offset as usize..offset as usize + 100]);
                assert_eq!(backend.read_calls(), read_calls, "offset: {offset}");
                let ready_groups: Vec<usize> = (0..4)
                    .filter(|&index| cache.is_chunk_group_ready(index))
                    .collect();
                assert_eq!(ready_groups, ready);
            }
        }
    }

    #[test]
    fn read_at_keeps_the_chunk_groups_read_before_the_stream_breaks() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let len = meta.chunk_group(1).unwrap().compressed_range().end as usize;
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        backend.inject(FaultRule::read(Fault::Truncate { len }).times(1));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();

        let mut buf = vec![0u8; 16];
        let err = cache.read_at(0, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let ready: Vec<usize> = (0..4)
            .filter(|&index| cache.is_chunk_group_ready(index))
            .collect();
        assert_eq!(ready, [0, 1]);

        cache.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, image[..16]);
        assert_eq!(backend.read_calls(), 1);
    }

    #[test]
    fn read_at_fails_a_malformed_chunk_group_but_not_the_backend_read() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8).map(|fill| vec![vec![fill; 16384]]).collect();
        let (mut data, meta) =
            from_chunk_groups(BlobMetadataCompressor::None, 16384, &groups, None);
        data[meta.chunk_group(1).unwrap().compressed_offset() as usize] ^= 0xff;
        let backend_dir = tempdir().unwrap();
        let blob_id = FullBlob::new(&data)
            .with_blob_metadata(&meta)
            .with_blob_metadata_file()
            .save_in(backend_dir.path());
        let metrics = Arc::new(Metrics::new());
        let backend = Arc::new(Local::new(
            backend_dir.path().to_path_buf(),
            metrics.clone(),
        ));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            blob_id,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();

        let err = cache.read_at(0, &mut [0u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let ready: Vec<usize> = (0..4)
            .filter(|&index| cache.is_chunk_group_ready(index))
            .collect();
        assert_eq!(ready, [0]);
        let failures: f64 = metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.get_name() == "nydus_backend_read_failure_total")
            .flat_map(|family| family.get_metric())
            .map(|metric| metric.get_counter().get_value())
            .sum();
        assert_eq!(failures, 0.0);
    }

    #[test]
    fn cache_direct_io_is_off_by_default_and_can_be_enabled() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);

        // Off by default: the data file is open buffered.
        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        assert!(!options.cache_direct_io);
        let cache_dir = tempdir().unwrap();
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
        let buffered =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend, options).unwrap();
        assert!(!buffered.direct_io.load(Ordering::Acquire));
        drop(buffered);

        // Enabled: the data file carries O_DIRECT whenever the cache
        // directory's filesystem supports it, and reads are still served.
        // The one descriptor serves `cache_fd()` consumers too, so they cannot
        // read the raw cache bytes through the page cache behind its back.
        let options = CacheOptions {
            fetch_size: 0,
            cache_direct_io: true,
            ..CacheOptions::default()
        };
        let cache_dir = tempdir().unwrap();
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let direct = LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend, options).unwrap();
        let mut buf = vec![0u8; 100];
        direct.read_at(16384, &mut buf).unwrap();
        assert_eq!(buf, image[16384..16484]);
        assert_eq!(direct.cache_fd().unwrap(), direct.data_file.as_raw_fd());
        // SAFETY: `F_GETFL` only queries the descriptor's status flags.
        let flags = unsafe { libc::fcntl(direct.cache_fd().unwrap(), libc::F_GETFL) };
        let is_direct = flags & libc::O_DIRECT != 0;
        assert_eq!(is_direct, direct.direct_io.load(Ordering::Acquire));
    }

    #[test]
    fn read_at_rejects_a_bad_crc32_unless_checksums_are_skipped() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let meta = with_wrong_chunk_group_checksum(&meta, 2);
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let cache_dir = tempdir().unwrap();
        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let cache =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap();

        let mut buf = vec![0u8; 100];
        cache.read_at(16384, &mut buf).unwrap();
        assert_eq!(buf, image[16384..16484]);
        let err = cache.read_at(32768, &mut buf).unwrap_err();
        assert!(is_chunk_group_crc_mismatch(&err));
        assert!(!cache.is_chunk_group_ready(2));
        cache.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, image[..100]);

        let options = CacheOptions {
            skip_verify_checksums: true,
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let unchecked =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend, options).unwrap();
        unchecked.read_at(32768, &mut buf).unwrap();
        assert_eq!(buf, image[32768..32868]);
        assert!(unchecked.is_chunk_group_ready(2));
        assert!(cache.is_chunk_group_ready(2));
    }

    #[test]
    fn read_at_serves_the_backend_when_the_data_file_refuses_writes() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let cache_dir = tempdir().unwrap();
        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let mut cache =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap();
        cache.read_at(10, &mut [0u8; 100]).unwrap();
        assert_eq!(backend.read_calls(), 1);

        cache.data_file = File::open(&cache.data_path).unwrap();
        cache.direct_io.store(false, Ordering::Release);
        let mut all = vec![0u8; image.len()];
        cache.read_at(0, &mut all).unwrap();
        assert_eq!(all, image);
        let mut streamed = Vec::new();
        cache.write_data_to(16394, 100, &mut streamed).unwrap();
        assert_eq!(streamed, image[16394..16494]);
        let ready: Vec<usize> = (0..4)
            .filter(|&index| cache.is_chunk_group_ready(index))
            .collect();
        assert_eq!(ready, [0]);
        assert!(cache.ensure_range(16384, 4096).is_err());
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let mut buf = vec![0u8; 100];
                    cache.read_at(32778, &mut buf).unwrap();
                    assert_eq!(buf, image[32778..32878]);
                });
            }
        });
    }

    #[test]
    fn read_at_records_the_chunk_groups_it_touches_once() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let recorder = Arc::new(OndemandRecorder::default());
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open_with_ondemand_recorder(
            BLOB_ID,
            7,
            cache_dir.path(),
            backend,
            Some(recorder.clone()),
            ReadKind::Ondemand,
            CacheOptions::default(),
            None,
        )
        .unwrap();

        let mut buf = vec![0u8; 8192];
        for _ in 0..2 {
            cache.read_at(20480, &mut buf).unwrap();
            assert_eq!(buf, image[20480..28672]);
        }
        cache.read_at(49152, &mut buf[..16]).unwrap();
        cache.read_at(49168, &mut buf[..16]).unwrap();

        let entries: Vec<(u32, u32)> = recorder
            .snapshot()
            .entries
            .iter()
            .map(|entry| (entry.blob_index, entry.chunk_group_index))
            .collect();
        assert_eq!(entries, vec![(7, 1), (7, 3)]);
    }

    #[test]
    fn read_at_never_sees_chunk_groups_a_racing_prefetch_has_not_filled() {
        let groups: Vec<Vec<Vec<u8>>> = (0..64)
            .map(|index| vec![vec![index as u8 + 1; 4096]])
            .collect();
        let (data, meta) = from_chunk_groups(BlobMetadataCompressor::None, 4096, &groups, None);
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let options = CacheOptions {
            fetch_size: 8 * 4096,
            ..CacheOptions::default()
        };

        for peer in [false, true] {
            for round in 0..500usize {
                let cache_dir = tempdir().unwrap();
                let reader =
                    LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                        .unwrap();
                let other =
                    LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                        .unwrap();
                let prefetcher = if peer { &other } else { &reader };
                thread::scope(|scope| {
                    scope.spawn(|| {
                        prefetcher
                            .prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
                            .unwrap()
                    });
                    for thread in 0..16usize {
                        let (reader, image) = (&reader, &image);
                        scope.spawn(move || {
                            for step in 0..64usize {
                                let offset = ((step * 7 + thread * 13 + round) % 64) * 4096 + 17;
                                let mut byte = [0u8; 1];
                                reader.read_at(offset as u64, &mut byte).unwrap();
                                assert_eq!(byte[0], image[offset], "peer: {peer}");
                            }
                        });
                    }
                });
            }
        }
    }

    #[test]
    fn ensure_chunk_group_range_records_only_the_chunk_groups_read() {
        let groups = vec![
            vec![vec![0x11; 4096], vec![0x12; 100]],
            vec![vec![0x21; 4096]],
            vec![vec![0x31; 12288]],
        ];
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let recorder = Arc::new(OndemandRecorder::default());
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open_with_ondemand_recorder(
            BLOB_ID,
            7,
            cache_dir.path(),
            backend.clone(),
            Some(recorder.clone()),
            ReadKind::Ondemand,
            CacheOptions::default(),
            None,
        )
        .unwrap();

        assert_eq!(
            cache.ensure_chunk_group_range(u64::MAX, 0).unwrap(),
            u64::MAX..u64::MAX
        );
        assert_eq!(backend.read_calls(), 0);
        assert_eq!(cache.ensure_chunk_group_range(4096, 1).unwrap(), 0..8192);
        assert_eq!(backend.read_calls(), 1);
        assert!(cache.is_all_ready());
        assert_eq!(fs::read(&cache.data_path).unwrap(), image);
        let recorded: Vec<u32> = recorder
            .snapshot()
            .entries
            .iter()
            .map(|entry| entry.chunk_group_index)
            .collect();
        assert_eq!(recorded, vec![0]);

        assert_eq!(cache.ensure_chunk_group_range(8191, 2).unwrap(), 0..12288);
        assert_eq!(
            cache.ensure_chunk_group_range(8192, 4096).unwrap(),
            8192..12288
        );
        assert_eq!(
            cache.ensure_chunk_group_range(24575, 1).unwrap(),
            12288..24576
        );
        assert_eq!(backend.read_calls(), 1);
        let recorded: Vec<u32> = recorder
            .snapshot()
            .entries
            .iter()
            .map(|entry| entry.chunk_group_index)
            .collect();
        assert_eq!(recorded, vec![0, 1, 2]);
        for offset in [24576, u64::MAX] {
            let err = cache.ensure_chunk_group_range(offset, 1).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "offset: {offset}");
        }
    }

    #[test]
    fn ensure_chunk_group_range_fails_on_a_missing_payload() {
        let payload = vec![0x44u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload, &meta));
        backend.inject(FaultRule::read(Fault::Truncate { len: 0 }));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();

        let err = cache.ensure_chunk_group_range(1024, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(cache.ready_ranges(0, 4096).unwrap().is_empty());
    }

    #[test]
    fn prefetch_all_fills_the_blob_in_batches_and_skips_ready_chunk_groups() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let test_cases = vec![
            (0, 1, Some(32768), 4),
            (CacheOptions::default().fetch_size, 1, None, 1),
            (8192, 2, None, 3),
        ];

        for (fetch_size, workers, read_first, read_calls) in test_cases {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let options = CacheOptions {
                fetch_size,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();
            if let Some(offset) = read_first {
                cache.read_at(offset, &mut [0u8; 16]).unwrap();
                assert_eq!(backend.read_calls(), 1);
            }

            for _ in 0..2 {
                cache
                    .prefetch_all(workers, Duration::ZERO, &AtomicBool::new(false))
                    .unwrap();
                assert_eq!(backend.read_calls(), read_calls, "workers: {workers}");
            }
            assert!(cache.is_all_ready());
            assert_eq!(fs::read(&cache.data_path).unwrap(), image);
        }
    }

    #[test]
    fn prefetch_all_rejects_a_bad_crc32_before_publishing() {
        let payload = vec![0xacu8; 4096];
        let meta = with_wrong_chunk_group_checksum(&single_chunk_group(&payload), 0);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload, &meta));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();

        let err = cache
            .prefetch_all(4, Duration::ZERO, &AtomicBool::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(is_chunk_group_crc_mismatch(&err));
        assert!(!cache.is_chunk_group_ready(0));
    }

    #[test]
    fn prefetch_lock_is_given_up_once_another_process_filled_the_blob() {
        let payload = vec![0x42u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend =
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload.clone(), &meta));
        let cache_dir = tempdir().unwrap();
        let owner = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();
        let waiter = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();
        let interrupt = AtomicBool::new(false);

        let guard = owner.prefetch_lock(Duration::ZERO, &interrupt).unwrap();
        owner.prefetch_all(1, Duration::ZERO, &interrupt).unwrap();
        assert_eq!(backend.read_calls(), 1);
        assert!(waiter.prefetch_lock(Duration::ZERO, &interrupt).is_none());
        assert!(waiter.is_chunk_group_ready(0));
        drop(guard);
        assert!(waiter.prefetch_lock(Duration::ZERO, &interrupt).is_some());

        waiter.prefetch_all(1, Duration::ZERO, &interrupt).unwrap();
        let mut all = vec![0u8; 4096];
        waiter.read_at(0, &mut all).unwrap();
        assert_eq!(all, payload);
        assert_eq!(backend.read_calls(), 1);
    }

    #[test]
    fn prefetch_lock_held_elsewhere_bounds_the_wait_and_never_blocks_reads() {
        let payload = vec![0x33u8; 4096];
        let meta = single_chunk_group(&payload);
        let test_cases = vec![
            (Duration::from_millis(50), false, Duration::from_millis(50)),
            (Duration::from_secs(10), true, Duration::ZERO),
        ];

        for (timeout, interrupted, wait) in test_cases {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let owner = LocalBlobCache::open(
                BLOB_ID,
                1,
                cache_dir.path(),
                backend.clone(),
                CacheOptions::default(),
            )
            .unwrap();
            let waiter = LocalBlobCache::open(
                BLOB_ID,
                1,
                cache_dir.path(),
                backend,
                CacheOptions::default(),
            )
            .unwrap();
            let _guard = owner
                .prefetch_lock(Duration::ZERO, &AtomicBool::new(false))
                .unwrap();

            let now = Instant::now();
            assert!(waiter
                .prefetch_lock(timeout, &AtomicBool::new(interrupted))
                .is_none());
            let elapsed = now.elapsed();
            assert!(
                elapsed >= wait && elapsed < wait + Duration::from_secs(1),
                "elapsed: {elapsed:?}"
            );

            let mut all = vec![0u8; 4096];
            waiter.read_at(0, &mut all).unwrap();
            assert_eq!(all, payload);
        }
    }

    #[test]
    fn prefetch_lock_takes_the_file_created_again_after_removal() {
        let payload = vec![0x66u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload, &meta));
        let cache_dir = tempdir().unwrap();
        let first = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();
        let second = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();
        let interrupt = AtomicBool::new(false);

        let guard = first.prefetch_lock(Duration::ZERO, &interrupt).unwrap();
        fs::remove_file(&first.prefetch_lock_path).unwrap();
        drop(guard);

        let guard = second.prefetch_lock(Duration::ZERO, &interrupt).unwrap();
        assert!(guard.metadata().unwrap().nlink() > 0);
        assert!(first
            .prefetch_lock(Duration::from_millis(20), &interrupt)
            .is_none());
    }

    #[test]
    fn prefetch_lock_is_skipped_when_the_lock_file_cannot_be_opened() {
        let payload = vec![0x21u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend =
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload.clone(), &meta));
        let cache_dir = tempdir().unwrap();
        let cache = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .unwrap();
        fs::create_dir(&cache.prefetch_lock_path).unwrap();

        assert!(cache
            .prefetch_lock(Duration::ZERO, &AtomicBool::new(false))
            .is_none());
        let mut all = vec![0u8; 4096];
        cache.read_at(0, &mut all).unwrap();
        assert_eq!(all, payload);
    }

    #[test]
    fn chunk_writer_gathers_chunks_into_runs() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let block = EROFS_BLOCK_SIZE as u64;
        let chunks = [
            (0, vec![0xa1u8; 100]),
            (block, vec![0xb2; 5000]),
            (3 * block, vec![0xc3; 40]),
            (6 * block, vec![0xd4; 4096]),
            (7 * block, vec![0xe5; 1]),
        ];
        let mut expected = vec![0u8; 7 * block as usize + 1];
        for (offset, bytes) in &chunks {
            expected[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
        }

        for max_iov in [2usize, 3, 1024] {
            file.set_len(0).unwrap();
            let mut writer = ChunkWriter::new(&file);
            writer.max_iov = max_iov;
            for (offset, bytes) in &chunks {
                writer.push(*offset, bytes).unwrap();
            }
            writer.flush().unwrap();
            assert_eq!(fs::read(&path).unwrap(), expected, "max_iov: {max_iov}");
        }

        let mut writer = ChunkWriter::new(&file);
        writer.push(3 * block, &chunks[2].1).unwrap();
        assert_eq!(writer.iov.len(), 1);
        writer.push(6 * block, &chunks[3].1).unwrap();
        assert_eq!(writer.iov.len(), 1);
        assert_eq!(writer.run_start, 6 * block);
        writer.push(7 * block, &chunks[4].1).unwrap();
        assert_eq!(writer.iov.len(), 2);
        writer.flush().unwrap();
    }

    #[test]
    fn cache_bytes_gauge_follows_the_shared_chunk_group_map() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let blob_bytes = meta.uncompressed_size() as f64;
        let group_bytes = f64::from(meta.chunk_group(0).unwrap().uncompressed_size());
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
        let metrics = backend.metrics().clone();
        let cache_dir = tempdir().unwrap();
        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let gauge = |status: &str| -> Option<f64> {
            metrics
                .registry()
                .gather()
                .iter()
                .filter(|family| family.get_name() == "nydus_cache_bytes")
                .flat_map(|family| family.get_metric())
                .find(|metric| metric.get_label()[0].get_value() == status)
                .map(|metric| metric.get_gauge().get_value())
        };

        let caches = BlobCaches::new(
            [(1u16, BLOB_ID)],
            backend.clone(),
            Some(cache_dir.path()),
            None,
            options,
        )
        .unwrap();
        assert_eq!(gauge("cached"), Some(0.0));
        assert_eq!(gauge("uncached"), Some(0.0));

        let cache = caches.cache(1, ReadKind::Ondemand).unwrap();
        assert_eq!(gauge("cached"), Some(0.0));
        assert_eq!(gauge("uncached"), Some(blob_bytes));

        let mut buf = vec![0u8; 16];
        cache.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, image[..16]);
        assert_eq!(gauge("cached"), Some(group_bytes));
        assert_eq!(gauge("uncached"), Some(blob_bytes - group_bytes));

        let other = BlobCaches::new(
            [(1u16, BLOB_ID)],
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta)),
            Some(cache_dir.path()),
            None,
            options,
        )
        .unwrap();
        other
            .cache(1, ReadKind::Ondemand)
            .unwrap()
            .read_at(16384, &mut buf)
            .unwrap();
        assert_eq!(gauge("cached"), Some(2.0 * group_bytes));
        assert_eq!(gauge("uncached"), Some(blob_bytes - 2.0 * group_bytes));

        drop(caches);
        assert_eq!(gauge("cached"), None);

        let caches = BlobCaches::new(
            [(1u16, BLOB_ID)],
            backend,
            Some(cache_dir.path()),
            None,
            options,
        )
        .unwrap();
        caches.cache(1, ReadKind::Ondemand).unwrap();
        assert_eq!(gauge("cached"), Some(2.0 * group_bytes));
    }

    #[test]
    fn open_rejects_a_blob_meta_with_a_bad_header_crc32() {
        let payload = vec![0xbdu8; 4096];
        let backend_dir = tempdir().unwrap();
        let blob_id = FullBlob::new(&payload)
            .with_blob_metadata(&single_chunk_group(&payload))
            .with_blob_metadata_file()
            .save_in(backend_dir.path());
        let blob_metadata_path = backend_dir
            .path()
            .join(format!("{}.blob.meta", hex::encode(blob_id)));
        let mut raw = fs::read(&blob_metadata_path).unwrap();
        raw[16] ^= 0xff;
        fs::write(&blob_metadata_path, raw).unwrap();
        let backend = Arc::new(Local::new(
            backend_dir.path().to_path_buf(),
            Arc::new(Metrics::new()),
        ));
        let cache_dir = tempdir().unwrap();

        let err = LocalBlobCache::open(
            blob_id,
            1,
            cache_dir.path(),
            backend,
            CacheOptions::default(),
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("crc32"));
        assert!(!cache_dir
            .path()
            .join(format!("{}.blob.meta", hex::encode(blob_id)))
            .exists());
    }

    #[test]
    fn open_times_out_on_a_held_reset_lock_and_resets_on_retry() {
        let payload = vec![0x3du8; 4096];
        let meta = single_chunk_group(&payload);

        for skip_verify_checksums in [true, false] {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let options = CacheOptions {
                skip_verify_checksums,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();
            cache.read_at(0, &mut [0u8; 16]).unwrap();
            assert!(cache.is_all_ready());
            let data_path = cache.data_path.clone();
            drop(cache);
            fs::remove_file(&data_path).unwrap();
            let map_path = cache_dir
                .path()
                .join(format!("{}.group.map", hex::encode(BLOB_ID)));
            let map_inode = fs::metadata(&map_path).unwrap().ino();
            let map_file = File::open(&map_path).unwrap();
            assert_eq!(
                unsafe { libc::flock(map_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );

            let now = Instant::now();
            let err = LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                .err()
                .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(now.elapsed() >= Duration::from_secs(2));
            assert!(!data_path.exists());

            drop(map_file);
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();
            assert!(cache.ready_ranges(0, 4096).unwrap().is_empty());
            let mut all = vec![0u8; 4096];
            cache.read_at(0, &mut all).unwrap();
            assert_eq!(all, payload);
            assert_eq!(backend.read_calls(), 2);
            assert_eq!(fs::metadata(&map_path).unwrap().ino(), map_inode);
        }
    }

    #[test]
    fn open_waiting_on_the_reset_lock_keeps_the_file_another_process_rebuilt() {
        let payload = vec![0x5au8; 4096];
        let meta = single_chunk_group(&payload);
        let backend =
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload.clone(), &meta));
        let cache_dir = tempdir().unwrap();
        let options = CacheOptions {
            skip_verify_checksums: true,
            ..CacheOptions::default()
        };
        let cache =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap();
        cache.read_at(0, &mut [0u8; 32]).unwrap();
        assert!(cache.is_chunk_group_ready(0));
        let data_path = cache.data_path.clone();
        drop(cache);
        fs::remove_file(&data_path).unwrap();
        let map = ChunkGroupMap::open(
            &cache_dir
                .path()
                .join(format!("{}.group.map", hex::encode(BLOB_ID))),
            1,
        )
        .unwrap();
        let guard = map.lock_for_reset().unwrap();
        let (tx, rx) = mpsc::channel();

        thread::scope(|scope| {
            scope.spawn(|| {
                tx.send(LocalBlobCache::open(
                    BLOB_ID,
                    1,
                    cache_dir.path(),
                    backend.clone(),
                    options,
                ))
                .unwrap();
            });
            assert!(matches!(
                rx.recv_timeout(Duration::from_millis(200)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));

            guard.reset();
            fs::write(&data_path, &payload).unwrap();
            map.set_ready(0).unwrap();
            let data_inode = fs::metadata(&data_path).unwrap().ino();
            drop(guard);

            let cache = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
            assert!(cache.is_all_ready());
            let mut all = vec![0u8; 4096];
            cache.read_at(0, &mut all).unwrap();
            assert_eq!(all, payload);
            assert_eq!(backend.read_calls(), 1);
            assert_eq!(fs::metadata(&data_path).unwrap().ino(), data_inode);
        });
    }

    #[test]
    fn open_clears_the_ready_bits_it_cannot_trust() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let test_cases: Vec<(fn(&LocalBlobCache), bool, usize)> = vec![
            (|_| {}, false, 0),
            (|cache| cache.chunk_group_map.set_boot_tag(0), true, 0),
            (
                |cache| {
                    File::options()
                        .write(true)
                        .open(&cache.data_path)
                        .unwrap()
                        .set_len(5 * 16384)
                        .unwrap()
                },
                true,
                0,
            ),
            (
                |cache| {
                    File::options()
                        .write(true)
                        .open(&cache.data_path)
                        .unwrap()
                        .set_len(0)
                        .unwrap()
                },
                true,
                4,
            ),
            (|cache| fs::remove_file(&cache.data_path).unwrap(), true, 4),
        ];

        for (change, cleared, read_calls) in test_cases {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let live = LocalBlobCache::open(
                BLOB_ID,
                1,
                cache_dir.path(),
                backend.clone(),
                CacheOptions::default(),
            )
            .unwrap();
            live.prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
                .unwrap();
            change(&live);

            let options = CacheOptions {
                fetch_size: 0,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();
            assert_eq!(live.is_all_ready(), !cleared);
            assert_eq!(cache.ready_ranges(0, 65536).unwrap().is_empty(), cleared);
            assert_eq!(
                cache.chunk_group_map.boot_tag(),
                current_boot_tag().unwrap()
            );
            assert_eq!(fs::metadata(&cache.data_path).unwrap().len(), 65536);
            let mut all = vec![0u8; image.len()];
            cache.read_at(0, &mut all).unwrap();
            assert_eq!(all, image);
            assert_eq!(backend.read_calls(), 1 + read_calls);
        }
    }

    #[test]
    fn restart_reuses_intact_chunk_groups_and_fetches_damaged_ones() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let image = uncompressed_data(&groups);
        let test_cases = vec![(None, false, 0), (None, true, 2), (Some(2), false, 1)];

        for (wrong_digest, damaged, read_calls) in test_cases {
            for skip_verify_checksums in [false, true] {
                let (data, meta) = from_chunk_groups(
                    BlobMetadataCompressor::Zstd,
                    16384,
                    &groups,
                    Some(BlobMetadataDigester::Blake3),
                );
                let meta = match wrong_digest {
                    Some(index) => with_wrong_chunk_group_digest(&meta, index),
                    None => meta,
                };
                let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
                let cache_dir = tempdir().unwrap();
                let warm = LocalBlobCache::open(
                    BLOB_ID,
                    1,
                    cache_dir.path(),
                    backend.clone(),
                    CacheOptions::default(),
                )
                .unwrap();
                warm.prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
                    .unwrap();
                if damaged {
                    let file = OpenOptions::new()
                        .write(true)
                        .open(&warm.data_path)
                        .unwrap();
                    let punched = unsafe {
                        libc::fallocate(
                            file.as_raw_fd(),
                            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                            20480,
                            4096,
                        )
                    };
                    assert_eq!(punched, 0);
                    file.write_all_at(&[0xff], 49252).unwrap();
                }
                warm.chunk_group_map.set_boot_tag(0);
                drop(warm);

                let options = CacheOptions {
                    skip_verify_checksums,
                    fetch_size: 0,
                    ..CacheOptions::default()
                };
                let cache =
                    LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                        .unwrap();
                assert!(cache.ready_ranges(0, 65536).unwrap().is_empty());
                assert_eq!(
                    cache.chunk_group_map.boot_tag(),
                    current_boot_tag().unwrap()
                );
                for _ in 0..2 {
                    let mut all = vec![0u8; image.len()];
                    cache.read_at(0, &mut all).unwrap();
                    assert_eq!(all, image);
                    assert_eq!(backend.read_calls(), 1 + read_calls);
                }
                assert!(cache.chunk_group_map.latch_all_ready());
            }
        }
    }

    #[test]
    fn restart_fetches_a_damaged_chunk_group_once_across_processes() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let cache_dir = tempdir().unwrap();
        let warm = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();
        warm.prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
            .unwrap();
        let file = OpenOptions::new()
            .write(true)
            .open(&warm.data_path)
            .unwrap();
        let punched = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                32768,
                8192,
            )
        };
        assert_eq!(punched, 0);
        warm.chunk_group_map.set_boot_tag(0);
        drop(warm);

        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let caches = [
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap(),
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap(),
        ];
        thread::scope(|scope| {
            for thread in 0..16usize {
                let (cache, image) = (&caches[thread % 2], &image);
                scope.spawn(move || {
                    for round in 0..64usize {
                        let offset = (thread + round) % 4 * 16384 + (round * 97) % 16000;
                        let mut buf = vec![0u8; 256];
                        cache.read_at(offset as u64, &mut buf).unwrap();
                        assert_eq!(buf, image[offset..offset + 256], "offset: {offset}");
                    }
                });
            }
        });
        assert_eq!(backend.read_calls(), 2);
        let ready: Vec<usize> = (0..4)
            .filter(|&index| caches[0].is_chunk_group_ready(index))
            .collect();
        assert_eq!(ready, [0, 1, 2, 3]);
    }

    #[test]
    fn restart_prefetch_fetches_only_damaged_chunk_groups() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let cache_dir = tempdir().unwrap();
        let warm = LocalBlobCache::open(
            BLOB_ID,
            1,
            cache_dir.path(),
            backend.clone(),
            CacheOptions::default(),
        )
        .unwrap();
        warm.prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
            .unwrap();
        warm.data_file.write_all_at(&[0xff], 100).unwrap();
        warm.chunk_group_map.set_boot_tag(0);
        drop(warm);

        let options = CacheOptions {
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let cache =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap();
        cache
            .prefetch_all(2, Duration::ZERO, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(backend.read_calls(), 2);
        assert!(cache.is_all_ready());
        let mut all = vec![0u8; image.len()];
        cache.read_at(0, &mut all).unwrap();
        assert_eq!(all, image);
    }

    #[test]
    fn read_at_never_checks_fetched_chunk_groups_against_their_digests() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let image = uncompressed_data(&groups);

        for skip_verify_checksums in [false, true] {
            let (data, meta) = from_chunk_groups(
                BlobMetadataCompressor::Zstd,
                16384,
                &groups,
                Some(BlobMetadataDigester::Blake3),
            );
            let meta = with_wrong_chunk_group_digest(&meta, 2);
            let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
            let cache_dir = tempdir().unwrap();
            let options = CacheOptions {
                skip_verify_checksums,
                fetch_size: 0,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();

            let mut all = vec![0u8; image.len()];
            cache.read_at(0, &mut all).unwrap();
            assert_eq!(all, image);
            assert_eq!(backend.read_calls(), 4);
            assert!(cache.is_all_ready());
        }
    }

    #[test]
    fn removed_data_file_is_never_read_as_holes() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);

        for skip_verify_checksums in [false, true] {
            let backend =
                Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data.clone(), &meta));
            let cache_dir = tempdir().unwrap();
            let options = CacheOptions {
                skip_verify_checksums,
                fetch_size: 0,
                ..CacheOptions::default()
            };
            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options)
                    .unwrap();
            cache
                .prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
                .unwrap();
            fs::remove_file(&cache.data_path).unwrap();

            let mut buf = vec![0u8; 64];
            match cache.read_at(16384, &mut buf) {
                Ok(()) => assert_eq!(buf, image[16384..16448]),
                Err(err) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
            }
            assert!(!cache.data_path.exists());
            drop(cache);

            let cache =
                LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend, options).unwrap();
            assert!(cache.ready_ranges(0, 65536).unwrap().is_empty());
            assert!(!cache.is_all_ready());
            let mut all = vec![0u8; image.len()];
            cache.read_at(0, &mut all).unwrap();
            assert_eq!(all, image);
        }
    }

    #[test]
    fn removed_data_file_ignores_the_file_another_process_rebuilt() {
        let groups: Vec<Vec<Vec<u8>>> = (1..=4u8)
            .map(|fill| vec![vec![fill; 12288], vec![!fill; 3996]])
            .collect();
        let (data, meta) = from_chunk_groups(
            BlobMetadataCompressor::Zstd,
            16384,
            &groups,
            Some(BlobMetadataDigester::Blake3),
        );
        let image = uncompressed_data(&groups);
        let backend = Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, data, &meta));
        let cache_dir = tempdir().unwrap();
        let options = CacheOptions {
            skip_verify_checksums: true,
            fetch_size: 0,
            ..CacheOptions::default()
        };
        let old =
            LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend.clone(), options).unwrap();
        old.read_at(0, &mut [0u8; 16]).unwrap();
        fs::remove_file(&old.data_path).unwrap();

        let rebuilt = LocalBlobCache::open(BLOB_ID, 1, cache_dir.path(), backend, options).unwrap();
        rebuilt
            .prefetch_all(1, Duration::ZERO, &AtomicBool::new(false))
            .unwrap();
        assert!(rebuilt.is_all_ready());

        let mut buf = vec![0u8; 16];
        match old.read_at(32768, &mut buf) {
            Ok(()) => assert_eq!(buf, image[32768..32784]),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
        }
        let mut all = vec![0u8; image.len()];
        rebuilt.read_at(0, &mut all).unwrap();
        assert_eq!(all, image);
    }

    #[test]
    fn load_or_fetch_blob_metadata_concurrent_cold_opens_share_one_inode() {
        let payload = vec![0x42u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend: Arc<dyn Backend> =
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload, &meta));
        let cache_dir = tempdir().unwrap();
        let threads = 8usize;

        for round in 0..32 {
            let meta_path = cache_dir
                .path()
                .join(format!("race-{round}{}", BlobMetadata::SUFFIX));
            let barrier = Arc::new(Barrier::new(threads));
            let observed_inodes: Vec<u64> = thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|_| {
                        let barrier = barrier.clone();
                        let backend = backend.clone();
                        let cache_dir = cache_dir.path();
                        let meta_path = &meta_path;
                        scope.spawn(move || {
                            barrier.wait();
                            let loaded = LocalBlobCache::load_or_fetch_blob_metadata(
                                BLOB_ID,
                                cache_dir,
                                meta_path,
                                &backend,
                                ReadKind::Ondemand,
                            )
                            .unwrap();
                            assert_eq!(loaded.chunk_group_count(), 1);
                            fs::metadata(meta_path).unwrap().ino()
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

            let final_ino = fs::metadata(&meta_path).unwrap().ino();
            assert!(
                observed_inodes.iter().all(|&ino| ino == final_ino),
                "round {round}: concurrent cold opens replaced blob.meta inode: {observed_inodes:?}"
            );
        }

        let leftover_temps: Vec<_> = fs::read_dir(cache_dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(BLOB_METADATA_TEMP_PREFIX)
            })
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temp files: {leftover_temps:?}"
        );
    }

    #[test]
    fn load_or_fetch_blob_metadata_replaces_corrupt_file() {
        let payload = vec![0x42u8; 4096];
        let meta = single_chunk_group(&payload);
        let backend: Arc<dyn Backend> =
            Arc::new(FaultBackend::in_memory().with_blob(BLOB_ID, payload, &meta));
        let cache_dir = tempdir().unwrap();
        let meta_path =
            cache_dir
                .path()
                .join(format!("{}{}", hex::encode(BLOB_ID), BlobMetadata::SUFFIX));

        fs::write(&meta_path, b"corrupt").unwrap();
        let corrupt_ino = fs::metadata(&meta_path).unwrap().ino();

        let recovered = LocalBlobCache::load_or_fetch_blob_metadata(
            BLOB_ID,
            cache_dir.path(),
            &meta_path,
            &backend,
            ReadKind::Ondemand,
        )
        .unwrap();
        assert_eq!(recovered.chunk_group_count(), 1);
        assert_ne!(fs::metadata(&meta_path).unwrap().ino(), corrupt_ino);
    }

    #[test]
    fn load_or_fetch_blob_metadata_leaves_no_temp_file_on_backend_error() {
        let backend: Arc<dyn Backend> = Arc::new(FaultBackend::in_memory());
        let cache_dir = tempdir().unwrap();
        let meta_path =
            cache_dir
                .path()
                .join(format!("{}{}", hex::encode(BLOB_ID), BlobMetadata::SUFFIX));

        let err = LocalBlobCache::load_or_fetch_blob_metadata(
            BLOB_ID,
            cache_dir.path(),
            &meta_path,
            &backend,
            ReadKind::Ondemand,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let leftover_temps: Vec<_> = fs::read_dir(cache_dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(BLOB_METADATA_TEMP_PREFIX)
            })
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temp files: {leftover_temps:?}"
        );
    }

    #[test]
    fn leader_guard_drop_recovers_from_poisoned_inflight_map() {
        let inflight = Mutex::new(HashMap::new());
        let flight = Arc::new(Flight::new());
        inflight.lock().unwrap().insert(0, flight.clone());

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = LeaderGuard {
                flight: flight.clone(),
                groups: 0..1,
                inflight: &inflight,
            };
            let _poison = inflight.lock().unwrap();
            panic!("poison inflight mutex");
        }));
        assert!(result.is_err());
        assert!(inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert_eq!(flight.wait().unwrap_err().kind(), io::ErrorKind::Other);
    }
}
