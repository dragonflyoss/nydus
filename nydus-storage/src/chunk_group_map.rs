use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use memmap2::MmapRaw;
use tracing::warn;

/// On-disk magic: 8 raw ASCII bytes ("NDGRPMAP" = Nydus GRouP MAP), written
/// as-is so a hexdump of the file starts with the readable string. Followed
/// by the `feature_compat` and `feature_incompat` words of the blob meta and
/// footer prefix; this local, rebuildable state has no crc32 and no version.
const CHUNK_GROUP_MAP_MAGIC: [u8; 8] = *b"NDGRPMAP";
/// Prefix of temporary files used to publish a new `.group.map` atomically via
/// `persist_noclobber`; stale ones left by a crash are swept by cache GC.
const CHUNK_GROUP_MAP_TEMP_PREFIX: &str = ".group-map-";
/// Fixed header size: one block-sized page, so the bitmap starts on a page
/// boundary; the unused header tail is reserved for future fields.
const CHUNK_GROUP_MAP_HEADER_SIZE: usize = nydus_format::erofs::EROFS_BLOCK_SIZE as usize;

/// Byte offsets of the header fields. `ready_count` and `state` are mutable
/// at runtime, updated atomically through the shared mapping; the others
/// are written once at creation.
const GROUP_MAP_FEATURE_INCOMPAT_OFFSET: usize = 12;
const GROUP_MAP_CHUNK_GROUP_COUNT_OFFSET: usize = 16;
const GROUP_MAP_READY_COUNT_OFFSET: usize = 20;
const GROUP_MAP_STATE_OFFSET: usize = 24;
/// The tag of the boot the ready bits belong to, see [`current_boot_tag`].
/// Zero, as in files written before the field existed, matches no boot.
const GROUP_MAP_BOOT_TAG_OFFSET: usize = 28;
/// `state` bit: every group of this blob is ready. This is only a hint; reset
/// may clear the bitmap while a concurrent writer still updates the header.
const GROUP_MAP_STATE_ALL_READY: u32 = 1;

/// The kernel's random identity of the running boot.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// A 32-bit tag of the running boot: the first four bytes of the kernel's
/// boot id, never zero. `None` when the boot id cannot be read, which
/// disables the restart check rather than resetting on every open.
pub fn current_boot_tag() -> Option<u32> {
    static TAG: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *TAG.get_or_init(|| match std::fs::read_to_string(BOOT_ID_PATH) {
        Ok(text) => boot_tag_from(&text).or_else(|| {
            tracing::warn!("unrecognized boot id {text:?}; ready bits survive restarts");
            None
        }),
        Err(err) => {
            tracing::warn!("cannot read {BOOT_ID_PATH}: {err}; ready bits survive restarts");
            None
        }
    })
}

/// The tag of a boot id such as `8617082a-a178-4e39-bec9-f88dff18f781`: its
/// first eight hex digits, with zero mapped to one so that zero stays free
/// for "no boot".
fn boot_tag_from(boot_id: &str) -> Option<u32> {
    let head = boot_id.trim().get(..8)?;
    if !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(u32::from_str_radix(head, 16).ok()?.max(1))
}

/// Holds `flock(LOCK_EX)` on a file for the guard's lifetime.
#[must_use]
struct FileLockGuard<'a> {
    file: &'a File,
}

impl<'a> FileLockGuard<'a> {
    /// Acquires a non-blocking exclusive flock on `file`, polling with capped
    /// exponential backoff up to 2 seconds.
    fn exclusive(file: &'a File, lock_name: &'static str) -> io::Result<Self> {
        let now = Instant::now();
        let mut backoff = Duration::from_millis(1);
        loop {
            // SAFETY: `file` is a valid open descriptor borrowed for `'a`.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {}
                _ => return Err(err),
            }
            let remaining = Duration::from_secs(2).saturating_sub(now.elapsed());
            if remaining.is_zero() {
                warn!("timed out waiting for {lock_name}");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{lock_name} timeout"),
                ));
            }
            thread::sleep(backoff.min(remaining));
            backoff = (backoff * 2).min(Duration::from_millis(20));
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.file` remains open for the guard's lifetime.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Holds `flock(LOCK_EX)` on a map's backing file for a reset sequence.
#[must_use]
pub(crate) struct ResetGuard<'a> {
    map: &'a ChunkGroupMap,
    _lock: FileLockGuard<'a>,
}

impl<'a> ResetGuard<'a> {
    fn exclusive(map: &'a ChunkGroupMap) -> io::Result<Self> {
        let lock = FileLockGuard::exclusive(&map._file, "chunk group map reset lock")?;
        Ok(Self { map, _lock: lock })
    }

    pub(crate) fn reset(&self) {
        // Stepping by 8 visits each bitmap byte exactly once.
        for index in (0..self.map.chunk_group_count).step_by(8) {
            self.map.bit_byte(index).store(0, Ordering::Release);
        }
        self.map
            .header_u32(GROUP_MAP_READY_COUNT_OFFSET)
            .store(0, Ordering::Release);
        self.map
            .header_u32(GROUP_MAP_STATE_OFFSET)
            .fetch_and(!GROUP_MAP_STATE_ALL_READY, Ordering::AcqRel);
    }
}

/// Persistent per-blob group readiness bitmap, shared across processes.
///
/// The on-disk layout is a 4096-byte header followed by one bit per group:
///
/// ```text
/// offset  size  field
///      0     8  magic                   b"NDGRPMAP"
///      8     4  feature_compat          unknown bits are ignored
///     12     4  feature_incompat        unknown bits reject the file
///     16     4  chunk_group_count
///     20     4  ready_count             advisory, atomically updated
///     24     4  state                   bit 0 ALL_READY, atomically updated
///     28     4  boot_tag                boot the ready bits belong to, 0 none
///     32  4064  reserved                writers zero it, readers ignore it
/// ```
///
/// The bitmap follows at offset 4096. Bytes past it are ignored, so a newer
/// writer may append data announced by a compat feature bit.
///
/// The whole file is
/// mapped `MAP_SHARED` and the bits are accessed with atomic operations, so
/// every process (or thread) that opens the same chunk_group_map file observes
/// `set_ready` updates from all the others through the shared page cache —
/// this is what lets concurrent nydus instances on one node share a single
/// warmed cache. The bits reach the disk through regular kernel writeback,
/// in no order relative to the data they describe, so they are only trusted
/// within the boot named by `boot_tag` (see [`current_boot_tag`]).
///
/// The header additionally carries an `ALL_READY` state hint for the common
/// fully cached case. Since reset may race with a writer's header update,
/// readers confirm the bitmap before using the hint.
pub struct ChunkGroupMap {
    map: MmapRaw,
    chunk_group_count: usize,
    // Keep the backing file open for the lifetime of the mapping.
    _file: File,
}

impl ChunkGroupMap {
    /// Initializes and atomically publishes a map whose decoded groups are all
    /// complete, using a fresh inode so existing hard-linked readers stay
    /// untouched. Callers must publish it only after its matching data and
    /// metadata are durable.
    pub fn create_ready(path: &Path, count: usize) -> io::Result<()> {
        let count_u32 = u32::try_from(count).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("chunk group count {count} exceeds u32::MAX"),
            )
        })?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // Build the complete ready header and bitmap before publishing.
        let mut header = header_bytes(count);
        header[GROUP_MAP_READY_COUNT_OFFSET..GROUP_MAP_READY_COUNT_OFFSET + 4]
            .copy_from_slice(&count_u32.to_le_bytes());
        header[GROUP_MAP_STATE_OFFSET..GROUP_MAP_STATE_OFFSET + 4]
            .copy_from_slice(&GROUP_MAP_STATE_ALL_READY.to_le_bytes());
        if let Some(tag) = current_boot_tag() {
            header[GROUP_MAP_BOOT_TAG_OFFSET..GROUP_MAP_BOOT_TAG_OFFSET + 4]
                .copy_from_slice(&tag.to_le_bytes());
        }

        let bitmap_len = count.div_ceil(8);
        let mut bitmap = vec![0xffu8; bitmap_len];
        let tail_bits = count % 8;
        if tail_bits != 0 {
            bitmap[bitmap_len - 1] = (1u8 << tail_bits) - 1;
        }

        let mut temp_file = tempfile::Builder::new()
            .prefix(CHUNK_GROUP_MAP_TEMP_PREFIX)
            .suffix(".tmp")
            .tempfile_in(parent)?;
        let expected_len = (CHUNK_GROUP_MAP_HEADER_SIZE + bitmap_len) as u64;
        Self::reserve_blocks(temp_file.as_file(), expected_len)?;
        temp_file.as_file_mut().write_all(&header)?;
        temp_file.as_file_mut().write_all(&bitmap)?;
        temp_file.as_file().sync_all()?;
        temp_file.persist(path).map_err(|err| err.error)?;
        Ok(())
    }

    /// Reserves the blocks of the first `len` bytes of `file` without changing
    /// its size, so a ready bit stored through the mapping never allocates.
    #[allow(unused_variables)]
    fn reserve_blocks(file: &File, len: u64) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        loop {
            // SAFETY: fallocate takes no pointers.
            let rc = unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_KEEP_SIZE,
                    0,
                    len as libc::off_t,
                )
            };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EOPNOTSUPP | libc::ENOSYS) => break,
                _ => return Err(err),
            }
        }

        Ok(())
    }

    /// Opens an existing group map at `path`, or creates and publishes a fully
    /// initialized one atomically via `persist_noclobber` without replacing any
    /// existing inode.
    ///
    /// Racing creators build private temporary files and compete atomically at
    /// the directory entry: the single winner publishes its initialized inode
    /// and every loser drops its temporary file and opens the winner's inode.
    fn open_or_create_file(
        path: &Path,
        chunk_group_count: usize,
        expected_len: u64,
    ) -> io::Result<File> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        for _ in 0..4 {
            match OpenOptions::new().read(true).write(true).open(path) {
                Ok(file) => return Ok(file),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }

            let temp_file = tempfile::Builder::new()
                .prefix(CHUNK_GROUP_MAP_TEMP_PREFIX)
                .suffix(".tmp")
                .tempfile_in(parent)?;
            Self::reserve_blocks(temp_file.as_file(), expected_len)?;
            temp_file.as_file().set_len(expected_len)?;
            temp_file
                .as_file()
                .write_all_at(&header_bytes(chunk_group_count), 0)?;

            // Both the winner (to reopen via `path` so `/proc/self/maps` shows
            // the final name on `link`+`unlink` fallbacks) and racing losers
            // (`AlreadyExists`) proceed to open the published inode.
            match temp_file.persist_noclobber(path) {
                Ok(_) => {}
                Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.error),
            }
        }

        OpenOptions::new().read(true).write(true).open(path)
    }

    /// Reads the immutable header prefix (`magic`, feature words, and
    /// `chunk_group_count`) via atomic byte loads.
    fn header_prefix(map: &MmapRaw) -> [u8; GROUP_MAP_READY_COUNT_OFFSET] {
        debug_assert!(map.len() >= CHUNK_GROUP_MAP_HEADER_SIZE);
        std::array::from_fn(|offset| {
            // SAFETY: `map` is at least `CHUNK_GROUP_MAP_HEADER_SIZE` bytes,
            // `offset < GROUP_MAP_READY_COUNT_OFFSET`, and `AtomicU8` has the
            // same layout and alignment as `u8`.
            let byte = unsafe { &*(map.as_ptr().add(offset) as *const AtomicU8) };
            byte.load(Ordering::Relaxed)
        })
    }

    /// Validates the magic, incompatible feature bits, and chunk group count
    /// in an initialized header prefix.
    fn validate_header(
        path: &Path,
        header: &[u8; GROUP_MAP_READY_COUNT_OFFSET],
        chunk_group_count: usize,
    ) -> io::Result<()> {
        if header[..CHUNK_GROUP_MAP_MAGIC.len()] != CHUNK_GROUP_MAP_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk_group_map magic: {}", path.display()),
            ));
        }
        // No incompatible feature is defined yet.
        let incompat = u32::from_le_bytes(
            header[GROUP_MAP_FEATURE_INCOMPAT_OFFSET..GROUP_MAP_FEATURE_INCOMPAT_OFFSET + 4]
                .try_into()
                .expect("4-byte feature_incompat field"),
        );
        if incompat != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "chunk_group_map {} has unsupported incompat features {incompat:#x}",
                    path.display()
                ),
            ));
        }
        let existing = u32::from_le_bytes(
            header[GROUP_MAP_CHUNK_GROUP_COUNT_OFFSET..GROUP_MAP_CHUNK_GROUP_COUNT_OFFSET + 4]
                .try_into()
                .expect("4-byte chunk_group_count field"),
        ) as usize;
        if existing != chunk_group_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "chunk_group_map {} group count mismatch: expected {}, got {}",
                    path.display(),
                    chunk_group_count,
                    existing
                ),
            ));
        }
        Ok(())
    }

    /// Recovers a legacy all-zero header under an exclusive flock, or returns
    /// the validation error if the header is already populated and invalid.
    fn recover_header(
        path: &Path,
        file: &File,
        map: &MmapRaw,
        chunk_group_count: usize,
    ) -> io::Result<()> {
        let _lock = FileLockGuard::exclusive(file, "chunk group map recovery lock")?;
        let err = match Self::validate_header(path, &Self::header_prefix(map), chunk_group_count) {
            Ok(()) => return Ok(()),
            Err(err) => err,
        };

        let mut header = [0u8; CHUNK_GROUP_MAP_HEADER_SIZE];
        file.read_exact_at(&mut header, 0)?;
        if header.iter().all(|byte| *byte == 0) {
            file.write_all_at(&header_bytes(chunk_group_count), 0)?;
            return Ok(());
        }

        Err(err)
    }

    pub fn open(path: &Path, chunk_group_count: usize) -> io::Result<Self> {
        let bytes_len = chunk_group_count.div_ceil(8);
        let expected_len = (CHUNK_GROUP_MAP_HEADER_SIZE + bytes_len) as u64;

        let file = Self::open_or_create_file(path, chunk_group_count, expected_len)?;

        // Fast path: files published by `persist_noclobber` are already sized
        // and carry a valid header, so normal opens take no lock. Only recover
        // legacy 0-byte or all-zero files (e.g. from an older process that
        // crashed between `set_len` and writing the header) under an exclusive
        // flock.
        let mut file_len = file.metadata()?.len();
        if file_len == 0 {
            let _lock = FileLockGuard::exclusive(&file, "chunk group map recovery lock")?;
            file_len = file.metadata()?.len();
            if file_len == 0 {
                Self::reserve_blocks(&file, expected_len)?;
                file.set_len(expected_len)?;
                file.write_all_at(&header_bytes(chunk_group_count), 0)?;
                file_len = expected_len;
            }
        }
        if file_len < expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "chunk_group_map {} is truncated: expected at least {}, got {}",
                    path.display(),
                    expected_len,
                    file_len
                ),
            ));
        }

        let map = MmapRaw::map_raw(&file)?;
        if map.len() < expected_len as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunk_group_map {} mapping size mismatch", path.display()),
            ));
        }

        if Self::validate_header(path, &Self::header_prefix(&map), chunk_group_count).is_err() {
            Self::recover_header(path, &file, &map, chunk_group_count)?;
        }

        let chunk_group_map = Self {
            map,
            chunk_group_count,
            _file: file,
        };
        // Reconcile the ALL_READY flag from the authoritative bitmap. This
        // heals the rare counter skew left by a process that died between
        // setting the last bit and bumping the ready count, and marks
        // fully-warmed blobs (including empty ones) at open time so readers
        // start on the fast path immediately.
        if !chunk_group_map.is_all_ready() && chunk_group_map.scan_all_ready() {
            chunk_group_map.mark_all_ready();
        }
        Ok(chunk_group_map)
    }

    /// Returns an atomic view of the byte holding the ready bit for `index`.
    fn bit_byte(&self, index: usize) -> &AtomicU8 {
        let offset = CHUNK_GROUP_MAP_HEADER_SIZE + index / 8;
        debug_assert!(index < self.chunk_group_count && offset < self.map.len());
        // SAFETY: `offset` is within the mapping checked in `open`, and
        // `AtomicU8` has the same layout and alignment as `u8`.
        unsafe { &*(self.map.as_ptr().add(offset) as *const AtomicU8) }
    }

    /// Atomic view of a mutable u32 header field at `offset`.
    fn header_u32(&self, offset: usize) -> &AtomicU32 {
        debug_assert!(offset % 4 == 0 && offset + 4 <= CHUNK_GROUP_MAP_HEADER_SIZE);
        // Safety: the mapping is page aligned and at least one header page
        // long, and `offset` is a 4-byte-aligned position inside the header,
        // satisfying AtomicU32's alignment and size requirements.
        unsafe { &*(self.map.as_ptr().add(offset) as *const AtomicU32) }
    }

    /// Clear every ready bit and its derived counters, in place.
    ///
    /// Used when the cache data file these bits describe has gone away: each
    /// set bit would otherwise claim bytes that are no longer there, and reads
    /// would silently return the holes of a fresh sparse file.
    ///
    /// Resetting in place rather than unlinking the map and building a new one
    /// is what keeps concurrent processes together: they have this file
    /// mapped, so they observe the reset. Unlinking would leave the newcomer
    /// on a different inode, and from then on neither side could see the
    /// other's readiness — the survivor would keep waiting for groups that,
    /// from its map's point of view, never turn ready.
    pub fn reset(&self) -> io::Result<()> {
        self.lock_for_reset()?.reset();
        Ok(())
    }

    /// Keep orphan detection, reset and data-file recreation under one lock.
    pub(crate) fn lock_for_reset(&self) -> io::Result<ResetGuard<'_>> {
        ResetGuard::exclusive(self)
    }

    /// The tag of the boot the ready bits belong to, zero for none.
    pub(crate) fn boot_tag(&self) -> u32 {
        self.header_u32(GROUP_MAP_BOOT_TAG_OFFSET)
            .load(Ordering::Acquire)
    }

    /// Record that the ready bits belong to the boot tagged `tag`. Callers
    /// clear the bits of an earlier boot first, under the reset lock.
    pub(crate) fn set_boot_tag(&self, tag: u32) {
        self.header_u32(GROUP_MAP_BOOT_TAG_OFFSET)
            .store(tag, Ordering::Release);
    }

    pub fn is_ready(&self, index: usize) -> io::Result<bool> {
        validate_index(index, self.chunk_group_count)?;
        let mask = 1u8 << (index % 8);
        Ok(self.bit_byte(index).load(Ordering::Acquire) & mask != 0)
    }

    /// Whether every index of `range` is ready. Whole bytes are checked at
    /// once; an empty range is ready.
    pub fn is_range_ready(&self, range: Range<usize>) -> io::Result<bool> {
        if range.is_empty() {
            return Ok(true);
        }
        validate_range(range.start, range.end - 1, self.chunk_group_count)?;
        if self.is_all_ready() {
            return Ok(true);
        }
        let mut index = range.start;
        while index < range.end {
            let bits = self.bit_byte(index).load(Ordering::Acquire);
            let first_bit = index % 8;
            let count = (8 - first_bit).min(range.end - index);
            let mask = (((1u16 << count) - 1) as u8) << first_bit;
            if bits & mask != mask {
                return Ok(false);
            }
            index += count;
        }
        Ok(true)
    }

    /// Mark every index of `range` ready.
    pub fn set_range_ready(&self, range: Range<usize>) -> io::Result<()> {
        for index in range {
            self.set_ready(index)?;
        }
        Ok(())
    }

    pub fn ready_ranges(&self, first: usize, last: usize) -> io::Result<Vec<Range<usize>>> {
        validate_range(first, last, self.chunk_group_count)?;

        // Fast path: a fully-ready blob needs no bit scanning at all.
        if self.is_all_ready() {
            // A Vec holding one Range value is exactly what callers expect.
            #[allow(clippy::single_range_in_vec_init)]
            return Ok(vec![first..last + 1]);
        }

        let mut ranges = Vec::new();
        let mut start = None;
        for index in first..=last {
            match (start, self.is_ready(index)?) {
                (None, true) => start = Some(index),
                (Some(range_start), false) => {
                    ranges.push(range_start..index);
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(range_start) = start {
            ranges.push(range_start..last + 1);
        }
        Ok(ranges)
    }

    pub fn set_ready(&self, index: usize) -> io::Result<()> {
        validate_index(index, self.chunk_group_count)?;
        let mask = 1u8 << (index % 8);
        let previous = self.bit_byte(index).fetch_or(mask, Ordering::AcqRel);
        if previous & mask == 0 {
            // This call made the 0→1 transition (exactly one process does,
            // per group), so it owns bumping the shared ready count. When the
            // count reaches the total, latch the ALL_READY hint.
            let count = self
                .header_u32(GROUP_MAP_READY_COUNT_OFFSET)
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            if count as usize >= self.chunk_group_count {
                self.mark_all_ready();
            }
        }
        Ok(())
    }

    /// The header is advisory: a writer can publish its counter update after
    /// a concurrent reset cleared the bitmap. Confirm the bits before using
    /// the whole-blob fast path.
    pub fn is_all_ready(&self) -> bool {
        self.header_u32(GROUP_MAP_STATE_OFFSET)
            .load(Ordering::Acquire)
            & GROUP_MAP_STATE_ALL_READY
            != 0
            && self.scan_all_ready()
    }

    /// True when every group is marked ready. Checks the ALL_READY hint first;
    /// otherwise scans the shared bitmap and latches the hint when the
    /// scan proves completion (also healing any ready-count skew left by a
    /// crashed writer). The answer reflects updates from other processes.
    pub fn latch_all_ready(&self) -> bool {
        if self.is_all_ready() {
            return true;
        }
        if self.scan_all_ready() {
            self.mark_all_ready();
            return true;
        }
        false
    }

    /// Authoritative scan of the bitmap (masking the partial final byte).
    fn scan_all_ready(&self) -> bool {
        for index in (0..self.chunk_group_count).step_by(8) {
            let bits = self.bit_byte(index).load(Ordering::Acquire);
            let remaining = self.chunk_group_count - index;
            let mask = if remaining >= 8 {
                0xFF
            } else {
                (1u8 << remaining) - 1
            };
            if bits & mask != mask {
                return false;
            }
        }
        true
    }

    fn mark_all_ready(&self) {
        // Keep the advisory ready counter honest as well: when the flag is
        // latched from a bitmap scan (heal path), the counter may still be
        // short from a crashed writer. Every bit is set at this point, so no
        // concurrent 0→1 increment can race with this store.
        self.header_u32(GROUP_MAP_READY_COUNT_OFFSET)
            .store(self.chunk_group_count as u32, Ordering::Release);
        self.header_u32(GROUP_MAP_STATE_OFFSET)
            .fetch_or(GROUP_MAP_STATE_ALL_READY, Ordering::AcqRel);
    }

    /// Advisory shared count of groups marked ready. It may be temporarily
    /// skewed by a concurrent reset.
    #[cfg(test)]
    fn ready_count(&self) -> usize {
        self.header_u32(GROUP_MAP_READY_COUNT_OFFSET)
            .load(Ordering::Acquire) as usize
    }
}

fn header_bytes(chunk_group_count: usize) -> [u8; CHUNK_GROUP_MAP_HEADER_SIZE] {
    let mut header = [0u8; CHUNK_GROUP_MAP_HEADER_SIZE];
    header[..8].copy_from_slice(&CHUNK_GROUP_MAP_MAGIC);
    // The feature words, ready count and state start at zero; the remaining
    // header tail is reserved and stays zero.
    header[GROUP_MAP_CHUNK_GROUP_COUNT_OFFSET..GROUP_MAP_CHUNK_GROUP_COUNT_OFFSET + 4]
        .copy_from_slice(&(chunk_group_count as u32).to_le_bytes());
    header
}

fn validate_index(index: usize, chunk_group_count: usize) -> io::Result<()> {
    if index >= chunk_group_count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("group index {index} out of range {chunk_group_count}"),
        ));
    }
    Ok(())
}

fn validate_range(first: usize, last: usize, chunk_group_count: usize) -> io::Result<()> {
    validate_index(first, chunk_group_count)?;
    validate_index(last, chunk_group_count)?;
    if first > last {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid group range",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{mpsc, Arc, Barrier};
    use tempfile::tempdir;

    #[cfg(target_os = "linux")]
    #[test]
    fn group_map_reserves_its_blocks_at_creation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        let groups = 1_000_000;
        let expected = (CHUNK_GROUP_MAP_HEADER_SIZE + groups / 8) as u64;

        let map = ChunkGroupMap::open(&path, groups).unwrap();
        map.set_ready(groups - 1).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), expected);

        // Only a filesystem that reserves blocks can be held to it.
        let probe = File::create(dir.path().join("probe")).unwrap();
        ChunkGroupMap::reserve_blocks(&probe, expected).unwrap();
        if probe.metadata().unwrap().blocks() * 512 >= expected {
            assert!(meta.blocks() * 512 >= expected);
        }
    }

    #[test]
    fn group_map_persists_ready_bits() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        let map = ChunkGroupMap::open(&path, 10).unwrap();
        assert!(!map.is_ready(3).unwrap());
        map.set_ready(3).unwrap();
        map.set_ready(9).unwrap();
        assert!(map.is_ready(3).unwrap());
        assert!(map.is_ready(9).unwrap());

        let reopened = ChunkGroupMap::open(&path, 10).unwrap();
        assert!(reopened.is_ready(3).unwrap());
        assert!(reopened.is_ready(9).unwrap());
        assert!(!reopened.is_ready(2).unwrap());
    }

    #[test]
    fn group_map_updates_are_visible_across_handles() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        // Two live handles on the same file model two concurrent processes:
        // bits set through one must be observed by the other without reopen.
        let writer = ChunkGroupMap::open(&path, 20).unwrap();
        let observer = ChunkGroupMap::open(&path, 20).unwrap();
        assert!(!observer.is_ready(7).unwrap());
        writer.set_ready(7).unwrap();
        assert!(observer.is_ready(7).unwrap());
        assert!(!observer.latch_all_ready());

        for index in 0..20 {
            writer.set_ready(index).unwrap();
        }
        assert!(observer.latch_all_ready());
    }

    #[test]
    fn group_map_reports_merged_ready_ranges() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        let map = ChunkGroupMap::open(&path, 10).unwrap();
        for index in [1, 2, 4, 7, 8, 9] {
            map.set_ready(index).unwrap();
        }

        assert_eq!(map.ready_ranges(0, 9).unwrap(), vec![1..3, 4..5, 7..10]);
        assert_eq!(map.ready_ranges(7, 9).unwrap(), vec![7..10]);
        assert_eq!(map.ready_ranges(0, 8).unwrap(), vec![1..3, 4..5, 7..9]);
        assert_eq!(map.ready_ranges(8, 9).unwrap(), vec![8..10]);
    }

    #[test]
    fn group_map_rejects_count_mismatch() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        ChunkGroupMap::open(&path, 10).unwrap();
        assert!(ChunkGroupMap::open(&path, 11).is_err());
    }

    #[test]
    fn group_map_heals_all_zero_header_race() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        // Model the concurrent-creation race window: another process ran
        // `set_len` but has not written the header yet, so we map a fully
        // sized, all-zero file. Open must heal the header and proceed.
        let chunk_group_count = 10usize;
        let expected_len = (CHUNK_GROUP_MAP_HEADER_SIZE + chunk_group_count.div_ceil(8)) as u64;
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        file.set_len(expected_len).unwrap();
        drop(file);

        let map = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        map.set_ready(4).unwrap();
        assert!(map.is_ready(4).unwrap());

        // The healed header persists: a reopen validates magic/count normally.
        let reopened = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        assert!(reopened.is_ready(4).unwrap());
    }

    #[test]
    fn group_map_rejects_corrupt_magic_and_size() {
        let dir = tempdir().unwrap();

        // Correctly sized file with non-zero garbage: not a race window,
        // must be rejected instead of silently reinitialized.
        let garbage = dir.path().join("garbage.group.map");
        let expected_len = CHUNK_GROUP_MAP_HEADER_SIZE + 10usize.div_ceil(8);
        std::fs::write(&garbage, vec![0xABu8; expected_len]).unwrap();
        assert!(ChunkGroupMap::open(&garbage, 10).is_err());

        // Existing file shorter than the expected layout.
        let truncated = dir.path().join("truncated.group.map");
        std::fs::write(&truncated, vec![0u8; expected_len - 1]).unwrap();
        assert!(ChunkGroupMap::open(&truncated, 10).is_err());
    }

    #[test]
    fn group_map_ignores_bytes_past_the_bitmap() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        ChunkGroupMap::open(&path, 10)
            .unwrap()
            .set_ready(3)
            .unwrap();

        // A newer writer's trailing data does not stop an older reader.
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        file.write_all_at(&[0x5a; 4096], len).unwrap();
        let reopened = ChunkGroupMap::open(&path, 10).unwrap();
        assert!(reopened.is_ready(3).unwrap());
        assert!(!reopened.is_ready(4).unwrap());
    }

    #[test]
    fn group_map_latches_all_ready_flag_on_last_bit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        let writer = ChunkGroupMap::open(&path, 9).unwrap();
        let observer = ChunkGroupMap::open(&path, 9).unwrap();
        assert!(!writer.is_all_ready());

        for index in 0..8 {
            writer.set_ready(index).unwrap();
            assert!(!writer.is_all_ready(), "flag latched early at {index}");
        }
        writer.set_ready(8).unwrap();

        // Both the setter and a concurrent observer see the shared hint.
        assert!(writer.is_all_ready());
        assert!(observer.is_all_ready());
        assert!(observer.latch_all_ready());

        // ready_ranges collapses to the whole span on the fast path.
        assert_eq!(observer.ready_ranges(0, 8).unwrap(), vec![0..9]);

        // And the flag persists on disk.
        let reopened = ChunkGroupMap::open(&path, 9).unwrap();
        assert!(reopened.is_all_ready());
    }

    #[test]
    fn create_ready_initializes_only_valid_bits() {
        for count in [0, 8, 19] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ready.map");
            ChunkGroupMap::create_ready(&path, count).unwrap();
            let map = ChunkGroupMap::open(&path, count).unwrap();
            assert!(map.is_all_ready());
            assert_eq!(map.ready_count(), count);
            assert_eq!(map.boot_tag(), current_boot_tag().unwrap_or_default());
            if count == 19 {
                assert_eq!(map.bit_byte(16).load(Ordering::Relaxed), 0b111);
            }
        }
    }

    #[test]
    fn group_map_heals_ready_count_skew_from_bitmap() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        // Model a writer that died between setting bits and bumping the ready
        // count: craft a file whose bitmap is fully set but whose state and
        // ready count are still zero.
        let chunk_group_count = 10usize;
        {
            let map = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
            drop(map);
        }
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[0xFF, 0x03], CHUNK_GROUP_MAP_HEADER_SIZE as u64)
            .unwrap();
        drop(file);

        // Open reconciles the flag from the authoritative bitmap.
        let map = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        assert!(map.is_all_ready());
        assert!(map.latch_all_ready());
        // The heal path also corrects the advisory ready counter.
        assert_eq!(map.ready_count(), chunk_group_count);
    }

    #[test]
    fn group_map_empty_blob_is_all_ready() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        let map = ChunkGroupMap::open(&path, 0).unwrap();
        assert!(map.is_all_ready());
        assert!(map.latch_all_ready());
    }

    #[test]
    fn group_map_header_carries_features_and_state() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        let map = ChunkGroupMap::open(&path, 3).unwrap();
        map.set_range_ready(0..3).unwrap();
        drop(map);

        let bytes = std::fs::read(&path).unwrap();
        let field = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!(&bytes[..8], b"NDGRPMAP");
        assert_eq!((field(8), field(12)), (0, 0));
        assert_eq!((field(16), field(20), field(24)), (3, 3, 1));

        // An unknown compat feature is ignored, an unknown incompat one rejects.
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&1u32.to_le_bytes(), 8).unwrap();
        assert!(ChunkGroupMap::open(&path, 3).unwrap().is_all_ready());
        file.write_all_at(&1u32.to_le_bytes(), 12).unwrap();
        let err = ChunkGroupMap::open(&path, 3).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn group_map_bit_boundaries_and_range_checks() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");

        // 9 groups spill into a second bitmap byte; exercise both byte
        // boundaries and the partial final byte in latch_all_ready().
        let map = ChunkGroupMap::open(&path, 9).unwrap();
        for index in [0usize, 7, 8] {
            assert!(!map.is_ready(index).unwrap());
            map.set_ready(index).unwrap();
            assert!(map.is_ready(index).unwrap());
        }
        for index in [1usize, 6] {
            assert!(!map.is_ready(index).unwrap(), "neighbor bit {index} leaked");
        }
        assert!(!map.latch_all_ready());
        for index in 0..9 {
            map.set_ready(index).unwrap();
        }
        assert!(map.latch_all_ready());

        // Out-of-range indexes are rejected, not silently wrapped.
        assert_eq!(
            map.is_ready(9).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            map.set_ready(9).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn group_map_concurrent_setters_lose_no_updates() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        let chunk_group_count = 4096usize;

        // Two handles (modeling two processes) hammer interleaved indexes so
        // nearly every fetch_or contends on a byte shared with the other
        // writer. Any non-atomic read-modify-write would lose bits here.
        let even = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        let odd = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for index in (0..chunk_group_count).step_by(2) {
                    even.set_ready(index).unwrap();
                }
            });
            scope.spawn(|| {
                for index in (1..chunk_group_count).step_by(2) {
                    odd.set_ready(index).unwrap();
                }
            });
        });

        let verify = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        for index in 0..chunk_group_count {
            assert!(verify.is_ready(index).unwrap(), "lost update at {index}");
        }
        assert!(verify.latch_all_ready());
    }

    #[test]
    fn group_map_scales_to_large_group_counts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        // 1M groups ≈ a 2TiB blob at the default 2MiB group size — far above
        // anything real. The old implementation issued a write syscall per
        // set_ready; the mmap version must stay in-memory fast.
        let chunk_group_count = 1_000_000usize;

        let now = std::time::Instant::now();
        let map = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        for index in 0..chunk_group_count {
            map.set_ready(index).unwrap();
        }
        for index in 0..chunk_group_count {
            assert!(map.is_ready(index).unwrap());
        }
        assert!(map.latch_all_ready());
        let elapsed = now.elapsed();
        // Generous bound (debug builds included): catches only pathological
        // regressions such as reintroducing per-bit file I/O.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "chunk_group_map operations too slow: {elapsed:?}"
        );
    }

    #[test]
    fn boot_tag_is_the_nonzero_head_of_the_boot_id() {
        for (boot_id, expected) in [
            ("8617082a-a178-4e39-bec9-f88dff18f781\n", Some(0x8617_082a)),
            ("FFFFFFFF-0000-0000-0000-000000000000", Some(u32::MAX)),
            ("00000000-a178-4e39-bec9-f88dff18f781", Some(1)),
            ("00000001-a178-4e39-bec9-f88dff18f781", Some(1)),
            ("8617082", None),
            ("8617082z-a178-4e39-bec9-f88dff18f781", None),
            ("", None),
        ] {
            assert_eq!(boot_tag_from(boot_id), expected, "{boot_id:?}");
        }
        if let Ok(text) = std::fs::read_to_string(BOOT_ID_PATH) {
            assert_eq!(current_boot_tag(), boot_tag_from(&text));
            assert_ne!(current_boot_tag(), Some(0));
        }
    }

    #[test]
    fn boot_tag_is_shared_persisted_and_kept_by_reset() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob.group.map");
        let map = ChunkGroupMap::open(&path, 10).unwrap();
        assert_eq!(map.boot_tag(), 0, "a new map belongs to no boot");

        let peer = ChunkGroupMap::open(&path, 10).unwrap();
        map.set_boot_tag(0x1234_5678);
        assert_eq!(peer.boot_tag(), 0x1234_5678);
        map.set_ready(3).unwrap();
        map.reset().unwrap();
        assert!(!peer.is_ready(3).unwrap());
        assert_eq!(peer.boot_tag(), 0x1234_5678, "reset leaves the tag alone");
        drop((map, peer));

        let reopened = ChunkGroupMap::open(&path, 10).unwrap();
        assert_eq!(reopened.boot_tag(), 0x1234_5678);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            bytes[GROUP_MAP_BOOT_TAG_OFFSET..GROUP_MAP_BOOT_TAG_OFFSET + 4],
            0x1234_5678u32.to_le_bytes()
        );
    }

    #[test]
    fn group_map_concurrent_open_preserves_boot_tag_and_ready_state() {
        let dir = tempdir().unwrap();
        let chunk_group_count = 16usize;
        let threads = 8usize;

        for round in 0..200 {
            let path = dir.path().join(format!("race-{round}.group.map"));
            let barrier = Arc::new(Barrier::new(threads));
            let results: Vec<_> = thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|_| {
                        let barrier = barrier.clone();
                        let path = &path;
                        scope.spawn(move || {
                            barrier.wait();
                            let map = ChunkGroupMap::open(path, chunk_group_count)?;
                            map.set_boot_tag(0x1234_5678);
                            map.set_ready(0)?;
                            let ino = map._file.metadata()?.ino();
                            Ok::<_, io::Error>((map, ino))
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

            let mut expected_ino = None;
            for result in &results {
                let (_, ino) = result
                    .as_ref()
                    .unwrap_or_else(|err| panic!("round {round}: concurrent open failed: {err:?}"));
                if let Some(first) = expected_ino {
                    assert_eq!(
                        *ino, first,
                        "round {round}: concurrent openers landed on different inodes"
                    );
                } else {
                    expected_ino = Some(*ino);
                }
            }
            let verify = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
            assert_eq!(
                verify._file.metadata().unwrap().ino(),
                expected_ino.unwrap()
            );
            assert_eq!(
                verify.boot_tag(),
                0x1234_5678,
                "round {round}: lagging creator overwrote boot_tag"
            );
            assert!(verify.is_ready(0).unwrap());
            assert_eq!(
                verify.ready_count(),
                1,
                "round {round}: lagging creator overwrote ready_count"
            );
        }

        let leftover_temps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(CHUNK_GROUP_MAP_TEMP_PREFIX)
            })
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temp files: {leftover_temps:?}"
        );
    }

    #[test]
    fn group_map_existing_open_is_lock_free_and_preserves_inode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("existing.group.map");
        let map = ChunkGroupMap::open(&path, 16).unwrap();
        let original_ino = map._file.metadata().unwrap().ino();
        map.set_boot_tag(0x1234_5678);
        map.set_ready(5).unwrap();

        let _guard = map.lock_for_reset().unwrap();
        let reopened = ChunkGroupMap::open(&path, 16).unwrap();
        assert_eq!(reopened._file.metadata().unwrap().ino(), original_ino);
        assert_eq!(reopened.boot_tag(), 0x1234_5678);
        assert!(reopened.is_ready(5).unwrap());
        assert_eq!(reopened.ready_count(), 1);
    }

    #[test]
    fn group_map_recovers_legacy_empty_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy-empty.group.map");
        let chunk_group_count = 16usize;
        let expected_len = (CHUNK_GROUP_MAP_HEADER_SIZE + chunk_group_count.div_ceil(8)) as u64;

        let empty = File::create(&path).unwrap();
        let original_ino = empty.metadata().unwrap().ino();
        drop(empty);

        let map = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        assert_eq!(map._file.metadata().unwrap().ino(), original_ino);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), expected_len);
        map.set_ready(3).unwrap();
        drop(map);

        let reopened = ChunkGroupMap::open(&path, chunk_group_count).unwrap();
        assert_eq!(reopened._file.metadata().unwrap().ino(), original_ino);
        assert!(reopened.is_ready(3).unwrap());
    }

    #[test]
    fn group_map_legacy_zero_recovery_serializes_under_flock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy-zero.group.map");
        let chunk_group_count = 16usize;
        let expected_len = (CHUNK_GROUP_MAP_HEADER_SIZE + chunk_group_count.div_ceil(8)) as u64;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        file.set_len(expected_len).unwrap();

        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let opener_path = path.clone();
        let opener = thread::spawn(move || {
            ready_tx.send(()).unwrap();
            done_tx
                .send(ChunkGroupMap::open(&opener_path, chunk_group_count))
                .unwrap();
        });

        ready_rx.recv().unwrap();
        assert!(
            matches!(
                done_rx.recv_timeout(Duration::from_millis(150)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "second opener must wait while legacy recovery holds the lock"
        );

        let mut header = header_bytes(chunk_group_count);
        header[GROUP_MAP_BOOT_TAG_OFFSET..GROUP_MAP_BOOT_TAG_OFFSET + 4]
            .copy_from_slice(&0x1234_5678u32.to_le_bytes());
        file.write_all_at(&header, 0).unwrap();
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) }, 0);

        let map = done_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(map.boot_tag(), 0x1234_5678);
        opener.join().unwrap();
    }

    #[test]
    fn set_ready_saturates_corrupted_ready_count() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("saturated.group.map");
        let map = ChunkGroupMap::open(&path, 4).unwrap();
        map.header_u32(GROUP_MAP_READY_COUNT_OFFSET)
            .store(u32::MAX, Ordering::Release);

        map.set_ready(0).unwrap();
        assert!(map.is_ready(0).unwrap());
        assert!(!map.is_all_ready());
    }

    #[test]
    fn create_ready_publishes_fresh_ready_inode_for_zero_aligned_and_partial_counts() {
        let dir = tempdir().unwrap();

        for count in [0usize, 5, 8, 13] {
            let path = dir.path().join(format!("ready-{count}.group.map"));
            ChunkGroupMap::create_ready(&path, count).unwrap();
            let first_ino = std::fs::metadata(&path).unwrap().ino();

            let map = ChunkGroupMap::open(&path, count).unwrap();
            assert!(map.is_all_ready());
            assert_eq!(map.ready_count(), count);
            for index in 0..count {
                assert!(map.is_ready(index).unwrap());
            }
            if count % 8 != 0 {
                let last_byte = map.bit_byte(count - 1).load(Ordering::Acquire);
                assert_eq!(last_byte, (1u8 << (count % 8)) - 1);
            }
            drop(map);

            ChunkGroupMap::create_ready(&path, count).unwrap();
            let second_ino = std::fs::metadata(&path).unwrap().ino();
            assert_ne!(first_ino, second_ino);
        }
    }
}
