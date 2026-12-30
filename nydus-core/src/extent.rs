//! Extent primitives: [`Extent`] maps one span of a source
//! view (flattened device or file) to its backing file location, shared by the crate-root
//! [`NydusCore`](crate::NydusCore) flat-device view and the per-file
//! [`Node`](crate::entry::Node) API.

use std::io;
use std::os::fd::RawFd;

use crate::reader::ErofsReader;
use nydus_error::{Context, Error, Result};
use nydus_storage::io::pread_aligned;

/// One resolved extent: maps `[source_offset, source_offset + len)` of the
/// source view to its mmap-ready backing location `(fd, offset)`, in the
/// fiemap `logical -> physical` sense.
///
/// `fd` is always a real file descriptor. Zero-filled ranges use the
/// core-owned `/dev/zero` fd with `offset == 0`; callers can compare
/// against [`NydusCore::zero_fd`](crate::NydusCore::zero_fd) to recognize
/// those ranges for optimized copy-mode handling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Extent {
    /// Raw fd backing this range. The fd is owned by the core/cache and
    /// must not be closed by the caller.
    pub fd: RawFd,
    /// Byte offset within `fd`. For zero-filled ranges this is always `0`.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// Offset in the source view: flattened-device offset for
    /// [`NydusCore`](crate::NydusCore) ranges, file-relative offset for
    /// [`Node`](crate::entry::Node) ranges.
    pub source_offset: u64,
}

impl Extent {
    pub(crate) fn new(fd: RawFd, offset: u64, len: u64, source_offset: u64) -> Self {
        Self {
            fd,
            offset,
            len,
            source_offset,
        }
    }
}

/// How a range resolution treats missing data: `Fetch` pulls it into the
/// cache, `Probe` only reports readiness. Shared by the flat-device and
/// per-file resolution paths and by transports (e.g. uffd).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveMode {
    Fetch,
    Probe,
}

/// A blob-relative range to resolve into [`Extent`]s.
#[derive(Clone, Copy)]
pub(crate) struct BlobRangeSpec {
    pub(crate) index: u16,
    pub(crate) offset: u64,
    pub(crate) len: u64,
    pub(crate) source_offset: u64,
}

/// Clamp `[offset, offset + len)` to `limit` and return the exclusive end,
/// or `None` when the clamped range is empty (zero length, or entirely past
/// `limit`). Errors only when `offset + len` overflows.
pub(crate) fn clamped_range_end(offset: u64, len: u64, limit: u64) -> Result<Option<u64>> {
    if len == 0 {
        return Ok(None);
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| Error::Overflow("range offset + length overflow".to_string()))?
        .min(limit);
    if offset >= end {
        return Ok(None);
    }
    Ok(Some(end))
}

/// Accumulates the [`Extent`]s of one resolution pass.
///
/// Owns the state the resolution loops share — the output vector, the
/// `/dev/zero` fd used for hole handling and merge detection, and the reader
/// whose blob caches blob-relative spans resolve against.
pub(crate) struct ExtentResolver<'a> {
    reader: &'a ErofsReader,
    zero_fd: RawFd,
    ranges: Vec<Extent>,
}

impl<'a> ExtentResolver<'a> {
    pub(crate) fn new(reader: &'a ErofsReader, zero_fd: RawFd) -> Self {
        Self {
            reader,
            zero_fd,
            ranges: Vec::new(),
        }
    }

    /// Append `range`, merging it into the previous range when both are backed
    /// by the same fd and contiguous (adjacent zero-fd ranges also merge).
    pub(crate) fn push(&mut self, range: Extent) {
        if range.len == 0 {
            return;
        }
        if let Some(last) = self.ranges.last_mut() {
            let source_contiguous = last.source_offset + last.len == range.source_offset;
            let file_contiguous = last.offset + last.len == range.offset;
            let both_zero = last.fd == self.zero_fd
                && range.fd == self.zero_fd
                && last.offset == 0
                && range.offset == 0;
            if last.fd == range.fd && source_contiguous && (file_contiguous || both_zero) {
                last.len += range.len;
                return;
            }
        }
        self.ranges.push(range);
    }

    /// Resolve `spec` against its blob cache and append the results: fetch
    /// missing data first in [`ResolveMode::Fetch`], append only cache-ready
    /// intervals in [`ResolveMode::Probe`].
    pub(crate) fn push_blob(&mut self, spec: BlobRangeSpec, mode: ResolveMode) -> Result<()> {
        let cache = self
            .reader
            .blob_cache(spec.index)
            .with_context(|| format!("failed to open blob {}", spec.index))?;
        let fd = cache
            .cache_fd()
            .with_context(|| format!("failed to get cache fd for blob {}", spec.index))?;

        match mode {
            ResolveMode::Fetch => {
                cache.ensure_range(spec.offset, spec.len).with_context(|| {
                    format!(
                        "failed to fetch blob {} range [{}, +{})",
                        spec.index, spec.offset, spec.len
                    )
                })?;
                self.push(Extent::new(fd, spec.offset, spec.len, spec.source_offset));
            }
            ResolveMode::Probe => {
                for ready in cache.ready_ranges(spec.offset, spec.len)? {
                    self.push(Extent::new(
                        fd,
                        ready.start,
                        ready.end - ready.start,
                        spec.source_offset + (ready.start - spec.offset),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Append the blob range covering the requested chunk groups, clipped to
    /// the blob's device-table bounds.
    pub(crate) fn push_blob_chunk_group_range(
        &mut self,
        spec: BlobRangeSpec,
        end: u64,
    ) -> Result<()> {
        let cache = self
            .reader
            .blob_cache(spec.index)
            .with_context(|| format!("failed to open blob {}", spec.index))?;
        let fd = cache
            .cache_fd()
            .with_context(|| format!("failed to get cache fd for blob {}", spec.index))?;
        let group = cache
            .ensure_chunk_group_range(spec.offset, spec.len)
            .with_context(|| format!("failed to fetch chunk groups of blob {}", spec.index))?;
        let base = spec.source_offset - spec.offset;
        let end = group.end.min(end - base);
        self.push(Extent::new(
            fd,
            group.start,
            end - group.start,
            base + group.start,
        ));
        Ok(())
    }

    /// Consume the resolver and return the accumulated ranges.
    pub(crate) fn finish(self) -> Vec<Extent> {
        self.ranges
    }

    fn fetch_blob(&self, spec: &BlobRangeSpec) -> Result<()> {
        let cache = self
            .reader
            .blob_cache(spec.index)
            .with_context(|| format!("failed to open blob {}", spec.index))?;
        cache.ensure_range(spec.offset, spec.len).with_context(|| {
            format!(
                "failed to fetch blob {} range [{}, +{})",
                spec.index, spec.offset, spec.len
            )
        })
    }

    /// Fetch distinct blob segments concurrently, propagating fetch failures.
    pub(crate) fn fetch_blobs(&self, specs: &[BlobRangeSpec]) -> Result<()> {
        match specs {
            [] => Ok(()),
            [spec] => self.fetch_blob(spec),
            _ => std::thread::scope(|scope| {
                let workers: Vec<_> = specs
                    .iter()
                    .map(|spec| scope.spawn(move || self.fetch_blob(spec)))
                    .collect();
                for worker in workers {
                    worker
                        .join()
                        .map_err(|_| Error::Io(io::Error::other("blob fetch worker panicked")))??;
                }
                Ok(())
            }),
        }
    }
}

/// Reads the files backing the flattened device through aligned `pread`, so a
/// cache file opened with `O_DIRECT` bypasses the page cache instead of being
/// mapped. The type keeps no state: the aligned bounce buffer is allocated per
/// call, and the backing files never shrink, so a read reaching past the end of
/// a file still returns the zero-filled tail a sparse block device expects.
#[derive(Default)]
pub struct ExtentCache;

impl ExtentCache {
    /// Copy `ranges` into `buf`, where `buf` starts at flattened device `offset`.
    ///
    /// `fetch_flat_ranges` returns ranges ordered by `source_offset`, but it may
    /// stop short of the requested length (e.g. past `flat_size`). Any byte not
    /// covered by a range - before, between or after them - reads as zero, which
    /// is what a block device with sparse backing returns.
    pub fn copy_ranges(
        &self,
        ranges: &[Extent],
        offset: u64,
        zero_fd: RawFd,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let mut cursor = 0usize;
        for range in ranges {
            // Where this range lands in `buf`, clipping the part that starts before
            // the requested offset.
            let (start, clipped) = if range.source_offset >= offset {
                ((range.source_offset - offset) as usize, 0u64)
            } else {
                let behind = offset - range.source_offset;
                if behind >= range.len {
                    continue;
                }
                (0usize, behind)
            };
            if start >= buf.len() {
                continue;
            }
            if start > cursor {
                buf[cursor..start].fill(0);
                cursor = start;
            }
            let end = (start + (range.len - clipped) as usize).min(buf.len());
            if end <= cursor {
                continue;
            }

            let dst = &mut buf[cursor..end];
            let src_offset = range.offset + clipped + (cursor - start) as u64;
            if range.fd == zero_fd {
                dst.fill(0);
            } else {
                let buf = pread_aligned(range.fd, src_offset, dst.len())?;
                dst.copy_from_slice(&buf.as_slice()[..dst.len()]);
            }
            cursor = end;
        }

        if cursor < buf.len() {
            buf[cursor..].fill(0);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;

    const ZERO_FD: RawFd = -1;

    /// A temp file holding `data`, kept alive for the fd's lifetime.
    fn temp_file(data: &[u8]) -> std::fs::File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(data).unwrap();
        file
    }

    fn range(fd: RawFd, offset: u64, len: u64, source_offset: u64) -> Extent {
        Extent {
            fd,
            offset,
            len,
            source_offset,
        }
    }

    #[test]
    fn copies_contiguous_ranges_from_multiple_files() {
        let meta = temp_file(b"BOOTSTRAP");
        let blob = temp_file(b"__BLOBDATA");

        // Flattened layout: bootstrap at 0..4, blob at 4..12 (from byte 2 of
        // the blob file, i.e. skipping its "__" prefix).
        let ranges = [
            range(meta.as_raw_fd(), 0, 4, 0),
            range(blob.as_raw_fd(), 2, 8, 4),
        ];

        let mut buf = [0xffu8; 12];
        ExtentCache
            .copy_ranges(&ranges, 0, ZERO_FD, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"BOOTBLOBDATA");
    }

    #[test]
    fn zero_fills_gaps_and_the_tail() {
        let blob = temp_file(b"DATA");

        // A hole at 0..4, blob data at 4..8, nothing beyond.
        let ranges = [range(ZERO_FD, 0, 4, 0), range(blob.as_raw_fd(), 0, 4, 4)];

        let mut buf = [0xffu8; 12];
        ExtentCache
            .copy_ranges(&ranges, 0, ZERO_FD, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"\0\0\0\0DATA\0\0\0\0");
    }

    #[test]
    fn zero_fills_ranges_missing_from_the_middle() {
        let head = temp_file(b"HEAD");
        let tail = temp_file(b"TAIL");

        // 4..8 is not covered by any range and must read back as zeroes.
        let ranges = [
            range(head.as_raw_fd(), 0, 4, 0),
            range(tail.as_raw_fd(), 0, 4, 8),
        ];

        let mut buf = [0xffu8; 12];
        ExtentCache
            .copy_ranges(&ranges, 0, ZERO_FD, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"HEAD\0\0\0\0TAIL");
    }

    #[test]
    fn honours_a_non_zero_request_offset() {
        let blob = temp_file(b"0123456789");

        // Reading 4 bytes at flattened offset 4, served by a range that starts
        // at flattened offset 2: the first two bytes of the range are skipped.
        let ranges = [range(blob.as_raw_fd(), 0, 8, 2)];

        let mut buf = [0xffu8; 4];
        ExtentCache
            .copy_ranges(&ranges, 4, ZERO_FD, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"2345");
    }

    #[test]
    fn truncates_ranges_that_overshoot_the_buffer() {
        let blob = temp_file(b"0123456789");
        let ranges = [range(blob.as_raw_fd(), 0, 10, 0)];

        let mut buf = [0xffu8; 4];
        ExtentCache
            .copy_ranges(&ranges, 0, ZERO_FD, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"0123");
    }

    #[test]
    fn zero_fills_when_no_range_is_returned() {
        let mut buf = [0xffu8; 8];
        ExtentCache.copy_ranges(&[], 0, ZERO_FD, &mut buf).unwrap();
        assert_eq!(&buf, &[0u8; 8]);
    }
}
