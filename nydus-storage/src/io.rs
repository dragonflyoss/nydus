//! Byte-level IO helpers: exact positional reads from a shared descriptor
//! and zero padding for stream writers.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::ptr::NonNull;

/// Alignment used for direct I/O on cache data files. EROFS cache files are
/// block aligned (4 KiB), which satisfies the logical block size of the common
/// local filesystems (ext4, xfs) and avoids a per-file `statx` DIO alignment
/// query.
pub const DIRECT_ALIGN: usize = 4096;

/// A heap buffer aligned to [`DIRECT_ALIGN`] for `O_DIRECT` reads and writes.
/// Always zero-initialized; its length is a multiple of the alignment.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
}

impl AlignedBuf {
    /// Allocates a zero-filled aligned buffer of `len` bytes, which must be a
    /// multiple of [`DIRECT_ALIGN`].
    pub fn zeroed(len: usize) -> io::Result<Self> {
        if len % DIRECT_ALIGN != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("direct I/O buffer length {len} is not a multiple of {DIRECT_ALIGN}"),
            ));
        }

        let alloc_len = len.max(DIRECT_ALIGN);
        let layout = Layout::from_size_align(alloc_len, DIRECT_ALIGN)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid aligned layout"))?;
        // SAFETY: `layout` has a non-zero size and a valid alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(ptr).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "aligned allocation failed")
        })?;

        Ok(Self { ptr, len })
    }

    /// Returns the buffer length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the buffer as a byte slice.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `len` initialized bytes for `self`'s life.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Returns the buffer as a mutable byte slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for `len` initialized bytes for `self`'s life.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        let alloc_len = self.len.max(DIRECT_ALIGN);
        if let Ok(layout) = Layout::from_size_align(alloc_len, DIRECT_ALIGN) {
            // SAFETY: `ptr` was allocated with this layout in `zeroed`.
            unsafe { dealloc(self.ptr.as_ptr(), layout) };
        }
    }
}

/// Reads exactly `buf.len()` bytes at `offset` from `fd`, a cache file
/// descriptor from [`BlobCache::cache_fd`](crate::cache::BlobCache::cache_fd),
/// without moving the file position, so the shared descriptor stays safe.
/// Retries on `EINTR` and zero-fills the remainder past EOF, since a block
/// device reply must be full length.
pub fn pread_exact(fd: RawFd, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        // SAFETY: the pointer and length name the unfilled tail of `buf`,
        // which stays exclusively borrowed for the duration of the call.
        let ret = unsafe {
            libc::pread(
                fd,
                buf[filled..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - filled,
                (offset + filled as u64) as libc::off_t,
            )
        };
        match ret {
            0 => {
                buf[filled..].fill(0);
                return Ok(());
            }
            n if n > 0 => filled += n as usize,
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }

    Ok(())
}

/// Reads `dst.len()` bytes at `offset` into `dst` with `O_DIRECT`, the strict
/// low-level call: `offset` and `dst.len()` must be multiples of
/// [`DIRECT_ALIGN`] and `dst` must itself be 4 KiB aligned, which an
/// [`AlignedBuf`] slice is. Use [`pread_aligned`] for an arbitrary range.
pub fn pread_into_aligned(fd: RawFd, offset: u64, dst: &mut [u8]) -> io::Result<()> {
    if offset % DIRECT_ALIGN as u64 != 0 || dst.len() % DIRECT_ALIGN != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct read offset and length must be 4 KiB aligned; use pread_aligned for arbitrary ranges",
        ));
    }
    if dst.as_ptr() as usize % DIRECT_ALIGN != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct read buffer must be 4 KiB aligned; allocate it with AlignedBuf",
        ));
    }

    pread_exact(fd, dst, offset)
}

/// Reads exactly `len` bytes at an arbitrary `offset`, returning them at the
/// front of an aligned buffer (the tail up to the next alignment boundary is
/// zero). The read itself happens through an aligned window, so an `O_DIRECT`
/// descriptor accepts an offset or length that is not block aligned, and a
/// range reaching past EOF comes back zero-filled.
pub fn pread_aligned(fd: RawFd, offset: u64, len: usize) -> io::Result<AlignedBuf> {
    let mut out = AlignedBuf::zeroed(len.next_multiple_of(DIRECT_ALIGN))?;
    if len == 0 {
        return Ok(out);
    }

    let align = DIRECT_ALIGN as u64;
    let aligned_start = offset & !(align - 1);
    let lead = usize::try_from(offset - aligned_start)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "direct read overflow"))?;
    let window = lead
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "direct read overflow"))?;
    let mut window_buf = AlignedBuf::zeroed(window.next_multiple_of(DIRECT_ALIGN))?;
    pread_exact(fd, window_buf.as_mut_slice(), aligned_start)?;

    out.as_mut_slice()[..len].copy_from_slice(&window_buf.as_slice()[lead..lead + len]);
    Ok(out)
}

/// Writes all of `buf` at `offset` to `fd`. With an `O_DIRECT` descriptor
/// `buf` must be aligned and `offset`/`buf.len()` multiples of
/// [`DIRECT_ALIGN`]; callers use [`AlignedBuf`] for that.
pub fn pwrite_all(fd: RawFd, buf: &[u8], offset: u64) -> io::Result<()> {
    let mut written = 0usize;
    while written < buf.len() {
        // SAFETY: the pointer and length name the unwritten tail of `buf`,
        // which stays exclusively borrowed for the duration of the call.
        let ret = unsafe {
            libc::pwrite(
                fd,
                buf[written..].as_ptr() as *const libc::c_void,
                buf.len() - written,
                (offset + written as u64) as libc::off_t,
            )
        };
        match ret {
            n if n > 0 => written += n as usize,
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if ret == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "direct write returned zero",
                    ));
                }
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Writes `count` zero bytes to `writer`.
pub fn write_zeros(writer: &mut dyn Write, count: u64) -> io::Result<()> {
    io::copy(&mut io::repeat(0).take(count), writer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn pread_exact_reads_at_the_offset_and_zero_fills_past_eof() {
        let mut file = tempfile::tempfile().unwrap();
        let content: Vec<u8> = (0u8..100).collect();
        file.write_all(&content).unwrap();

        let test_cases = vec![
            (0, 0, Vec::new()),
            (0, 8, content[..8].to_vec()),
            (40, 10, content[40..50].to_vec()),
            (80, 64, [&content[80..], &[0u8; 44][..]].concat()),
            (100, 4, vec![0u8; 4]),
            (200, 4, vec![0u8; 4]),
        ];

        for (offset, len, expected) in test_cases {
            let mut buf = vec![0xaau8; len];
            pread_exact(file.as_raw_fd(), &mut buf, offset).unwrap();
            assert_eq!(buf, expected);
        }
    }

    #[test]
    fn pread_exact_fails_on_a_bad_descriptor() {
        let mut buf = [0u8; 4];
        assert_eq!(
            pread_exact(-1, &mut buf, 0).unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn write_zeros_writes_count_zero_bytes() {
        let test_cases = vec![0, 1, 4096, 10_000];

        for count in test_cases {
            let mut written = Vec::new();
            write_zeros(&mut written, count).unwrap();
            assert_eq!(written, vec![0u8; count as usize]);
        }
    }

    #[test]
    fn aligned_buffer_rejects_unaligned_lengths_and_zero_fills() {
        assert!(AlignedBuf::zeroed(10).is_err());
        let buf = AlignedBuf::zeroed(2 * DIRECT_ALIGN).unwrap();
        assert_eq!(buf.as_slice().len(), 2 * DIRECT_ALIGN);
        assert!(buf.as_slice().iter().all(|byte| *byte == 0));
        assert_eq!(buf.as_slice().as_ptr() as usize % DIRECT_ALIGN, 0);
    }

    #[test]
    fn pread_aligned_reads_arbitrary_offsets_and_lengths() {
        let mut file = tempfile::tempfile().unwrap();
        let content: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        file.write_all(&content).unwrap();

        for (offset, len) in [(0usize, 100usize), (13, 7000), (4095, 2), (4096, 4096)] {
            let buf = pread_aligned(file.as_raw_fd(), offset as u64, len).unwrap();
            assert_eq!(&buf.as_slice()[..len], &content[offset..offset + len]);
        }
    }

    #[test]
    fn pread_aligned_zero_fills_a_tail_past_eof() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[7u8; 100]).unwrap();

        let buf = pread_aligned(file.as_raw_fd(), 80, 64).unwrap();
        assert_eq!(&buf.as_slice()[..20], &[7u8; 20]);
        assert_eq!(&buf.as_slice()[20..64], &[0u8; 44]);
    }

    #[test]
    fn pread_into_aligned_requires_aligned_geometry_and_an_aligned_buffer() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[1u8; DIRECT_ALIGN]).unwrap();

        let mut unaligned = vec![0u8; 10];
        assert!(pread_into_aligned(file.as_raw_fd(), 0, &mut unaligned).is_err());
        let mut aligned_buf = vec![0u8; DIRECT_ALIGN];
        assert!(pread_into_aligned(file.as_raw_fd(), 8, &mut aligned_buf).is_err());

        let mut buf = AlignedBuf::zeroed(DIRECT_ALIGN).unwrap();
        pread_into_aligned(file.as_raw_fd(), 0, buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), &[1u8; DIRECT_ALIGN]);
    }
}
