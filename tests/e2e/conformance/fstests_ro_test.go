package conformance

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// testFstestsRO covers the read-only filesystem contracts from btrfs/fstests
// (tests/generic/*) not already exercised by the other semantic suites:
// POSIX ACL enforcement (026, 099, 105, 529), Dirty Pipe (680), mmap SIGBUS
// past EOF & concurrent private CoW (354, 749), extended copy_file_range
// (430-434, 564-565), mmap-to-O_DIRECT (708), EEXIST vs EROFS & baked chardev
// (184, 294, 306), xattr edge cases (337, 454, 523, 611, 754), statx attribute
// mask (532), fstat nlink (002, 799), read lease (571), dir invalid seekdir
// cookies & concurrent readdir/lseek (310, 676), and FIEMAP/FIBMAP (225, 473,
// 519, 742).
func testFstestsRO(t *testing.T, m *mounted) {
	t.Run("ACLEnforcement", func(t *testing.T) {
		t.Parallel()
		// generic/099: named user 10001 allowed read; 10002 & 10003 denied.
		filePath := m.Path("security/acl_enforce_file")
		assert.NoError(t, asUID(t, 10001, 10001, func() error {
			data, err := os.ReadFile(filePath)
			if err != nil {
				return err
			}
			assert.Equal(t, "acl-secret", string(data))
			return nil
		}))
		assert.ErrorIs(t, asUID(t, 10002, 10002, func() error {
			return openErr(filePath, unix.O_RDONLY, 0)
		}), unix.EACCES)
		assert.ErrorIs(t, asUID(t, 10003, 10003, func() error {
			return openErr(filePath, unix.O_RDONLY, 0)
		}), unix.EACCES)

		// generic/105: dir with named-user ACL lacking x perm denies traversal to 10001,
		// allows 10002 (r-x) and root.
		childPath := m.Path("security/acl_dir_noexec/child")
		assert.ErrorIs(t, asUID(t, 10001, 10001, func() error {
			return openErr(childPath, unix.O_RDONLY, 0)
		}), unix.EACCES)
		assert.NoError(t, asUID(t, 10002, 10002, func() error {
			return openErr(childPath, unix.O_RDONLY, 0)
		}))
		assert.NoError(t, openErr(childPath, unix.O_RDONLY, 0))

		// generic/026 & generic/529: high ACE count ACL + listxattr boundary ERANGE.
		manyPath := m.Path("security/acl_many_entries")
		sz, err := unix.Llistxattr(manyPath, nil)
		if assert.NoError(t, err) && assert.Positive(t, sz) {
			for _, small := range []int{1, 9, 11, sz - 1} {
				if small > 0 && small < sz {
					_, lerr := unix.Llistxattr(manyPath, make([]byte, small))
					assert.ErrorIs(t, lerr, unix.ERANGE)
				}
			}
		}
		aclVal := fstest.Xattr(t, manyPath, "system.posix_acl_access")
		// 4-byte header + (60 named users + 4 standard) * 8 bytes = 516 bytes.
		assert.GreaterOrEqual(t, len(aclVal), 4+64*8)
	})

	t.Run("DirtyPipe", func(t *testing.T) {
		t.Parallel()
		// generic/680 (CVE-2022-0847): splice from RO file into a previously filled
		// pipe and write to the pipe must NOT corrupt the RO file's page cache.
		rel := "files/ten_blocks"
		want := m.wantBytes(t, rel)
		path := m.Path(rel)

		var pipeFds [2]int
		if !assert.NoError(t, unix.Pipe2(pipeFds[:], unix.O_CLOEXEC)) {
			t.FailNow()
		}
		defer func() {
			_ = unix.Close(pipeFds[0])
			_ = unix.Close(pipeFds[1])
		}()

		// Fill and drain pipe so pipe ring buffers have PIPE_BUF_FLAG_CAN_MERGE set on vulnerable kernels.
		pipeSz, err := unix.FcntlInt(uintptr(pipeFds[1]), unix.F_GETPIPE_SZ, 0)
		if !assert.NoError(t, err) || pipeSz <= 0 {
			pipeSz = 65536
		}
		fill := make([]byte, 4096)
		for written := 0; written < pipeSz; {
			n, werr := unix.Write(pipeFds[1], fill[:min(len(fill), pipeSz-written)])
			if !assert.NoError(t, werr) {
				t.FailNow()
			}
			written += n
		}
		for drained := 0; drained < pipeSz; {
			n, rerr := unix.Read(pipeFds[0], fill[:min(len(fill), pipeSz-drained)])
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}
			drained += n
		}

		roFd := openRO(t, path)
		off := int64(0)
		n, err := unix.Splice(roFd, &off, pipeFds[1], nil, 1, 0)
		if !assert.NoError(t, err) || !assert.EqualValues(t, 1, n) {
			t.FailNow()
		}
		_, err = unix.Write(pipeFds[1], []byte("DIRTYPIPE_CORRUPTION"))
		assert.NoError(t, err)

		// Verify RO file bytes are untouched (both warm and cold).
		gotWarm, err := os.ReadFile(path)
		assert.NoError(t, err)
		assert.True(t, bytes.Equal(want, gotWarm), "Dirty Pipe corrupted cached RO file bytes")

		assert.NoError(t, unix.Fadvise(roFd, 0, 0, unix.FADV_DONTNEED))
		gotCold := make([]byte, len(want))
		rn, rerr := unix.Pread(roFd, gotCold, 0)
		assert.NoError(t, rerr)
		assert.True(t, bytes.Equal(want, gotCold[:rn]))
	})

	t.Run("MmapSigbusAndConcurrentCoW", func(t *testing.T) {
		t.Parallel()
		// generic/749: mapping 2 pages of a 100-byte file; page 0 tail is zero,
		// reading page 1 (beyond page containing EOF) must trigger SIGBUS.
		rel := "files/small_100b"
		want := m.wantBytes(t, rel)
		fd := openRO(t, m.Path(rel))
		page := os.Getpagesize()
		data, err := unix.Mmap(fd, 0, 2*page, unix.PROT_READ, unix.MAP_SHARED)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer func() { _ = unix.Munmap(data) }()

		assert.True(t, bytes.Equal(want, data[:len(want)]))
		for i := len(want); i < page; i++ {
			if !assert.Zero(t, data[i]) {
				break
			}
		}

		busFaulted := false
		func() {
			prev := debug.SetPanicOnFault(true)
			defer debug.SetPanicOnFault(prev)
			defer func() {
				if r := recover(); r != nil {
					busFaulted = true
				}
			}()
			sigbusSink = loadByteNoInline(data, page)
		}()
		assert.True(t, busFaulted, "accessing mmap page strictly past EOF must raise SIGBUS")

		// generic/354: concurrent MAP_PRIVATE CoW page-fault storm.
		cowFd := openRO(t, m.Path("files/large_256k"))
		cowWant := m.wantBytes(t, "files/large_256k")
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				buf, merr := unix.Mmap(cowFd, 0, len(cowWant), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
				if !assert.NoError(t, merr) {
					return
				}
				defer func() { _ = unix.Munmap(buf) }()
				assert.True(t, bytes.Equal(cowWant, buf))
				for off := 0; off < len(buf); off += page {
					buf[off] ^= byte(id + 1)
				}
			}(g)
		}
		wg.Wait()
		// Backing RO file must remain unchanged.
		got, err := os.ReadFile(m.Path("files/large_256k"))
		assert.NoError(t, err)
		assert.True(t, bytes.Equal(cowWant, got))
	})

	t.Run("CopyFileRangeMatrix", func(t *testing.T) {
		t.Parallel()
		// generic/430-434, 564-565: RO dest EBADF, invalid flags EINVAL, and
		// cross-filesystem 1-byte edge / past-EOF copies (or EXDEV on Linux >= 5.19).
		rel := "files/small_100b"
		want := m.wantBytes(t, rel)
		srcFd := openRO(t, m.Path(rel))

		// Copy into a same-mount RO fd must fail with EBADF.
		roDst := openRO(t, m.Path("files/ten_blocks"))
		s0, d0 := int64(0), int64(0)
		_, cerr := unix.CopyFileRange(srcFd, &s0, roDst, &d0, 10, 0)
		assert.ErrorIs(t, cerr, unix.EBADF)

		// Invalid flags must fail with EINVAL before filesystem dispatch.
		dstPath := filepath.Join(t.TempDir(), "dst")
		dstFd, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer func() { _ = unix.Close(dstFd) }()

		_, cerr = unix.CopyFileRange(srcFd, &s0, dstFd, &d0, 10, 1)
		assert.ErrorIs(t, cerr, unix.EINVAL)

		// Cross-filesystem copy_file_range returns EXDEV on Linux >= 5.19 (and
		// succeeds with exact bytes on kernels that allow cross-fs fallback).
		ro, wo := int64(0), int64(0)
		n, cerr := unix.CopyFileRange(srcFd, &ro, dstFd, &wo, 1, 0)
		if errors.Is(cerr, unix.EXDEV) {
			return
		}
		if assert.NoError(t, cerr) {
			assert.Equal(t, 1, n)
		}
		for _, off := range []int64{1, 50, int64(len(want) - 1)} {
			ro, wo = off, off
			n, cerr = unix.CopyFileRange(srcFd, &ro, dstFd, &wo, 1, 0)
			if assert.NoError(t, cerr) {
				assert.Equal(t, 1, n)
			}
		}
		// Past EOF returns 0.
		eofOff, dstOff := int64(len(want)+10), int64(0)
		n, cerr = unix.CopyFileRange(srcFd, &eofOff, dstFd, &dstOff, 16, 0)
		assert.NoError(t, cerr)
		assert.Zero(t, n)
	})

	t.Run("MmapToDirectIO", func(t *testing.T) {
		t.Parallel()
		// generic/708: mmap RO source file and O_DIRECT pwrite into writable dest.
		rel := "files/ten_blocks"
		want := m.wantBytes(t, rel)
		srcFd := openRO(t, m.Path(rel))
		mapped, err := unix.Mmap(srcFd, 0, len(want), unix.PROT_READ, unix.MAP_SHARED)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer func() { _ = unix.Munmap(mapped) }()

		dstPath := filepath.Join(t.TempDir(), "dio_dst")
		dstFd, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_DIRECT|unix.O_CLOEXEC, 0o644)
		if errors.Is(err, unix.EINVAL) {
			t.Skip("temp dir filesystem does not support O_DIRECT")
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer func() { _ = unix.Close(dstFd) }()

		n, err := unix.Pwrite(dstFd, mapped[:8192], 0)
		if assert.NoError(t, err) && assert.Equal(t, 8192, n) {
			got, rerr := os.ReadFile(dstPath)
			assert.NoError(t, rerr)
			assert.True(t, bytes.Equal(want[:8192], got))
		}
	})

	t.Run("ExistingWriteRejectionAndCharDev", func(t *testing.T) {
		t.Parallel()
		// generic/294: creating on an already-existing path returns EEXIST or EROFS.
		existing := m.Path("files/small_100b")
		for _, err := range []error{
			unix.Mkdir(existing, 0o755),
			unix.Mknod(existing, unix.S_IFREG|0o644, 0),
			unix.Symlink("target", existing),
		} {
			assert.True(t, errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EROFS), "got %v", err)
		}

		// generic/184 & generic/306: opening baked char device (1:3, /dev/null) RW succeeds
		// on mounts without MS_NODEV (e.g. kernel EROFS), and fails with EACCES on MS_NODEV
		// mounts (e.g. FUSE / Fileio / NBD / Fanotify).
		var sfs unix.Statfs_t
		if assert.NoError(t, unix.Statfs(m.Root, &sfs)) {
			chrPath := m.Path("inode/chr_orig")
			fd, err := unix.Open(chrPath, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if sfs.Flags&unix.ST_NODEV != 0 {
				assert.ErrorIs(t, err, unix.EACCES)
				if err == nil {
					_ = unix.Close(fd)
				}
			} else if assert.NoError(t, err) {
				n, werr := unix.Write(fd, []byte("discarded"))
				assert.NoError(t, werr)
				assert.Equal(t, 9, n)
				assert.NoError(t, unix.Close(fd))
			}
		}
	})

	t.Run("XattrFstestsEdges", func(t *testing.T) {
		t.Parallel()
		// generic/337: CRC32C-colliding xattr names.
		crcPath := m.Path("xattr/crc_collide")
		assert.Equal(t, []byte("v1"), fstest.Xattr(t, crcPath, "user.foobar"))
		assert.Equal(t, []byte("v2"), fstest.Xattr(t, crcPath, "user.WvG1c1Td"))
		assert.Equal(t, []byte("v3"), fstest.Xattr(t, crcPath, "user.J3__T_Km3dVsW_"))

		// generic/454: NFC vs NFD distinct xattr keys.
		nfcPath := m.Path("xattr/nfc_nfd")
		assert.Equal(t, []byte("nfc"), fstest.Xattr(t, nfcPath, "user.caf\xc3\xa9"))
		assert.Equal(t, []byte("nfd"), fstest.Xattr(t, nfcPath, "user.cafe\xcc\x81"))

		// generic/453: NFC vs NFD distinct filenames.
		gotNFC, err := os.ReadFile(m.Path("names/caf\xc3\xa9"))
		assert.NoError(t, err)
		assert.Equal(t, "nfc", string(gotNFC))
		gotNFD, err := os.ReadFile(m.Path("names/cafe\xcc\x81"))
		assert.NoError(t, err)
		assert.Equal(t, "nfd", string(gotNFD))

		// generic/523 & generic/611: slash in xattr name & 1-byte name.
		assert.Equal(t, []byte("slashval"), fstest.Xattr(t, m.Path("xattr/slash"), "user.boo/hoo"))
		assert.Equal(t, []byte("1"), fstest.Xattr(t, m.Path("xattr/onebyte"), "user.a"))

		// generic/754: symlinks with xattrs preserve targets.
		t32, err := os.Readlink(m.Path("xattr/symlink_32"))
		assert.NoError(t, err)
		assert.Equal(t, strings.Repeat("s", 32), t32)
		t1024, err := os.Readlink(m.Path("xattr/symlink_1024"))
		assert.NoError(t, err)
		assert.Equal(t, strings.Repeat("l", 1024), t1024)
		if !m.Image.Layout.Tar {
			assert.Equal(t, []byte("t32"), fstest.Xattr(t, m.Path("xattr/symlink_32"), "trusted.sym"))
			assert.Equal(t, []byte("t1024"), fstest.Xattr(t, m.Path("xattr/symlink_1024"), "trusted.sym"))
		}
	})

	t.Run("StatxMaskFstatNlinkAndLease", func(t *testing.T) {
		t.Parallel()
		// generic/532: (stx_attributes & ~stx_attributes_mask) == 0.
		var stx unix.Statx_t
		if assert.NoError(t, unix.Statx(unix.AT_FDCWD, m.Path("files/small_100b"), 0, unix.STATX_ALL, &stx)) {
			assert.Zero(t, stx.Attributes&^stx.Attributes_mask)
		}

		// generic/002 & generic/799: fstat reports accurate st_nlink on hardlinks.
		hfd := openRO(t, m.Path("hardlinks/original"))
		var fst unix.Stat_t
		if assert.NoError(t, unix.Fstat(hfd, &fst)) {
			assert.EqualValues(t, 4, fst.Nlink)
		}

		// generic/571: fcntl(F_SETLEASE, F_RDLCK) on RO file.
		lfd := openRO(t, m.Path("files/ten_blocks"))
		if _, err := unix.FcntlInt(uintptr(lfd), unix.F_SETLEASE, unix.F_RDLCK); err == nil {
			lease, gerr := unix.FcntlInt(uintptr(lfd), unix.F_GETLEASE, 0)
			assert.NoError(t, gerr)
			assert.Equal(t, unix.F_RDLCK, lease)
			_, uerr := unix.FcntlInt(uintptr(lfd), unix.F_SETLEASE, unix.F_UNLCK)
			assert.NoError(t, uerr)
		} else {
			assert.True(t, errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP), "unexpected F_SETLEASE err: %v", err)
		}
	})

	t.Run("DirInvalidCookiesAndConcurrentSeek", func(t *testing.T) {
		t.Parallel()
		// generic/676: seekdir to valid, invalid, and extreme cookies in a wide directory
		// must terminate cleanly without hanging or oopsing.
		dirFd := openDir(t, m.Path("wide/short"))
		buf := make([]byte, 4096)
		for _, cookie := range []int64{0, 1, 7, 4095, 4096, 1 << 20, 1<<62 - 1} {
			_, _ = unix.Seek(dirFd, cookie, unix.SEEK_SET)
			_, _ = unix.Getdents(dirFd, buf)
		}

		// generic/310: concurrent lseek + getdents on the same dir fd without kernel oops.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				_, _ = unix.Seek(dirFd, int64(i*17), unix.SEEK_SET)
			}
		}()
		go func() {
			defer wg.Done()
			b := make([]byte, 4096)
			for range 200 {
				_, _ = unix.Getdents(dirFd, b)
			}
		}()
		wg.Wait()
	})

	t.Run("FiemapAndFibmap", func(t *testing.T) {
		t.Parallel()
		// generic/225, 473, 742: FS_IOC_FIEMAP ranged query & self-mmap buffer deadlock test.
		const fsIocFiemap = 0xc020660b
		const fibmapIoctl = 0x00000001
		const fiemapExtentSize = 56
		const fiemapHeaderSize = 32

		rel := "sparse/alternating_016"
		fd := openRO(t, m.Path(rel))
		buf := make([]byte, fiemapHeaderSize+32*fiemapExtentSize)
		binary.LittleEndian.PutUint64(buf[0:8], 0)           // fm_start
		binary.LittleEndian.PutUint64(buf[8:16], ^uint64(0)) // fm_length (FIEMAP_MAX_OFFSET)
		binary.LittleEndian.PutUint32(buf[24:28], 32)        // fm_extent_count
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFiemap, uintptr(unsafe.Pointer(&buf[0])))
		if errno == 0 {
			mapped := binary.LittleEndian.Uint32(buf[20:24])
			assert.Positive(t, mapped, "FIEMAP should report at least one extent for non-empty file")

			// generic/742: FIEMAP into a MAP_PRIVATE mmap buffer of the same file.
			selfBuf, merr := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
			if assert.NoError(t, merr) {
				defer func() { _ = unix.Munmap(selfBuf) }()
				clear(selfBuf[:fiemapHeaderSize])
				binary.LittleEndian.PutUint64(selfBuf[8:16], ^uint64(0))
				binary.LittleEndian.PutUint32(selfBuf[24:28], 32)
				_, _, e2 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFiemap, uintptr(unsafe.Pointer(&selfBuf[0])))
				assert.Equal(t, unix.Errno(0), e2)
			}
		} else {
			assert.True(t, errno == unix.EOPNOTSUPP || errno == unix.ENOTTY || errno == unix.EINVAL, "unexpected FIEMAP errno: %v", errno)
		}

		// generic/519: FIBMAP probe (supported on uncompressed EROFS; EINVAL/EOPNOTSUPP on compressed/FUSE).
		var blk uint32
		_, _, ferr := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fibmapIoctl, uintptr(unsafe.Pointer(&blk)))
		assert.True(t, ferr == 0 || ferr == unix.EINVAL || ferr == unix.EOPNOTSUPP || ferr == unix.ENOTTY, "unexpected FIBMAP errno: %v", ferr)
	})

	t.Run("CapDacOverrideAndReadSearch", func(t *testing.T) {
		t.Parallel()
		// generic/088: verify CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH govern
		// read/traversal of 0000 files and non-searchable directories.
		noPermFile := m.Path("perms/other_owner_none")
		noExecChild := m.Path("perms/r_only_dir/listed")

		withCaps := func(dropOverride, dropReadSearch bool, fn func()) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
			var orig [2]unix.CapUserData
			if !assert.NoError(t, unix.Capget(&hdr, &orig[0])) {
				return
			}
			modified := orig
			if dropOverride {
				modified[0].Effective &^= 1 << unix.CAP_DAC_OVERRIDE
			}
			if dropReadSearch {
				modified[0].Effective &^= 1 << unix.CAP_DAC_READ_SEARCH
			}
			if !assert.NoError(t, unix.Capset(&hdr, &modified[0])) {
				return
			}
			defer func() { _ = unix.Capset(&hdr, &orig[0]) }()
			fn()
		}

		// Drop both: uid 0 can no longer open 0000 file owned by uid 4000 or traverse r-only dir.
		withCaps(true, true, func() {
			assert.ErrorIs(t, openErr(noPermFile, unix.O_RDONLY, 0), unix.EACCES)
			assert.ErrorIs(t, openErr(noExecChild, unix.O_RDONLY, 0), unix.EACCES)
		})
		// Keep CAP_DAC_READ_SEARCH only: read & dir search succeed.
		withCaps(true, false, func() {
			assert.NoError(t, openErr(noPermFile, unix.O_RDONLY, 0))
			assert.NoError(t, openErr(noExecChild, unix.O_RDONLY, 0))
		})
		// Keep CAP_DAC_OVERRIDE only: read & dir search succeed.
		withCaps(false, true, func() {
			assert.NoError(t, openErr(noPermFile, unix.O_RDONLY, 0))
			assert.NoError(t, openErr(noExecChild, unix.O_RDONLY, 0))
		})
	})

	t.Run("FlockProcLocksAndProtectedSymlinks", func(t *testing.T) {
		t.Parallel()
		// generic/504: flock(LOCK_SH) reports accurate FLOCK entry with PID & inode in /proc/locks.
		path := m.Path("files/small_100b")
		var st unix.Stat_t
		if assert.NoError(t, unix.Stat(path, &st)) {
			fd := openRO(t, path)
			if assert.NoError(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)) {
				locks, err := os.ReadFile("/proc/locks")
				if assert.NoError(t, err) {
					pidStr := fmt.Sprintf(" %d ", os.Getpid())
					inoStr := fmt.Sprintf(":%d ", st.Ino)
					found := false
					for _, line := range strings.Split(string(locks), "\n") {
						if strings.Contains(line, "FLOCK") && strings.Contains(line, pidStr) && strings.Contains(line, inoStr) {
							found = true
							break
						}
					}
					assert.True(t, found, "expected FLOCK entry for pid %d ino %d in /proc/locks", os.Getpid(), st.Ino)
				}
				assert.NoError(t, unix.Flock(fd, unix.LOCK_UN))
			}
		}

		// generic/597: fs.protected_symlinks blocks following uid 10001's symlink
		// inside root-owned 01777 dir when called as a different uid (uid 10002),
		// while allowing the symlink owner (uid 10001).
		protBytes, err := os.ReadFile("/proc/sys/fs/protected_symlinks")
		if err == nil && strings.TrimSpace(string(protBytes)) == "1" {
			symPath := m.Path("security/sticky_sym_dir/sym_by_10001")
			assert.ErrorIs(t, asUID(t, 10002, 10002, func() error {
				return openErr(symPath, unix.O_RDONLY, 0)
			}), unix.EACCES)
			assert.NoError(t, asUID(t, 10001, 10001, func() error {
				data, rerr := os.ReadFile(symPath)
				if rerr != nil {
					return rerr
				}
				assert.Equal(t, "protected-target", string(data))
				return nil
			}))
		}
	})

	t.Run("IoUringNowait", func(t *testing.T) {
		t.Parallel()
		// generic/678: io_uring IORING_OP_READV with RWF_NOWAIT on cold & warm RO file.
		rel := "files/ten_blocks"
		want := m.wantBytes(t, rel)
		fd := openRO(t, m.Path(rel))
		buf := make([]byte, 4096)

		// Cold read after FADV_DONTNEED: either -EAGAIN or exact bytes, never hangs.
		_ = unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED)
		n, err := uringReadNowait(fd, buf, 0)
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			t.Skip("io_uring unavailable")
		}
		if err != nil {
			assert.True(t, errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EOPNOTSUPP), "unexpected cold RWF_NOWAIT err: %v", err)
		} else {
			assert.Equal(t, len(buf), n)
			assert.True(t, bytes.Equal(want[:len(buf)], buf))
		}

		// Warm page cache via pread, then RWF_NOWAIT must return exact bytes cleanly.
		warm := make([]byte, len(buf))
		rn, rerr := unix.Pread(fd, warm, 0)
		assert.NoError(t, rerr)
		assert.Equal(t, len(buf), rn)
		clear(buf)
		n, err = uringReadNowait(fd, buf, 0)
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EOPNOTSUPP) {
			if assert.NoError(t, err) {
				assert.Equal(t, len(buf), n)
				assert.True(t, bytes.Equal(want[:len(buf)], buf))
			}
		}
	})
}

func uringReadNowait(fd int, buf []byte, off int64) (int, error) {
	var params struct {
		sqEntries, cqEntries, flags, sqThreadCPU, sqThreadIdle, features, wqFd uint32
		reserved                                                               [3]uint32
		sq                                                                     struct {
			head, tail, ringMask, ringEntries, flags, dropped, array, reserved uint32
			userAddr                                                           uint64
		}
		cq struct {
			head, tail, ringMask, ringEntries, overflow, cqes, flags, reserved uint32
			userAddr                                                           uint64
		}
	}
	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if errno != 0 {
		return 0, errno
	}
	defer func() { _ = unix.Close(int(ring)) }()

	sq, err := unix.Mmap(int(ring), 0, int(params.sq.array+params.sqEntries*4), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Munmap(sq) }()
	cq, err := unix.Mmap(int(ring), 0x8000000, int(params.cq.cqes+params.cqEntries*16), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Munmap(cq) }()
	sqe, err := unix.Mmap(int(ring), 0x10000000, int(params.sqEntries*64), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Munmap(sqe) }()

	iovec, err := unix.Mmap(-1, 0, 16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Munmap(iovec) }()
	binary.LittleEndian.PutUint64(iovec, uint64(uintptr(unsafe.Pointer(&buf[0]))))
	binary.LittleEndian.PutUint64(iovec[8:], uint64(len(buf)))

	const rwfNowait = 0x00000008
	sqe[0] = 1 // IORING_OP_READV
	binary.LittleEndian.PutUint32(sqe[4:], uint32(fd))
	binary.LittleEndian.PutUint64(sqe[8:], uint64(off))
	binary.LittleEndian.PutUint64(sqe[16:], uint64(uintptr(unsafe.Pointer(&iovec[0]))))
	binary.LittleEndian.PutUint32(sqe[24:], 1)
	binary.LittleEndian.PutUint32(sqe[28:], rwfNowait) // rw_flags

	binary.LittleEndian.PutUint32(sq[params.sq.array:], 0)
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&sq[params.sq.tail])), 1)

	cqTail := (*uint32)(unsafe.Pointer(&cq[params.cq.tail]))
	for submit := uintptr(1); atomic.LoadUint32(cqTail) == 0; {
		submitted, _, e := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, submit, 1, 1, 0, 0)
		if e == 0 {
			submit -= submitted
		} else if e != unix.EINTR {
			return 0, e
		}
	}
	res := int32(binary.LittleEndian.Uint32(cq[params.cq.cqes+8:]))
	if res < 0 {
		return 0, unix.Errno(-res)
	}
	return int(res), nil
}

var sigbusSink byte

//go:noinline
func loadByteNoInline(b []byte, idx int) byte {
	return b[idx]
}

func asUID(t *testing.T, uid, gid int, fn func() error) error {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	_ = unix.Setfsgid(gid)
	_ = unix.Setfsuid(uid)
	defer func() {
		_ = unix.Setfsuid(0)
		_ = unix.Setfsgid(0)
	}()

	return fn()
}
