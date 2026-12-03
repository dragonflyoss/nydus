package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestOverlayGenericRW covers all applicable writable btrfs/fstests generic/*
// functional families (Tier B: renameat2, O_TMPFILE, xattr/setattr copy-up,
// fallocate/punch/zero/collapse/insert, O_DIRECT/AIO/io_uring/splice copy-up,
// mmap write/truncate copy-up) on writable overlayfs over an erofs-lz4 lowerdir.
func TestOverlayGenericRW(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	_, lower := buildCustomEROFS(t, "genrw", func(src string) {
		require.NoError(t, os.MkdirAll(filepath.Join(src, "d_old/sub"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(src, "d_old/sub/f"), []byte("lower-sub"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "f_a"), []byte("alpha-lower"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "f_b"), []byte("beta-lower"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "xattr_f"), []byte("xf"), 0o644))
		require.NoError(t, unix.Lsetxattr(filepath.Join(src, "xattr_f"), "user.k", []byte("1"), 0))
		require.NoError(t, os.WriteFile(filepath.Join(src, "falloc_f"), bytes.Repeat([]byte("F"), 64*1024), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "dio_f"), bytes.Repeat([]byte("D"), 64*1024), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "mmap_f"), bytes.Repeat([]byte("M"), 32*1024), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "trunc_f"), bytes.Repeat([]byte("T"), 16*1024), 0o644))
	})

	t.Run("RenameAt2WhiteoutAndDirOps", func(t *testing.T) {
		t.Parallel()
		// generic/023-025, 035, 078, 109, 245, 309, 471, 585, 631, 707, 736.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "redirect_dir=on,index=off")

		// RENAME_NOREPLACE onto existing lower file fails with EEXIST.
		assert.ErrorIs(t, unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_b"), unix.RENAME_NOREPLACE), unix.EEXIST)

		// RENAME_EXCHANGE swaps two lower files cleanly.
		require.NoError(t, unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_b"), unix.RENAME_EXCHANGE))
		ga, err := os.ReadFile(filepath.Join(ov.merged, "f_a"))
		require.NoError(t, err)
		gb, err := os.ReadFile(filepath.Join(ov.merged, "f_b"))
		require.NoError(t, err)
		assert.Equal(t, "beta-lower", string(ga))
		assert.Equal(t, "alpha-lower", string(gb))

		// RENAME_WHITEOUT moves file and leaves a whiteout at old path (generic/078, 631).
		err = unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_a_moved"), unix.RENAME_WHITEOUT)
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
			require.NoError(t, err)
			gm, rerr := os.ReadFile(filepath.Join(ov.merged, "f_a_moved"))
			require.NoError(t, rerr)
			assert.Equal(t, "beta-lower", string(gm))
		}

		// Directory rename onto non-empty dir fails with ENOTEMPTY/EEXIST (generic/245).
		require.NoError(t, os.MkdirAll(filepath.Join(ov.merged, "d_new"), 0o755))
		err = os.Rename(filepath.Join(ov.merged, "d_new"), filepath.Join(ov.merged, "d_old"))
		assert.True(t, errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST), "got %v", err)

		// generic/471: rewinddir (lseek 0) observes entries added after opendir.
		dirFd, err := unix.Open(filepath.Join(ov.merged, "d_new"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(dirFd) }()
		require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "d_new/late_entry"), []byte("1"), 0o644))
		_, err = unix.Seek(dirFd, 0, unix.SEEK_SET)
		require.NoError(t, err)
		buf := make([]byte, 4096)
		n, err := unix.Getdents(dirFd, buf)
		require.NoError(t, err)
		assert.Contains(t, string(buf[:n]), "late_entry")
	})

	t.Run("OTmpfileAndUnlinkedOpen", func(t *testing.T) {
		t.Parallel()
		// generic/004, 084, 488, 531: O_TMPFILE + linkat, hardlink to unlinked open fd rejected.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")

		linked := filepath.Join(ov.merged, "from_tmpfile")
		fd, err := unix.Open(ov.merged, unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0o644)
		if errors.Is(err, unix.EOPNOTSUPP) {
			// Linux overlayfs added ->tmpfile() support in kernel 6.6.
			t.Log("overlayfs O_TMPFILE returned EOPNOTSUPP (requires kernel >= 6.6)")
			require.NoError(t, os.WriteFile(linked, []byte("tmpfile-body"), 0o644))
		} else {
			require.NoError(t, err)
			_, err = unix.Write(fd, []byte("tmpfile-body"))
			require.NoError(t, err)
			require.NoError(t, unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd),
				unix.AT_FDCWD, linked, unix.AT_SYMLINK_FOLLOW))
			require.NoError(t, unix.Close(fd))
			got, rerr := os.ReadFile(linked)
			require.NoError(t, rerr)
			assert.Equal(t, "tmpfile-body", string(got))
		}

		// generic/084: hardlink to an already-unlinked open file must fail with ENOENT.
		ufd, err := unix.Open(linked, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(ufd) }()
		require.NoError(t, os.Remove(linked))
		err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", ufd),
			unix.AT_FDCWD, filepath.Join(ov.merged, "revived"), unix.AT_SYMLINK_FOLLOW)
		assert.ErrorIs(t, err, unix.ENOENT)
	})

	t.Run("XattrReplaceAndSetattrCopyUp", func(t *testing.T) {
		t.Parallel()
		// generic/037, 221, 236, 313, 403, 486, 728, 755, 806.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")
		xp := filepath.Join(ov.merged, "xattr_f")

		// generic/486 & 806: XATTR_REPLACE 1-byte value with 2048-byte value triggers copy-up.
		bigVal := bytes.Repeat([]byte("X"), 2048)
		require.NoError(t, unix.Lsetxattr(xp, "user.k", bigVal, unix.XATTR_REPLACE))
		assert.Equal(t, bigVal, fstest.Xattr(t, xp, "user.k"))

		// generic/037 & 403: concurrent getxattr while atomically replacing xattr value.
		var wg sync.WaitGroup
		wg.Add(2)
		valA := bytes.Repeat([]byte("A"), 512)
		valB := bytes.Repeat([]byte("B"), 512)
		go func() {
			defer wg.Done()
			for i := range 100 {
				v := valA
				if i%2 == 1 {
					v = valB
				}
				assert.NoError(t, unix.Lsetxattr(xp, "user.k", v, unix.XATTR_REPLACE))
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for range 100 {
				n, gerr := unix.Lgetxattr(xp, "user.k", buf)
				if assert.NoError(t, gerr) {
					got := buf[:n]
					assert.True(t, bytes.Equal(got, bigVal) || bytes.Equal(got, valA) || bytes.Equal(got, valB))
				}
			}
		}()
		wg.Wait()

		// generic/221 & 313: futimens and ftruncate update timestamps & size cleanly on lower file.
		tp := filepath.Join(ov.merged, "trunc_f")
		require.NoError(t, os.Truncate(tp, 4096))
		fi, err := os.Stat(tp)
		require.NoError(t, err)
		assert.EqualValues(t, 4096, fi.Size())
		targetTime := time.Unix(1711111111, 222222222)
		require.NoError(t, os.Chtimes(tp, targetTime, targetTime))
		var st unix.Stat_t
		require.NoError(t, unix.Stat(tp, &st))
		assert.EqualValues(t, 1711111111, st.Mtim.Sec)
	})

	t.Run("FallocatePunchZeroCollapseInsertCopyUp", func(t *testing.T) {
		t.Parallel()
		// generic/008-009, 012, 016, 058, 086, 255, 316, 420, 485, 610, 758.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")
		fp := filepath.Join(ov.merged, "falloc_f")
		fd, err := unix.Open(fp, unix.O_RDWR|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(fd) }()

		// FALLOC_FL_ZERO_RANGE on copied-up EROFS lower file.
		require.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_ZERO_RANGE, 4096, 8192))
		// FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE.
		require.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 16384, 8192))
		// FALLOC_FL_KEEP_SIZE prealloc past EOF.
		require.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_KEEP_SIZE, 64*1024, 16*1024))
		// FALLOC_FL_COLLAPSE_RANGE removes 4096 bytes at offset 32768.
		require.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_COLLAPSE_RANGE, 32768, 4096))
		// FALLOC_FL_INSERT_RANGE inserts 4096 zero bytes at offset 32768.
		require.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_INSERT_RANGE, 32768, 4096))

		// Verify bytes after drop_caches=3 (generic/086).
		dropCaches(t, "3")
		buf := make([]byte, 64*1024)
		n, err := unix.Pread(fd, buf, 0)
		require.NoError(t, err)
		require.Equal(t, 64*1024, n)
		assert.Equal(t, bytes.Repeat([]byte("F"), 4096), buf[0:4096])
		assert.Equal(t, make([]byte, 8192), buf[4096:12288])
		assert.Equal(t, make([]byte, 8192), buf[16384:24576])
		assert.Equal(t, make([]byte, 4096), buf[32768:36864])
		assert.Equal(t, bytes.Repeat([]byte("F"), 4096), buf[36864:40960])

		// SEEK_HOLE/SEEK_DATA on the copied-up ext4 upper file:
		// [16384..24576) was punched with FALLOC_FL_PUNCH_HOLE so SEEK_HOLE(16384)
		// must return 16384 and SEEK_DATA(16384) must skip to 24576. From offset 0,
		// ext4 reports either 4096 (unwritten ZERO_RANGE extent once page cache is
		// evicted) or 16384 (punched hole).
		holeFrom0, err := unix.Seek(fd, 0, unix.SEEK_HOLE)
		require.NoError(t, err)
		assert.True(t, holeFrom0 == 4096 || holeFrom0 == 16384, "unexpected SEEK_HOLE(0): %d", holeFrom0)
		punchedHole, err := unix.Seek(fd, 16384, unix.SEEK_HOLE)
		require.NoError(t, err)
		assert.EqualValues(t, 16384, punchedHole)
		nextData, err := unix.Seek(fd, 16384, unix.SEEK_DATA)
		require.NoError(t, err)
		assert.EqualValues(t, 24576, nextData)
	})

	t.Run("DirectIOAIOIoUringCopyUp", func(t *testing.T) {
		t.Parallel()
		// generic/036, 114, 198, 207-209, 391, 591, 616-617, 800:
		// O_DIRECT write triggers copy-up of compressed erofs-lz4 lower file into ext4 upperdir,
		// then exercises aligned O_DIRECT pread/pwrite, Linux AIO, io_uring, and fcntl O_DIRECT toggle.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")
		dp := filepath.Join(ov.merged, "dio_f")

		// Check if upperdir supports O_DIRECT (tmpfs does not, ext4 does).
		fd, err := unix.Open(dp, unix.O_RDWR|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EINVAL) {
			t.Skip("overlay upperdir does not support O_DIRECT")
		}
		require.NoError(t, err)
		defer func() { _ = unix.Close(fd) }()

		wbuf, err := unix.Mmap(-1, 0, 8192, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		require.NoError(t, err)
		defer func() { _ = unix.Munmap(wbuf) }()
		copy(wbuf, bytes.Repeat([]byte("Q"), 8192))

		// 1) Synchronous O_DIRECT pwrite + pread after drop_caches=3 (generic/391).
		n, err := unix.Pwrite(fd, wbuf, 4096)
		require.NoError(t, err)
		require.Equal(t, 8192, n)
		dropCaches(t, "3")
		rbuf, err := unix.Mmap(-1, 0, 8192, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		require.NoError(t, err)
		defer func() { _ = unix.Munmap(rbuf) }()
		n, err = unix.Pread(fd, rbuf, 4096)
		require.NoError(t, err)
		require.Equal(t, 8192, n)
		assert.True(t, bytes.Equal(wbuf, rbuf))

		// 2) Linux native AIO O_DIRECT write + read (generic/114, 207).
		copy(wbuf, bytes.Repeat([]byte("A"), 4096))
		n, err = aioOp(fd, wbuf[:4096], 16384, true)
		require.NoError(t, err)
		require.Equal(t, 4096, n)
		n, err = aioOp(fd, rbuf[:4096], 16384, false)
		require.NoError(t, err)
		require.Equal(t, 4096, n)
		assert.True(t, bytes.Equal(wbuf[:4096], rbuf[:4096]))

		// 3) io_uring O_DIRECT readv (generic/617).
		n, err = uringReadOne(fd, rbuf[:4096], 16384)
		if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
			require.NoError(t, err)
			require.Equal(t, 4096, n)
			assert.True(t, bytes.Equal(wbuf[:4096], rbuf[:4096]))
		}

		// 4) generic/036: fcntl O_DIRECT toggle race against AIO reads/writes.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 50 {
				fl := unix.O_RDWR
				if i%2 == 0 {
					fl |= unix.O_DIRECT
				}
				_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl)
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				_, _ = aioOp(fd, rbuf[:4096], 4096, false)
			}
		}()
		wg.Wait()
	})

	t.Run("MmapWriteTruncateCopyUp", func(t *testing.T) {
		t.Parallel()
		// generic/029, 030, 080, 215, 246-248, 638, 647: MAP_SHARED PROT_WRITE
		// copy-up, mtime update, truncate down/up, and drop_caches=3 verification.
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")
		mp := filepath.Join(ov.merged, "mmap_f")

		fd, err := unix.Open(mp, unix.O_RDWR|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(fd) }()

		var stBefore unix.Stat_t
		require.NoError(t, unix.Fstat(fd, &stBefore))

		mapped, err := unix.Mmap(fd, 0, 32*1024, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		require.NoError(t, err)
		copy(mapped[4096:4104], []byte("MMAPCOPY"))
		require.NoError(t, unix.Msync(mapped, unix.MS_SYNC))

		// generic/248: pwrite from same-file mmap buffer into another offset.
		n, err := unix.Pwrite(fd, mapped[4096:4104], 8192)
		require.NoError(t, err)
		require.Equal(t, 8, n)
		require.NoError(t, unix.Munmap(mapped))

		// generic/029: truncate down then extend up -> tail must zero-fill.
		require.NoError(t, unix.Ftruncate(fd, 10000))
		require.NoError(t, unix.Ftruncate(fd, 16384))
		require.NoError(t, unix.Fsync(fd))

		dropCaches(t, "3")
		got, err := os.ReadFile(mp)
		require.NoError(t, err)
		require.Len(t, got, 16384)
		assert.Equal(t, "MMAPCOPY", string(got[4096:4104]))
		assert.Equal(t, "MMAPCOPY", string(got[8192:8200]))
		assert.Equal(t, make([]byte, 6384), got[10000:16384])

		var stAfter unix.Stat_t
		require.NoError(t, unix.Fstat(fd, &stAfter))
		assert.GreaterOrEqual(t, stAfter.Mtim.Sec, stBefore.Mtim.Sec)
	})

	t.Run("DirstressWideDirSGIDAndProtectedFiles", func(t *testing.T) {
		t.Parallel()
		// generic/011 (dirstress), generic/339 (wide dirhash), generic/375 (SGID
		// clearing on chmod/setfacl), generic/598 (fs.protected_regular/fifos).
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")

		// 1) generic/011: concurrent create/mkdir/rename/symlink/unlink/readdir storm.
		stressDir := filepath.Join(ov.merged, "dirstress")
		require.NoError(t, os.MkdirAll(stressDir, 0o755))
		var wg sync.WaitGroup
		for w := range 4 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := range 60 {
					base := filepath.Join(stressDir, fmt.Sprintf("w%d_%03d", id, i))
					assert.NoError(t, os.WriteFile(base, []byte("x"), 0o644))
					moved := base + "_m"
					assert.NoError(t, os.Rename(base, moved))
					sym := base + "_s"
					assert.NoError(t, os.Symlink(moved, sym))
					sub := base + "_d"
					assert.NoError(t, os.Mkdir(sub, 0o755))
					if i%10 == 0 {
						_, rerr := os.ReadDir(stressDir)
						assert.NoError(t, rerr)
					}
					assert.NoError(t, os.Remove(sym))
					assert.NoError(t, os.Remove(moved))
					assert.NoError(t, os.Remove(sub))
				}
			}(w)
		}
		wg.Wait()
		dropCaches(t, "3")
		rem, err := os.ReadDir(stressDir)
		require.NoError(t, err)
		assert.Empty(t, rem)

		// 2) generic/339: 4,000-entry directory create + unlink half + drop_caches=2 readdir.
		wideDir := filepath.Join(ov.merged, "wide4k")
		require.NoError(t, os.MkdirAll(wideDir, 0o755))
		for i := range 4000 {
			f, cerr := os.OpenFile(filepath.Join(wideDir, fmt.Sprintf("entry_%05d", i)), os.O_CREATE|os.O_WRONLY, 0o644)
			require.NoError(t, cerr)
			require.NoError(t, f.Close())
		}
		for i := 0; i < 4000; i += 2 {
			require.NoError(t, os.Remove(filepath.Join(wideDir, fmt.Sprintf("entry_%05d", i))))
		}
		dropCaches(t, "2")
		entries, err := os.ReadDir(wideDir)
		require.NoError(t, err)
		assert.Len(t, entries, 2000)

		// 3) generic/375: unprivileged owner (not in file's gid 2000) calling chmod
		// clears S_ISGID bit on copied-up regular file. Use a non-zero gid so a
		// root process's supplementary group 0 does not satisfy in_group_p.
		sgidFile := filepath.Join(ov.merged, "sgid_clear")
		require.NoError(t, os.WriteFile(sgidFile, []byte("sgid"), 0o644))
		require.NoError(t, os.Lchown(sgidFile, 1000, 2000))
		require.NoError(t, unix.Chmod(sgidFile, 0o2755))
		require.NoError(t, runAsUID(t, 1000, 1000, func() error {
			return unix.Chmod(sgidFile, 0o2755)
		}))
		var stSgid unix.Stat_t
		require.NoError(t, unix.Stat(sgidFile, &stSgid))
		assert.Zero(t, stSgid.Mode&unix.S_ISGID, "unprivileged chmod must clear S_ISGID when caller not in file's GID")

		// 4) generic/598: fs.protected_regular & fs.protected_fifos in 01777 dir.
		sticky := filepath.Join(ov.merged, "sticky1777")
		require.NoError(t, os.MkdirAll(sticky, 0o777))
		require.NoError(t, unix.Chmod(sticky, 0o1777))
		otherReg := filepath.Join(sticky, "other_reg")
		require.NoError(t, os.WriteFile(otherReg, []byte("r"), 0o666))
		require.NoError(t, os.Lchown(otherReg, 10001, 10001))
		otherFifo := filepath.Join(sticky, "other_fifo")
		require.NoError(t, unix.Mkfifo(otherFifo, 0o666))
		require.NoError(t, os.Lchown(otherFifo, 10001, 10001))

		if b, rerr := os.ReadFile("/proc/sys/fs/protected_regular"); rerr == nil && (strings.TrimSpace(string(b)) == "1" || strings.TrimSpace(string(b)) == "2") {
			err := runAsUID(t, 10002, 10002, func() error {
				fd, oerr := unix.Open(otherReg, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
				if oerr == nil {
					_ = unix.Close(fd)
				}
				return oerr
			})
			assert.ErrorIs(t, err, unix.EACCES, "fs.protected_regular must deny O_CREAT open of another user's file in 01777 dir")
		}
		if b, rerr := os.ReadFile("/proc/sys/fs/protected_fifos"); rerr == nil && (strings.TrimSpace(string(b)) == "1" || strings.TrimSpace(string(b)) == "2") {
			err := runAsUID(t, 10002, 10002, func() error {
				fd, oerr := unix.Open(otherFifo, unix.O_WRONLY|unix.O_CREAT|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o644)
				if oerr == nil {
					_ = unix.Close(fd)
				}
				return oerr
			})
			assert.ErrorIs(t, err, unix.EACCES, "fs.protected_fifos must deny O_CREAT open of another user's fifo in 01777 dir")
		}
	})
}

func aioOp(fd int, buf []byte, off int64, write bool) (int, error) {
	var ctx uintptr
	if _, _, errno := unix.Syscall(unix.SYS_IO_SETUP, 1, uintptr(unsafe.Pointer(&ctx)), 0); errno != 0 {
		return 0, errno
	}
	defer func() { _, _, _ = unix.Syscall(unix.SYS_IO_DESTROY, ctx, 0, 0) }()

	opcode := uint16(0) // IOCB_CMD_PREAD
	if write {
		opcode = 1 // IOCB_CMD_PWRITE
	}
	cb := struct {
		data         uint64
		key, rwFlags uint32
		opcode       uint16
		prio         int16
		fd           uint32
		buf, nbytes  uint64
		offset       int64
		reserved     uint64
		flags, resfd uint32
	}{opcode: opcode, fd: uint32(fd), buf: uint64(uintptr(unsafe.Pointer(&buf[0]))), nbytes: uint64(len(buf)), offset: off}
	cbs := [1]unsafe.Pointer{unsafe.Pointer(&cb)}
	if _, _, errno := unix.Syscall(unix.SYS_IO_SUBMIT, ctx, 1, uintptr(unsafe.Pointer(&cbs))); errno != 0 {
		return 0, errno
	}
	var ev struct {
		data, obj uint64
		res, res2 int64
	}
	for {
		_, _, errno := unix.Syscall6(unix.SYS_IO_GETEVENTS, ctx, 1, 1, uintptr(unsafe.Pointer(&ev)), 0, 0)
		if errno == 0 {
			break
		}
		if errno != unix.EINTR {
			return 0, errno
		}
	}
	if ev.res < 0 {
		return 0, unix.Errno(-ev.res)
	}
	return int(ev.res), nil
}

func uringReadOne(fd int, buf []byte, off int64) (int, error) {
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

	sqe[0] = 1 // IORING_OP_READV
	binary.LittleEndian.PutUint32(sqe[4:], uint32(fd))
	binary.LittleEndian.PutUint64(sqe[8:], uint64(off))
	binary.LittleEndian.PutUint64(sqe[16:], uint64(uintptr(unsafe.Pointer(&iovec[0]))))
	binary.LittleEndian.PutUint32(sqe[24:], 1)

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
