package kernel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/proc"
)

func TestOverlayReadWrite(t *testing.T) {
	t.Parallel()
	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)
			runOverlayReadWrite(t, lower)
		})
	}
}

func runOverlayReadWrite(t *testing.T, lower overlayLower) {
	compBig := make([]byte, 192*1024)
	for i := range compBig {
		// Compressible patterned payload spanning 3 big pclusters (64 KiB each).
		compBig[i] = byte('A' + (i/4096)%26)
	}
	randBig := make([]byte, 192*1024)
	for i := range randBig {
		// Deterministic high-entropy payload spanning 3 big pclusters.
		randBig[i] = byte((uint32(i)*2654435761 + 17) >> 11)
	}

	_, lowerDir := lower.build(t, "genrw", func(src string) {
		if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "d_old/sub"), 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "d_old/sub/f"), []byte("lower-sub"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "f_a"), []byte("alpha-lower"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "f_b"), []byte("beta-lower"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "xattr_f"), []byte("xf"), 0o644)) ||
			!assert.NoError(t, unix.Lsetxattr(filepath.Join(src, "xattr_f"), "user.k", []byte("1"), 0)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "falloc_f"), bytes.Repeat([]byte("F"), 64*1024), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "dio_f"), bytes.Repeat([]byte("D"), 64*1024), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "dio_comp_big"), compBig, 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "dio_rand_big"), randBig, 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "mmap_f"), bytes.Repeat([]byte("M"), 32*1024), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "trunc_f"), bytes.Repeat([]byte("T"), 16*1024), 0o644)) {
			t.FailNow()
		}
	})

	t.Run("RenameAt2WhiteoutAndDirOps", func(t *testing.T) {
		t.Parallel()
		lower.guardDropCaches(t)
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "redirect_dir=on,index=off")

		assert.ErrorIs(t, unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_b"), unix.RENAME_NOREPLACE), unix.EEXIST)

		if !assert.NoError(t, unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_b"), unix.RENAME_EXCHANGE)) {
			t.FailNow()
		}

		ga, err := os.ReadFile(filepath.Join(ov.merged, "f_a"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		gb, err := os.ReadFile(filepath.Join(ov.merged, "f_b"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "beta-lower", string(ga))
		assert.Equal(t, "alpha-lower", string(gb))

		err = unix.Renameat2(unix.AT_FDCWD, filepath.Join(ov.merged, "f_a"),
			unix.AT_FDCWD, filepath.Join(ov.merged, "f_a_moved"), unix.RENAME_WHITEOUT)
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			gm, rerr := os.ReadFile(filepath.Join(ov.merged, "f_a_moved"))
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}

			assert.Equal(t, "beta-lower", string(gm))
		}

		if !assert.NoError(t, os.MkdirAll(filepath.Join(ov.merged, "d_new"), 0o755)) {
			t.FailNow()
		}

		err = os.Rename(filepath.Join(ov.merged, "d_new"), filepath.Join(ov.merged, "d_old"))
		assert.True(t, errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST))

		dirFD, err := unix.Open(filepath.Join(ov.merged, "d_new"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(dirFD) }()

		if !assert.NoError(t, os.WriteFile(filepath.Join(ov.merged, "d_new/late_entry"), []byte("1"), 0o644)) {
			t.FailNow()
		}
		if _, err = unix.Seek(dirFD, 0, unix.SEEK_SET); !assert.NoError(t, err) {
			t.FailNow()
		}

		buf := make([]byte, erofs.BlockSize)
		n, err := unix.Getdents(dirFD, buf)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Contains(t, string(buf[:n]), "late_entry")
	})

	t.Run("OTmpfileAndUnlinkedOpen", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

		linked := filepath.Join(ov.merged, "from_tmpfile")
		fd, err := unix.Open(ov.merged, unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0o644)
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Log("overlayfs O_TMPFILE returned EOPNOTSUPP (requires kernel >= 6.6)")
			if !assert.NoError(t, os.WriteFile(linked, []byte("tmpfile-body"), 0o644)) {
				t.FailNow()
			}
		} else {
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = unix.Write(fd, []byte("tmpfile-body")); !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.NoError(t, unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd),
				unix.AT_FDCWD, linked, unix.AT_SYMLINK_FOLLOW)) {
				t.FailNow()
			}
			if !assert.NoError(t, unix.Close(fd)) {
				t.FailNow()
			}

			got, rerr := os.ReadFile(linked)
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}

			assert.Equal(t, "tmpfile-body", string(got))
		}

		ufd, err := unix.Open(linked, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(ufd) }()

		if !assert.NoError(t, os.Remove(linked)) {
			t.FailNow()
		}

		err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", ufd),
			unix.AT_FDCWD, filepath.Join(ov.merged, "revived"), unix.AT_SYMLINK_FOLLOW)
		assert.ErrorIs(t, err, unix.ENOENT)
	})

	t.Run("XattrReplaceAndSetattrCopyUp", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		xp := filepath.Join(ov.merged, "xattr_f")

		bigVal := bytes.Repeat([]byte("X"), 2048)
		if !assert.NoError(t, unix.Lsetxattr(xp, "user.k", bigVal, unix.XATTR_REPLACE)) {
			t.FailNow()
		}

		assert.Equal(t, bigVal, fstest.Xattr(t, xp, "user.k"))

		valA := bytes.Repeat([]byte("A"), 512)
		valB := bytes.Repeat([]byte("B"), 512)

		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range 100 {
				v := valA
				if i%2 == 1 {
					v = valB
				}

				assert.NoError(t, unix.Lsetxattr(xp, "user.k", v, unix.XATTR_REPLACE))
			}
		})
		wg.Go(func() {
			buf := make([]byte, erofs.BlockSize)
			for range 100 {
				n, gerr := unix.Lgetxattr(xp, "user.k", buf)
				if assert.NoError(t, gerr) {
					got := buf[:n]
					assert.True(t, bytes.Equal(got, bigVal) || bytes.Equal(got, valA) || bytes.Equal(got, valB))
				}
			}
		})

		wg.Wait()

		tp := filepath.Join(ov.merged, "trunc_f")
		if !assert.NoError(t, os.Truncate(tp, erofs.BlockSize)) {
			t.FailNow()
		}

		fi, err := os.Stat(tp)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.EqualValues(t, erofs.BlockSize, fi.Size())

		targetTime := time.Unix(1711111111, 222222222)
		if !assert.NoError(t, os.Chtimes(tp, targetTime, targetTime)) {
			t.FailNow()
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(tp, &st)) {
			t.FailNow()
		}

		assert.EqualValues(t, 1711111111, st.Mtim.Sec)
	})

	t.Run("FallocatePunchZeroCollapseInsertCopyUp", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		fp := filepath.Join(ov.merged, "falloc_f")
		fd, err := unix.Open(fp, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()

		if !assert.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_ZERO_RANGE, 4096, 8192)) ||
			!assert.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 16384, 8192)) ||
			!assert.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_KEEP_SIZE, 64*1024, 16*1024)) ||
			!assert.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_COLLAPSE_RANGE, 32768, 4096)) ||
			!assert.NoError(t, unix.Fallocate(fd, unix.FALLOC_FL_INSERT_RANGE, 32768, 4096)) {
			t.FailNow()
		}

		fstest.DropCaches(t, "3")
		buf := make([]byte, 64*1024)
		n, err := unix.Pread(fd, buf, 0)
		if !assert.NoError(t, err) || !assert.Equal(t, 64*1024, n) {
			t.FailNow()
		}

		assert.Equal(t, bytes.Repeat([]byte("F"), 4096), buf[0:4096])
		assert.Equal(t, make([]byte, 8192), buf[4096:12288])
		assert.Equal(t, make([]byte, 8192), buf[16384:24576])
		assert.Equal(t, make([]byte, 4096), buf[32768:36864])
		assert.Equal(t, bytes.Repeat([]byte("F"), 4096), buf[36864:40960])

		holeFrom0, err := unix.Seek(fd, 0, unix.SEEK_HOLE)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Contains(t, []int64{4096, 16384}, holeFrom0)

		punchedHole, err := unix.Seek(fd, 16384, unix.SEEK_HOLE)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.EqualValues(t, 16384, punchedHole)

		nextData, err := unix.Seek(fd, 16384, unix.SEEK_DATA)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.EqualValues(t, 24576, nextData)
	})

	t.Run("DirectIOAIOIoUringCopyUp", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		dp := filepath.Join(ov.merged, "dio_f")

		fd, err := unix.Open(dp, unix.O_RDWR|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EINVAL) {
			env.Skipf(t, "overlay upperdir does not support O_DIRECT")
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()

		wbuf := fstest.AlignedBuffer(t, 2*erofs.BlockSize)
		copy(wbuf, bytes.Repeat([]byte("Q"), 2*erofs.BlockSize))

		n, err := unix.Pwrite(fd, wbuf, erofs.BlockSize)
		if !assert.NoError(t, err) || !assert.Equal(t, 2*erofs.BlockSize, n) {
			t.FailNow()
		}

		fstest.DropCaches(t, "3")
		rbuf := fstest.AlignedBuffer(t, 2*erofs.BlockSize)
		n, err = unix.Pread(fd, rbuf, erofs.BlockSize)
		if !assert.NoError(t, err) || !assert.Equal(t, 2*erofs.BlockSize, n) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(wbuf, rbuf))

		copy(wbuf, bytes.Repeat([]byte("A"), erofs.BlockSize))
		n, err = fstest.AIOWrite(fd, wbuf[:erofs.BlockSize], 16384)
		if !assert.NoError(t, err) || !assert.Equal(t, erofs.BlockSize, n) {
			t.FailNow()
		}

		n, err = fstest.AIORead(fd, rbuf[:erofs.BlockSize], 16384)
		if !assert.NoError(t, err) || !assert.Equal(t, erofs.BlockSize, n) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(wbuf[:erofs.BlockSize], rbuf[:erofs.BlockSize]))

		n, err = fstest.IOUringRead(fd, rbuf[:erofs.BlockSize], 16384)
		if !errors.Is(err, fstest.ErrIOUringUnavailable) {
			if !assert.NoError(t, err) || !assert.Equal(t, erofs.BlockSize, n) {
				t.FailNow()
			}

			assert.True(t, bytes.Equal(wbuf[:erofs.BlockSize], rbuf[:erofs.BlockSize]))
		}

		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range 50 {
				fl := unix.O_RDWR
				if i%2 == 0 {
					fl |= unix.O_DIRECT
				}

				_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl)
			}
		})
		wg.Go(func() {
			for range 50 {
				_, _ = fstest.AIORead(fd, rbuf[:erofs.BlockSize], erofs.BlockSize)
			}
		})

		wg.Wait()
	})

	t.Run("MmapWriteTruncateCopyUp", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		mp := filepath.Join(ov.merged, "mmap_f")

		fd, err := unix.Open(mp, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()

		var stBefore unix.Stat_t
		if !assert.NoError(t, unix.Fstat(fd, &stBefore)) {
			t.FailNow()
		}

		mapped, err := unix.Mmap(fd, 0, 32*1024, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		copy(mapped[4096:4104], []byte("MMAPCOPY"))
		if !assert.NoError(t, unix.Msync(mapped, unix.MS_SYNC)) {
			t.FailNow()
		}

		n, err := unix.Pwrite(fd, mapped[4096:4104], 8192)
		if !assert.NoError(t, err) || !assert.Equal(t, 8, n) || !assert.NoError(t, unix.Munmap(mapped)) {
			t.FailNow()
		}

		if !assert.NoError(t, unix.Ftruncate(fd, 10000)) ||
			!assert.NoError(t, unix.Ftruncate(fd, 16384)) ||
			!assert.NoError(t, unix.Fsync(fd)) {
			t.FailNow()
		}

		fstest.DropCaches(t, "3")
		got, err := os.ReadFile(mp)
		if !assert.NoError(t, err) || !assert.Len(t, got, 16384) {
			t.FailNow()
		}

		assert.Equal(t, "MMAPCOPY", string(got[4096:4104]))
		assert.Equal(t, "MMAPCOPY", string(got[8192:8200]))
		assert.Equal(t, make([]byte, 6384), got[10000:16384])

		var stAfter unix.Stat_t
		if !assert.NoError(t, unix.Fstat(fd, &stAfter)) {
			t.FailNow()
		}

		assert.GreaterOrEqual(t, stAfter.Mtim.Sec, stBefore.Mtim.Sec)
	})

	t.Run("DirstressWideDirSGIDAndProtectedFiles", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

		stressDir := filepath.Join(ov.merged, "dirstress")
		if !assert.NoError(t, os.MkdirAll(stressDir, 0o755)) {
			t.FailNow()
		}

		var wg sync.WaitGroup
		for id := range 4 {
			wg.Go(func() {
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
			})
		}

		wg.Wait()
		fstest.DropCaches(t, "3")
		rem, err := os.ReadDir(stressDir)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Empty(t, rem)

		wideDir := filepath.Join(ov.merged, "wide4k")
		if !assert.NoError(t, os.MkdirAll(wideDir, 0o755)) {
			t.FailNow()
		}

		for i := range 4000 {
			f, cerr := os.OpenFile(filepath.Join(wideDir, fmt.Sprintf("entry_%05d", i)), os.O_CREATE|os.O_WRONLY, 0o644)
			if !assert.NoError(t, cerr) || !assert.NoError(t, f.Close()) {
				t.FailNow()
			}
		}

		for i := 0; i < 4000; i += 2 {
			if !assert.NoError(t, os.Remove(filepath.Join(wideDir, fmt.Sprintf("entry_%05d", i)))) {
				t.FailNow()
			}
		}

		fstest.DropCaches(t, "2")
		entries, err := os.ReadDir(wideDir)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Len(t, entries, 2000)

		sgidFile := filepath.Join(ov.merged, "sgid_clear")
		if !assert.NoError(t, os.WriteFile(sgidFile, []byte("sgid"), 0o644)) ||
			!assert.NoError(t, os.Lchown(sgidFile, 1000, 2000)) ||
			!assert.NoError(t, unix.Chmod(sgidFile, 0o2755)) ||
			!assert.NoError(t, proc.RunAsFSID(t, 1000, 1000, func() error {
				return unix.Chmod(sgidFile, 0o2755)
			})) {
			t.FailNow()
		}

		var stSGID unix.Stat_t
		if !assert.NoError(t, unix.Stat(sgidFile, &stSGID)) {
			t.FailNow()
		}

		assert.Zero(t, stSGID.Mode&unix.S_ISGID)

		sticky := filepath.Join(ov.merged, "sticky1777")
		otherReg := filepath.Join(sticky, "other_reg")
		otherFIFO := filepath.Join(sticky, "other_fifo")
		if !assert.NoError(t, os.MkdirAll(sticky, 0o777)) ||
			!assert.NoError(t, unix.Chmod(sticky, 0o1777)) ||
			!assert.NoError(t, os.WriteFile(otherReg, []byte("r"), 0o666)) ||
			!assert.NoError(t, os.Lchown(otherReg, 10001, 10001)) ||
			!assert.NoError(t, unix.Mkfifo(otherFIFO, 0o666)) ||
			!assert.NoError(t, os.Lchown(otherFIFO, 10001, 10001)) {
			t.FailNow()
		}

		if b, rerr := os.ReadFile("/proc/sys/fs/protected_regular"); rerr == nil && (strings.TrimSpace(string(b)) == "1" || strings.TrimSpace(string(b)) == "2") {
			err := proc.RunAsFSID(t, 10002, 10002, func() error {
				fd, oerr := unix.Open(otherReg, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
				if oerr == nil {
					_ = unix.Close(fd)
				}

				return oerr
			})
			assert.ErrorIs(t, err, unix.EACCES)
		}

		if b, rerr := os.ReadFile("/proc/sys/fs/protected_fifos"); rerr == nil && (strings.TrimSpace(string(b)) == "1" || strings.TrimSpace(string(b)) == "2") {
			err := proc.RunAsFSID(t, 10002, 10002, func() error {
				fd, oerr := unix.Open(otherFIFO, unix.O_WRONLY|unix.O_CREAT|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o644)
				if oerr == nil {
					_ = unix.Close(fd)
				}

				return oerr
			})
			assert.ErrorIs(t, err, unix.EACCES)
		}
	})

	t.Run("DirectIOReadOnlyUncopiedLower", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		isKernelEROFS := mount.TraitsOf(lower.adapter).Daemonless

		cases := []struct {
			name string
			want []byte
		}{
			{name: "dio_comp_big", want: compBig},
			{name: "dio_rand_big", want: randBig},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				buf := fstest.AlignedBuffer(t, 16*1024)
				p := filepath.Join(ov.merged, tc.name)
				fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
				if isKernelEROFS && errors.Is(err, unix.EINVAL) {
					// Kernel z_erofs rejects O_DIRECT on compressed inodes; verify
					// the lower mount returns EINVAL and no copy-up happened.
					probeFD, perr := unix.Open(filepath.Join(lowerDir, tc.name), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
					if probeFD >= 0 {
						_ = unix.Close(probeFD)
					}
					assert.ErrorIs(t, perr, unix.EINVAL)
					_, statErr := os.Lstat(filepath.Join(ov.upper, tc.name))
					assert.ErrorIs(t, statErr, os.ErrNotExist, "%s should remain uncopied in lowerdir", tc.name)
					return
				}
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				for _, pass := range []string{"warm", "after-drop-caches"} {
					if pass == "after-drop-caches" {
						fstest.DropCaches(t, "3")
					}
					// Read across multiple 64 KiB big-pcluster boundaries.
					for _, off := range []int{0, 4096, 60 * 1024, 64 * 1024, 124 * 1024, len(tc.want) - len(buf)} {
						n, rerr := unix.Pread(fd, buf, int64(off))
						if !assert.NoError(t, rerr, "%s (%s) at off %d", tc.name, pass, off) ||
							!assert.Equal(t, len(buf), n) {
							_ = unix.Close(fd)
							t.FailNow()
						}
						assert.True(t, bytes.Equal(tc.want[off:off+n], buf[:n]), "%s (%s) mismatch at off %d", tc.name, pass, off)
					}
				}
				assert.NoError(t, unix.Close(fd))

				// O_RDONLY | O_DIRECT must NOT trigger copy-up into upperdir.
				_, statErr := os.Lstat(filepath.Join(ov.upper, tc.name))
				assert.ErrorIs(t, statErr, os.ErrNotExist, "%s should remain uncopied in lowerdir", tc.name)
			})
		}
	})

	// Real uncompressed (`erofs-none`) lower exercises O_RDONLY|O_DIRECT reads
	// through OverlayFS on BOTH Kernel EROFS and FUSE without skipping.
	t.Run("DirectIOUncompressedLowerNoCopyUp", func(t *testing.T) {
		t.Parallel()
		workDir := env.WorkDir(t)
		srcDir := filepath.Join(workDir, "src")
		if !assert.NoError(t, os.MkdirAll(srcDir, 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(srcDir, "dio_plain.bin"), randBig, 0o644)) {
			t.FailNow()
		}
		img := fixture.BuildImage(t, workDir, srcDir, fixture.MustLayout(t, "erofs-none"))
		uncompLower := lower.mount(t, img)
		ov := mountOverlayWith(t, []string{uncompLower}, "ext4", "index=off")

		buf := fstest.AlignedBuffer(t, 16*1024)
		fd, err := unix.Open(filepath.Join(ov.merged, "dio_plain.bin"), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer func() { _ = unix.Close(fd) }()

		for _, pass := range []string{"warm", "after-drop-caches"} {
			if pass == "after-drop-caches" {
				fstest.DropCaches(t, "3")
			}
			for _, off := range []int{0, 4096, 64 * 1024, len(randBig) - len(buf)} {
				n, rerr := unix.Pread(fd, buf, int64(off))
				if !assert.NoError(t, rerr, "%s at off %d", pass, off) || !assert.Equal(t, len(buf), n) {
					t.FailNow()
				}
				assert.True(t, bytes.Equal(randBig[off:off+n], buf[:n]), "%s mismatch at off %d", pass, off)
			}
		}
		_, statErr := os.Lstat(filepath.Join(ov.upper, "dio_plain.bin"))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "O_RDONLY|O_DIRECT on uncompressed lower must not copy up")
	})

	t.Run("ZeroCopyFromCompressedLowerToUpper", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

		cases := []struct {
			name string
			want []byte
		}{
			{name: "dio_comp_big", want: compBig},
			{name: "dio_rand_big", want: randBig},
		}

		for _, tc := range cases {
			srcPath := filepath.Join(ov.merged, tc.name)
			srcFD, err := unix.Open(srcPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			// 1. copy_file_range (Linux 5.12..5.18 returns EXDEV for cross-sb
			//    lower->upper copies; accept EXDEV on the first call and still
			//    verify sendfile + splice + no copy-up below).
			cfrFull := filepath.Join(ov.merged, tc.name+"_cfr")
			cfrFD, err := unix.Open(cfrFull, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
			if !assert.NoError(t, err) {
				_ = unix.Close(srcFD)
				t.FailNow()
			}
			var roff, woff int64
			cfrSupported := true
			for roff < int64(len(tc.want)) {
				n, cerr := unix.CopyFileRange(srcFD, &roff, cfrFD, &woff, len(tc.want)-int(roff), 0)
				if roff == 0 && errors.Is(cerr, unix.EXDEV) {
					cfrSupported = false
					break
				}
				if !assert.NoError(t, cerr) || !assert.Positive(t, n) {
					_ = unix.Close(cfrFD)
					_ = unix.Close(srcFD)
					t.FailNow()
				}
			}
			assert.NoError(t, unix.Close(cfrFD))

			// 2. sendfile (mid-pcluster slice spanning 64 KiB boundary)
			sfPath := filepath.Join(ov.merged, tc.name+"_sendfile")
			sfFD, err := unix.Open(sfPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
			if !assert.NoError(t, err) {
				_ = unix.Close(srcFD)
				t.FailNow()
			}
			sfOff := int64(60*1024 + 13)
			sfWant := tc.want[sfOff : sfOff+70*1024]
			sfRem := len(sfWant)
			for sfRem > 0 {
				n, serr := unix.Sendfile(sfFD, srcFD, &sfOff, sfRem)
				if !assert.NoError(t, serr) || !assert.Positive(t, n) {
					_ = unix.Close(sfFD)
					_ = unix.Close(srcFD)
					t.FailNow()
				}
				sfRem -= n
			}
			assert.NoError(t, unix.Close(sfFD))

			// 3. splice through a pipe (full copy from compressed lower to upper)
			spPath := filepath.Join(ov.merged, tc.name+"_splice")
			spFD, err := unix.Open(spPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
			if !assert.NoError(t, err) {
				_ = unix.Close(srcFD)
				t.FailNow()
			}
			var pipeFDs [2]int
			if !assert.NoError(t, unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC)) {
				_ = unix.Close(spFD)
				_ = unix.Close(srcFD)
				t.FailNow()
			}
			var spInOff, spOutOff int64
			for spInOff < int64(len(tc.want)) {
				chunk := min(64*1024, len(tc.want)-int(spInOff))
				n1, e1 := unix.Splice(srcFD, &spInOff, pipeFDs[1], nil, chunk, 0)
				if !assert.NoError(t, e1) || !assert.Positive(t, n1) {
					break
				}
				rem := int(n1)
				for rem > 0 {
					n2, e2 := unix.Splice(pipeFDs[0], nil, spFD, &spOutOff, rem, 0)
					if !assert.NoError(t, e2) || !assert.Positive(t, n2) {
						break
					}
					rem -= int(n2)
				}
			}
			_ = unix.Close(pipeFDs[0])
			_ = unix.Close(pipeFDs[1])
			assert.NoError(t, unix.Close(spFD))
			assert.NoError(t, unix.Close(srcFD))

			fstest.DropCaches(t, "3")

			if cfrSupported {
				gotCFR, err := os.ReadFile(cfrFull)
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(tc.want, gotCFR), "copy_file_range mismatch for %s", tc.name)
			}

			gotSF, err := os.ReadFile(sfPath)
			assert.NoError(t, err)
			assert.True(t, bytes.Equal(sfWant, gotSF), "sendfile mismatch for %s", tc.name)

			gotSP, err := os.ReadFile(spPath)
			assert.NoError(t, err)
			assert.True(t, bytes.Equal(tc.want, gotSP), "splice mismatch for %s", tc.name)

			// Source lower file must remain uncopied in upperdir.
			_, statErr := os.Lstat(filepath.Join(ov.upper, tc.name))
			assert.ErrorIs(t, statErr, os.ErrNotExist)
		}
	})
}
