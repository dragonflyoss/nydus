package kernel

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	blkSSZGet         = 0x1268
	openTreeClone     = 1
	mixedIODuration   = 5 * time.Second
	mixedDropInterval = 50 * time.Millisecond
)

var preEpochTimestamps = []struct {
	name string
	sec  int64
	nsec int64
}{
	{name: "mtime_pre_epoch_1901", sec: -2_147_483_640, nsec: 0},
	{name: "mtime_pre_epoch_1960", sec: -315_619_200, nsec: 500_000_000},
	{name: "mtime_pre_epoch_1969", sec: -1, nsec: 0},
}

func TestMountOptions(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "src")
	if !assert.NoError(t, os.MkdirAll(src, 0o755)) {
		t.FailNow()
	}

	trueBin, err := exec.LookPath("true")
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	trueBytes, err := os.ReadFile(trueBin)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, os.WriteFile(filepath.Join(src, "true"), trueBytes, 0o755)) ||
		!assert.NoError(t, os.WriteFile(filepath.Join(src, "script.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755)) ||
		!assert.NoError(t, os.WriteFile(filepath.Join(src, "suid_bin"), trueBytes, 0o755)) ||
		!assert.NoError(t, unix.Chmod(filepath.Join(src, "suid_bin"), 0o4755)) {
		t.FailNow()
	}

	payload := bytes.Repeat([]byte("nydus-erofs-mount-opts-0123456789"), 2048)
	if !assert.NoError(t, os.WriteFile(filepath.Join(src, "data.bin"), payload, 0o644)) {
		t.FailNow()
	}
	if !assert.NoError(t, unix.Mknod(filepath.Join(src, "devnull"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3)))) {
		t.FailNow()
	}

	rwTarget := filepath.Join(dir, "rw_target")
	if !assert.NoError(t, os.WriteFile(rwTarget, []byte("init"), 0o644)) ||
		!assert.NoError(t, os.Symlink(rwTarget, filepath.Join(src, "link_to_rw"))) {
		t.FailNow()
	}

	if !assert.NoError(t, os.WriteFile(filepath.Join(src, "uid1000.txt"), []byte("mapped-uid-1000"), 0o600)) ||
		!assert.NoError(t, os.Lchown(filepath.Join(src, "uid1000.txt"), 1000, 1000)) ||
		!assert.NoError(t, os.WriteFile(filepath.Join(src, "uid2000.txt"), []byte("unmapped-uid-2000"), 0o600)) ||
		!assert.NoError(t, os.Lchown(filepath.Join(src, "uid2000.txt"), 2000, 2000)) {
		t.FailNow()
	}

	aclFile := filepath.Join(src, "acl_uid1000.txt")
	if !assert.NoError(t, os.WriteFile(aclFile, []byte("acl-for-1000"), 0o600)) {
		t.FailNow()
	}

	aclBuf := fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 6, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLUser, Perm: 4, ID: 1000},
		{Tag: fstest.ACLGroupObj, Perm: 0, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLMask, Perm: 4, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: 0, ID: fstest.ACLUndefined},
	})
	if !assert.NoError(t, unix.Lsetxattr(aclFile, "system.posix_acl_access", aclBuf, 0)) {
		t.FailNow()
	}

	for _, tsSpec := range preEpochTimestamps {
		p := filepath.Join(src, tsSpec.name)
		if !assert.NoError(t, os.WriteFile(p, []byte(tsSpec.name), 0o644)) {
			t.FailNow()
		}

		ts := unix.Timespec{Sec: tsSpec.sec, Nsec: tsSpec.nsec}
		if !assert.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, p, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)) {
			t.FailNow()
		}
	}

	img := fixture.BuildImage(t, dir, src, layout)
	devices := mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, "")

	mountWithFlags := func(t *testing.T, flags uintptr) (string, string) {
		t.Helper()
		mnt := filepath.Join(env.WorkDir(t), "mnt")
		primary := mount.EROFSWithFlags(t, mnt, img.Bootstrap, devices, flags)

		return mnt, primary
	}

	t.Run("RemountRWRejected", func(t *testing.T) {
		t.Parallel()
		mnt, _ := mountWithFlags(t, 0)
		err := unix.Mount("", mnt, "", unix.MS_REMOUNT, "")
		assert.True(t, errors.Is(err, unix.EACCES) || errors.Is(err, unix.EROFS))
		assert.ErrorIs(t, os.WriteFile(filepath.Join(mnt, "newfile"), []byte("x"), 0o644), unix.EROFS)
	})

	t.Run("ExecAndNoexec", func(t *testing.T) {
		t.Parallel()
		mnt, _ := mountWithFlags(t, 0)
		assert.NoError(t, exec.Command(filepath.Join(mnt, "true")).Run())
		assert.NoError(t, exec.Command(filepath.Join(mnt, "script.sh")).Run())

		noexecMnt, _ := mountWithFlags(t, unix.MS_NOEXEC)
		assert.Error(t, exec.Command(filepath.Join(noexecMnt, "true")).Run())

		fd, err := unix.Open(filepath.Join(noexecMnt, "true"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if assert.NoError(t, err) {
			defer func() { _ = unix.Close(fd) }()
			_, merr := unix.Mmap(fd, 0, erofs.BlockSize, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
			assert.ErrorIs(t, merr, unix.EPERM)
		}
	})

	t.Run("NodevAndSymlinkToRW", func(t *testing.T) {
		t.Parallel()
		mnt, _ := mountWithFlags(t, 0)
		fd, err := unix.Open(filepath.Join(mnt, "devnull"), unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if assert.NoError(t, err) {
			n, werr := unix.Write(fd, []byte("ok"))
			assert.NoError(t, werr)
			assert.Equal(t, 2, n)
			assert.NoError(t, unix.Close(fd))
		}

		assert.NoError(t, os.WriteFile(filepath.Join(mnt, "link_to_rw"), []byte("updated"), 0o644))
		got, err := os.ReadFile(rwTarget)
		assert.NoError(t, err)
		assert.Equal(t, "updated", string(got))

		nodevMnt, _ := mountWithFlags(t, unix.MS_NODEV)
		_, err = unix.Open(filepath.Join(nodevMnt, "devnull"), unix.O_WRONLY|unix.O_CLOEXEC, 0)
		assert.ErrorIs(t, err, unix.EACCES)
	})

	t.Run("NosuidAndNoatime", func(t *testing.T) {
		t.Parallel()
		mnt, _ := mountWithFlags(t, unix.MS_NOSUID|unix.MS_NOATIME)

		var sfs unix.Statfs_t
		if !assert.NoError(t, unix.Statfs(mnt, &sfs)) {
			t.FailNow()
		}

		assert.NotZero(t, sfs.Flags&unix.ST_RDONLY)
		assert.NotZero(t, sfs.Flags&unix.ST_NOSUID)
		assert.NotZero(t, sfs.Flags&unix.ST_NOATIME)

		var before unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(mnt, "data.bin"), &before)) {
			t.FailNow()
		}

		got, err := os.ReadFile(filepath.Join(mnt, "data.bin"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, payload, got)
		if !assert.NoError(t, exec.Command(filepath.Join(mnt, "true")).Run()) {
			t.FailNow()
		}

		var after unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(mnt, "data.bin"), &after)) {
			t.FailNow()
		}

		assert.Equal(t, before.Atim, after.Atim)
	})

	t.Run("MountCornerCasesAndOpenTree", func(t *testing.T) {
		t.Parallel()
		mnt, primary := mountWithFlags(t, 0)
		err := unix.Mount(primary, filepath.Join(env.WorkDir(t), "nonexistent"), "erofs", unix.MS_RDONLY, "")
		assert.ErrorIs(t, err, unix.ENOENT)

		wrongDir := filepath.Join(env.WorkDir(t), "wrong")
		if !assert.NoError(t, os.MkdirAll(wrongDir, 0o755)) {
			t.FailNow()
		}

		assert.Error(t, unix.Mount(primary, wrongDir, "ext4", unix.MS_RDONLY, ""))

		treeFD, err := unix.OpenTree(unix.AT_FDCWD, mnt, openTreeClone|unix.OPEN_TREE_CLOEXEC)
		if errors.Is(err, unix.ENOSYS) {
			env.Skipf(t, "open_tree not supported")
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(treeFD) }()

		clonedMnt := filepath.Join(env.WorkDir(t), "cloned")
		if !assert.NoError(t, os.MkdirAll(clonedMnt, 0o755)) {
			t.FailNow()
		}
		if assert.NoError(t, unix.MoveMount(treeFD, "", unix.AT_FDCWD, clonedMnt, unix.MOVE_MOUNT_F_EMPTY_PATH)) {
			t.Cleanup(func() { mount.Unmount(clonedMnt) })
			got, rerr := os.ReadFile(filepath.Join(clonedMnt, "data.bin"))
			assert.NoError(t, rerr)
			assert.Equal(t, payload, got)
		}
	})

	t.Run("ConcurrentRawBlockdevMixedIOAndDropCaches", func(t *testing.T) {
		t.Parallel()
		mnt, primary := mountWithFlags(t, 0)
		ctx, cancel := context.WithTimeout(t.Context(), mixedIODuration)
		defer cancel()

		var wg sync.WaitGroup
		wg.Go(func() {
			buf := make([]byte, erofs.BlockSize)
			for ctx.Err() == nil {
				f, oerr := os.Open(primary)
				if assert.NoError(t, oerr) {
					_, _ = f.Read(buf)
					_ = f.Close()
				}
			}
		})

		filePath := filepath.Join(mnt, "data.bin")
		for range 4 {
			wg.Go(func() {
				for ctx.Err() == nil {
					got, rerr := os.ReadFile(filePath)
					if !assert.NoError(t, rerr) || !assert.Equal(t, payload, got) {
						return
					}

					fd, oerr := unix.Open(filePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
					if !assert.NoError(t, oerr) {
						return
					}

					mapped, merr := unix.Mmap(fd, 0, len(payload), unix.PROT_READ, unix.MAP_SHARED)
					if assert.NoError(t, merr) {
						assert.True(t, bytes.Equal(payload, mapped))
						_ = unix.Munmap(mapped)
					}

					_ = unix.Close(fd)
				}
			})
		}

		wg.Go(func() {
			tick := time.NewTicker(mixedDropInterval)
			defer tick.Stop()

			for {
				assert.NoError(t, os.WriteFile(dropCachesPath, []byte("3"), 0))

				select {
				case <-ctx.Done():
					return

				case <-tick.C:
				}
			}
		})

		wg.Wait()
	})

	t.Run("MountPropagation", func(t *testing.T) {
		t.Parallel()
		base := filepath.Join(env.WorkDir(t), "prop")
		if !assert.NoError(t, os.MkdirAll(base, 0o755)) ||
			!assert.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, "")) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(base) })
		if !assert.NoError(t, unix.Mount("", base, "", unix.MS_PRIVATE, "")) {
			t.FailNow()
		}

		sharedA := filepath.Join(base, "shared_a")
		sharedB := filepath.Join(base, "shared_b")
		slaveC := filepath.Join(base, "slave_c")
		privD := filepath.Join(base, "priv_d")
		unbindE := filepath.Join(base, "unbind_e")
		unbindDst := filepath.Join(base, "unbind_dst")
		for _, d := range []string{sharedA, sharedB, slaveC, privD, unbindE, unbindDst, filepath.Join(sharedA, "sub")} {
			if !assert.NoError(t, os.MkdirAll(d, 0o755)) {
				t.FailNow()
			}
		}

		bindProp := func(srcDir, dstDir string, propFlag uintptr) {
			if !assert.NoError(t, unix.Mount(srcDir, dstDir, "", unix.MS_BIND, "")) {
				t.FailNow()
			}

			t.Cleanup(func() { mount.Unmount(dstDir) })
			if propFlag != 0 && !assert.NoError(t, unix.Mount("", dstDir, "", propFlag, "")) {
				t.FailNow()
			}
		}

		bindProp(sharedA, sharedA, unix.MS_SHARED)
		bindProp(sharedA, sharedB, 0)
		bindProp(sharedA, slaveC, unix.MS_SLAVE)
		bindProp(sharedA, privD, unix.MS_PRIVATE)
		bindProp(sharedA, unbindE, unix.MS_UNBINDABLE)

		assert.ErrorIs(t, unix.Mount(unbindE, unbindDst, "", unix.MS_BIND, ""), unix.EINVAL)

		mount.EROFS(t, filepath.Join(sharedA, "sub"), img.Bootstrap, devices)

		for _, propagated := range []string{sharedA, sharedB, slaveC} {
			got, err := os.ReadFile(filepath.Join(propagated, "sub", "data.bin"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			assert.Equal(t, payload, got)
		}

		for _, isolated := range []string{privD, unbindE} {
			_, err := os.Stat(filepath.Join(isolated, "sub", "data.bin"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
	})

	t.Run("UserNamespaceUIDGIDAndACL", func(t *testing.T) {
		t.Parallel()
		pubDir, err := os.MkdirTemp("/tmp", "nydus-userns-erofs-*")
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		t.Cleanup(func() { _ = os.RemoveAll(pubDir) })
		if !assert.NoError(t, os.Chmod(pubDir, 0o755)) {
			t.FailNow()
		}

		helperBin := copyTestBinaryForUserns(t, pubDir)
		mnt := filepath.Join(pubDir, "mnt")
		mount.EROFS(t, mnt, img.Bootstrap, devices)

		cmd := exec.Command(helperBin, "-test.run=^TestUsernsEROFSChildHelper$")
		cmd.Env = append(os.Environ(), "NYDUS_USERNS_MNT="+mnt)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER,
			Credential: &syscall.Credential{Uid: 0, Gid: 0},
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: 1000, Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: 1000, Size: 1},
			},
		}

		out, err := cmd.CombinedOutput()
		if err != nil && (strings.Contains(string(out), "operation not permitted") || strings.Contains(err.Error(), "operation not permitted")) {
			env.Skipf(t, "CLONE_NEWUSER unavailable: %v (%s)", err, string(out))
		}

		assert.NoError(t, err)
	})

	t.Run("UncompressedLogicalSectorDirectIO", func(t *testing.T) {
		t.Parallel()
		noneLayout := fixture.MustLayout(t, "erofs-none")
		mount.MustHaveEROFS(t, noneLayout)

		noneDir := filepath.Join(env.WorkDir(t), "erofs_none")
		noneSrc := filepath.Join(noneDir, "src")
		if !assert.NoError(t, os.MkdirAll(noneSrc, 0o755)) {
			t.FailNow()
		}

		sectorData := make([]byte, 16384)
		for i := range sectorData {
			sectorData[i] = byte((i*31 + i/512) & 0xff)
		}
		if !assert.NoError(t, os.WriteFile(filepath.Join(noneSrc, "sectors.bin"), sectorData, 0o644)) {
			t.FailNow()
		}

		noneImg := fixture.BuildImage(t, noneDir, noneSrc, noneLayout)
		noneDevs := mount.DeviceFiles(t, noneImg.Bootstrap, noneImg.BlobDir, "")
		noneMnt := filepath.Join(noneDir, "mnt")
		primary := mount.EROFSWithFlags(t, noneMnt, noneImg.Bootstrap, noneDevs, 0)

		lfd, err := unix.Open(primary, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		var sectorSize int32
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(lfd), blkSSZGet, uintptr(unsafe.Pointer(&sectorSize)))
		_ = unix.Close(lfd)
		if !assert.Zero(t, errno) {
			t.FailNow()
		}

		assert.EqualValues(t, 512, sectorSize)

		fd, err := unix.Open(filepath.Join(noneMnt, "sectors.bin"), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()

		aligned := fstest.AlignedBuffer(t, 2*erofs.BlockSize)
		tests := []struct {
			off  int64
			size int
		}{
			{off: 0, size: 512},
			{off: 512, size: 512},
			{off: 512, size: erofs.BlockSize},
			{off: erofs.BlockSize, size: erofs.BlockSize},
		}

		for _, tc := range tests {
			n, rerr := unix.Pread(fd, aligned[:tc.size], tc.off)
			if assert.NoError(t, rerr) {
				assert.Equal(t, tc.size, n)
				assert.True(t, bytes.Equal(sectorData[tc.off:tc.off+int64(tc.size)], aligned[:n]))
			}
		}

		_, uerr := unix.Pread(fd, aligned[:512], 13)
		assert.ErrorIs(t, uerr, unix.EINVAL)
	})

	t.Run("PreEpochTimestamps", func(t *testing.T) {
		t.Parallel()
		mnt, _ := mountWithFlags(t, 0)

		for _, tc := range preEpochTimestamps {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Lstat(filepath.Join(mnt, tc.name), &st)) {
				t.FailNow()
			}

			assert.Equal(t, tc.sec, st.Mtim.Sec)
			assert.Equal(t, tc.nsec, st.Mtim.Nsec)
		}
	})
}

func TestUsernsEROFSChildHelper(t *testing.T) {
	mnt := os.Getenv("NYDUS_USERNS_MNT")
	if mnt == "" {
		return
	}

	var st1 unix.Stat_t
	if !assert.NoError(t, unix.Stat(filepath.Join(mnt, "uid1000.txt"), &st1)) {
		t.FailNow()
	}

	assert.Zero(t, st1.Uid)
	assert.Zero(t, st1.Gid)

	got, err := os.ReadFile(filepath.Join(mnt, "uid1000.txt"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Equal(t, "mapped-uid-1000", string(got))

	var st2 unix.Stat_t
	if !assert.NoError(t, unix.Stat(filepath.Join(mnt, "uid2000.txt"), &st2)) {
		t.FailNow()
	}

	assert.EqualValues(t, 65534, st2.Uid)

	_, err = os.ReadFile(filepath.Join(mnt, "uid2000.txt"))
	assert.ErrorIs(t, err, os.ErrPermission)

	aclGot, err := os.ReadFile(filepath.Join(mnt, "acl_uid1000.txt"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Equal(t, "acl-for-1000", string(aclGot))
}

func TestHugeSparse(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	img := fixture.Get(t, fixture.HugePrefix+"erofs-lz4")
	mnt := mountEROFS(t, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))

	tests := []struct {
		rel  string
		size int64
	}{
		{rel: "huge/4g_minus_1", size: 4<<30 - 1},
		{rel: "huge/4g", size: 4 << 30},
		{rel: "huge/4g_plus_4097", size: 4<<30 + 4097},
	}

	for _, tc := range tests {
		t.Run(filepath.Base(tc.rel), func(t *testing.T) {
			t.Parallel()
			srcPath := filepath.Join(img.Source, tc.rel)
			mntPath := filepath.Join(mnt, tc.rel)

			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(mntPath, &st)) {
				t.FailNow()
			}

			assert.Equal(t, tc.size, st.Size)
			assert.Positive(t, st.Blocks)

			sf, err := os.Open(srcPath)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			defer func() { _ = sf.Close() }()

			mf, err := os.Open(mntPath)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			defer func() { _ = mf.Close() }()

			offsets := []int64{0, 2<<20 - 16, tc.size - 32}
			if tc.size > 4<<30 {
				offsets = append(offsets, 4<<30-16, 4<<30)
			}

			for _, off := range offsets {
				if off < 0 {
					continue
				}

				n := int(min(int64(erofs.BlockSize), tc.size-off))
				want, got := make([]byte, n), make([]byte, n)
				_, err := sf.ReadAt(want, off)
				if !errors.Is(err, os.ErrClosed) {
					assert.NoError(t, err)
				}

				_, err = mf.ReadAt(got, off)
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(want, got))
			}
		})
	}
}

func copyTestBinaryForUserns(t *testing.T, dir string) string {
	t.Helper()
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		exe = os.Args[0]
	}

	data, err := os.ReadFile(exe)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	dst := filepath.Join(dir, "kernel.test")
	if !assert.NoError(t, os.WriteFile(dst, data, 0o755)) {
		t.FailNow()
	}

	return dst
}
