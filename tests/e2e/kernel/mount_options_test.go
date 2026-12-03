package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestMountOptionsAndExec covers fstests generic/003, 050, 067, 076, 095, 120,
// 128, 184, 306, 452, 632, 694, 795 on direct read-only erofs-lz4 kernel mounts.
func TestMountOptionsAndExec(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(src, 0o755))

	// Copy real /bin/true ELF binary keeping applet name "true" for busybox compatibility (generic/452 & generic/128).
	trueBin, err := exec.LookPath("true")
	require.NoError(t, err)
	trueBytes, err := os.ReadFile(trueBin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(src, "true"), trueBytes, 0o755))

	// Shell script for noexec check & setuid bit file for nosuid check.
	require.NoError(t, os.WriteFile(filepath.Join(src, "script.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(src, "suid_bin"), trueBytes, 0o755))
	require.NoError(t, unix.Chmod(filepath.Join(src, "suid_bin"), 0o4755))

	// Data file for noatime & mixed-IO checks.
	payload := bytes.Repeat([]byte("nydus-erofs-mount-opts-0123456789"), 2048)
	require.NoError(t, os.WriteFile(filepath.Join(src, "data.bin"), payload, 0o644))

	// Baked /dev/null char device (1:3) for generic/184, 306 & MS_NODEV.
	require.NoError(t, unix.Mknod(filepath.Join(src, "devnull"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3))))

	// Symlink targeting a writable temp file outside the RO mount (generic/306).
	rwTarget := filepath.Join(dir, "rw_target")
	require.NoError(t, os.WriteFile(rwTarget, []byte("init"), 0o644))
	require.NoError(t, os.Symlink(rwTarget, filepath.Join(src, "link_to_rw")))

	// Files with distinct UIDs and POSIX ACL for userns mapping tests (generic/317, 318).
	require.NoError(t, os.WriteFile(filepath.Join(src, "uid1000.txt"), []byte("mapped-uid-1000"), 0o600))
	require.NoError(t, os.Lchown(filepath.Join(src, "uid1000.txt"), 1000, 1000))
	require.NoError(t, os.WriteFile(filepath.Join(src, "uid2000.txt"), []byte("unmapped-uid-2000"), 0o600))
	require.NoError(t, os.Lchown(filepath.Join(src, "uid2000.txt"), 2000, 2000))
	// ACL granting read to uid 1000 on a root-owned 0600 file.
	aclFile := filepath.Join(src, "acl_uid1000.txt")
	require.NoError(t, os.WriteFile(aclFile, []byte("acl-for-1000"), 0o600))
	aclBuf := encodePOSIXACL([]struct {
		tag  uint16
		perm uint16
		id   uint32
	}{
		{0x01, 6, 0xFFFFFFFF}, // ACL_USER_OBJ
		{0x02, 4, 1000},       // ACL_USER 1000 r--
		{0x04, 0, 0xFFFFFFFF}, // ACL_GROUP_OBJ
		{0x10, 4, 0xFFFFFFFF}, // ACL_MASK r--
		{0x20, 0, 0xFFFFFFFF}, // ACL_OTHER ---
	})
	require.NoError(t, unix.Lsetxattr(aclFile, "system.posix_acl_access", aclBuf, 0))

	// Pre-epoch negative timestamps (fstests generic/258, 402, 634).
	for _, tsSpec := range []struct {
		name string
		sec  int64
		nsec int64
	}{
		{"mtime_pre_epoch_1901", -2_147_483_640, 0},
		{"mtime_pre_epoch_1960", -315_619_200, 500_000_000},
		{"mtime_pre_epoch_1969", -1, 0},
	} {
		p := filepath.Join(src, tsSpec.name)
		require.NoError(t, os.WriteFile(p, []byte(tsSpec.name), 0o644))
		ts := unix.Timespec{Sec: tsSpec.sec, Nsec: tsSpec.nsec}
		require.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, p, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW))
	}

	img := fixture.BuildImage(t, dir, src, layout)
	devices := mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, "")

	mountWithFlags := func(t *testing.T, flags uintptr) (string, string) {
		t.Helper()
		losetup := env.LookPath(t, "losetup")
		attach := func(path string) string {
			dev := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", path))
			t.Cleanup(func() { _ = exec.Command(losetup, "--detach", dev).Run() })
			return dev
		}
		primary := attach(img.Bootstrap)
		var opts []string
		for _, d := range devices {
			opts = append(opts, "device="+attach(d))
		}
		mnt := filepath.Join(env.WorkDir(t), "mnt")
		require.NoError(t, os.MkdirAll(mnt, 0o755))
		t.Cleanup(func() { mount.Unmount(mnt) })
		require.NoError(t, unix.Mount(primary, mnt, "erofs", unix.MS_RDONLY|flags, strings.Join(opts, ",")))
		return mnt, primary
	}

	t.Run("RemountRWRejected", func(t *testing.T) {
		t.Parallel()
		// generic/050: attempting to remount RO EROFS (and RO loop dev) as RW must fail.
		mnt, _ := mountWithFlags(t, 0)
		err := unix.Mount("", mnt, "", unix.MS_REMOUNT, "")
		assert.True(t, errors.Is(err, unix.EACCES) || errors.Is(err, unix.EROFS), "expected EACCES/EROFS on remount rw, got %v", err)
		assert.ErrorIs(t, os.WriteFile(filepath.Join(mnt, "newfile"), []byte("x"), 0o644), unix.EROFS)
	})

	t.Run("ExecAndNoexec", func(t *testing.T) {
		t.Parallel()
		// generic/452: executing an ELF binary from RO EROFS succeeds normally.
		mnt, _ := mountWithFlags(t, 0)
		assert.NoError(t, exec.Command(filepath.Join(mnt, "true")).Run())
		assert.NoError(t, exec.Command(filepath.Join(mnt, "script.sh")).Run())

		// With MS_NOEXEC, execve and PROT_EXEC mmap must fail with EACCES/EPERM.
		noexecMnt, _ := mountWithFlags(t, unix.MS_NOEXEC)
		err := exec.Command(filepath.Join(noexecMnt, "true")).Run()
		assert.Error(t, err)
		fd, oerr := unix.Open(filepath.Join(noexecMnt, "true"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if assert.NoError(t, oerr) {
			defer func() { _ = unix.Close(fd) }()
			_, merr := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
			assert.ErrorIs(t, merr, unix.EPERM)
		}
	})

	t.Run("NodevAndSymlinkToRW", func(t *testing.T) {
		t.Parallel()
		// generic/184 & generic/306: normal mount allows writing baked /dev/null and
		// following symlink to RW target.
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

		// With MS_NODEV, opening baked char device fails with EACCES.
		nodevMnt, _ := mountWithFlags(t, unix.MS_NODEV)
		_, err = unix.Open(filepath.Join(nodevMnt, "devnull"), unix.O_WRONLY|unix.O_CLOEXEC, 0)
		assert.ErrorIs(t, err, unix.EACCES)
	})

	t.Run("NosuidAndNoatime", func(t *testing.T) {
		t.Parallel()
		// generic/003, 120, 128: MS_NOSUID | MS_NOATIME flags reflected in statfs
		// and atime never changes on read or exec.
		mnt, _ := mountWithFlags(t, unix.MS_NOSUID|unix.MS_NOATIME)
		var sfs unix.Statfs_t
		require.NoError(t, unix.Statfs(mnt, &sfs))
		assert.NotZero(t, sfs.Flags&unix.ST_RDONLY)
		assert.NotZero(t, sfs.Flags&unix.ST_NOSUID)
		assert.NotZero(t, sfs.Flags&unix.ST_NOATIME)

		var before unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(mnt, "data.bin"), &before))
		got, err := os.ReadFile(filepath.Join(mnt, "data.bin"))
		require.NoError(t, err)
		assert.Equal(t, payload, got)
		require.NoError(t, exec.Command(filepath.Join(mnt, "true")).Run())
		var after unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(mnt, "data.bin"), &after))
		assert.Equal(t, before.Atim, after.Atim)
	})

	t.Run("MountCornerCasesAndOpenTree", func(t *testing.T) {
		t.Parallel()
		// generic/067: nonexistent mountpoint -> ENOENT; wrong fstype -> EINVAL/ENODEV.
		mnt, primary := mountWithFlags(t, 0)
		err := unix.Mount(primary, filepath.Join(env.WorkDir(t), "nonexistent"), "erofs", unix.MS_RDONLY, "")
		assert.ErrorIs(t, err, unix.ENOENT)

		wrongDir := filepath.Join(env.WorkDir(t), "wrong")
		require.NoError(t, os.MkdirAll(wrongDir, 0o755))
		err = unix.Mount(primary, wrongDir, "ext4", unix.MS_RDONLY, "")
		assert.Error(t, err)

		// generic/632: open_tree(OPEN_TREE_CLONE) + move_mount detached mount.
		const openTreeClone = 1
		treeFd, oerr := unix.OpenTree(unix.AT_FDCWD, mnt, openTreeClone|unix.OPEN_TREE_CLOEXEC)
		if errors.Is(oerr, unix.ENOSYS) {
			t.Skip("open_tree not supported")
		}
		if assert.NoError(t, oerr) {
			defer func() { _ = unix.Close(treeFd) }()
			clonedMnt := filepath.Join(env.WorkDir(t), "cloned")
			require.NoError(t, os.MkdirAll(clonedMnt, 0o755))
			if assert.NoError(t, unix.MoveMount(treeFd, "", unix.AT_FDCWD, clonedMnt, unix.MOVE_MOUNT_F_EMPTY_PATH)) {
				t.Cleanup(func() { mount.Unmount(clonedMnt) })
				got, rerr := os.ReadFile(filepath.Join(clonedMnt, "data.bin"))
				assert.NoError(t, rerr)
				assert.Equal(t, payload, got)
			}
		}
	})

	t.Run("ConcurrentRawBlockdevMixedIOAndDropCaches", func(t *testing.T) {
		t.Parallel()
		// generic/076, 095, 795: race raw loop device reads, buffered reads, mmap,
		// splice, and continuous drop_caches=3 for 5 seconds.
		mnt, primary := mountWithFlags(t, 0)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		// 1. Raw block device reader (generic/076).
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for ctx.Err() == nil {
				f, oerr := os.Open(primary)
				if assert.NoError(t, oerr) {
					_, _ = f.Read(buf)
					_ = f.Close()
				}
			}
		}()

		// 2. Mixed buffered + mmap + splice readers (generic/095).
		filePath := filepath.Join(mnt, "data.bin")
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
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
			}()
		}

		// 3. Tight drop_caches=3 loop (generic/795).
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				assert.NoError(t, os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0))
				time.Sleep(50 * time.Millisecond)
			}
		}()

		wg.Wait()
	})

	t.Run("MountPropagation", func(t *testing.T) {
		t.Parallel()
		// generic/409, 410, 411, 589: MS_SHARED, MS_SLAVE, MS_PRIVATE, MS_UNBINDABLE
		// propagation semantics for erofs-lz4 submounts.
		base := filepath.Join(env.WorkDir(t), "prop")
		require.NoError(t, os.MkdirAll(base, 0o755))
		require.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, ""))
		t.Cleanup(func() { mount.Unmount(base) })
		require.NoError(t, unix.Mount("", base, "", unix.MS_PRIVATE, ""))

		sharedA := filepath.Join(base, "shared_a")
		sharedB := filepath.Join(base, "shared_b")
		slaveC := filepath.Join(base, "slave_c")
		privD := filepath.Join(base, "priv_d")
		unbindE := filepath.Join(base, "unbind_e")
		unbindDst := filepath.Join(base, "unbind_dst")
		for _, d := range []string{sharedA, sharedB, slaveC, privD, unbindE, unbindDst} {
			require.NoError(t, os.MkdirAll(d, 0o755))
		}
		require.NoError(t, os.MkdirAll(filepath.Join(sharedA, "sub"), 0o755))

		// Set up shared peer group (sharedA <-> sharedB), slaveC, privD, unbindE.
		require.NoError(t, unix.Mount(sharedA, sharedA, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(sharedA) })
		require.NoError(t, unix.Mount("", sharedA, "", unix.MS_SHARED, ""))

		require.NoError(t, unix.Mount(sharedA, sharedB, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(sharedB) })

		require.NoError(t, unix.Mount(sharedA, slaveC, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(slaveC) })
		require.NoError(t, unix.Mount("", slaveC, "", unix.MS_SLAVE, ""))

		require.NoError(t, unix.Mount(sharedA, privD, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(privD) })
		require.NoError(t, unix.Mount("", privD, "", unix.MS_PRIVATE, ""))

		require.NoError(t, unix.Mount(sharedA, unbindE, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(unbindE) })
		require.NoError(t, unix.Mount("", unbindE, "", unix.MS_UNBINDABLE, ""))

		// Bind-mounting an MS_UNBINDABLE mount must fail with EINVAL.
		assert.ErrorIs(t, unix.Mount(unbindE, unbindDst, "", unix.MS_BIND, ""), unix.EINVAL)

		// Mount erofs-lz4 at sharedA/sub and verify propagation to peers & slave only.
		losetup := env.LookPath(t, "losetup")
		attach := func(path string) string {
			dev := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", path))
			t.Cleanup(func() { _ = exec.Command(losetup, "--detach", dev).Run() })
			return dev
		}
		primary := attach(img.Bootstrap)
		var opts []string
		for _, d := range devices {
			opts = append(opts, "device="+attach(d))
		}
		subA := filepath.Join(sharedA, "sub")
		require.NoError(t, unix.Mount(primary, subA, "erofs", unix.MS_RDONLY, strings.Join(opts, ",")))
		t.Cleanup(func() { mount.Unmount(subA) })

		for _, propagated := range []string{sharedA, sharedB, slaveC} {
			got, err := os.ReadFile(filepath.Join(propagated, "sub", "data.bin"))
			require.NoError(t, err, "expected erofs submount to propagate to %s", propagated)
			assert.Equal(t, payload, got)
		}
		// Private and unbindable clones must NOT see the submount.
		for _, isolated := range []string{privD, unbindE} {
			_, err := os.Stat(filepath.Join(isolated, "sub", "data.bin"))
			assert.ErrorIs(t, err, os.ErrNotExist, "mount leaked into isolated target %s", isolated)
		}
	})

	t.Run("UserNamespaceUIDGIDAndACL", func(t *testing.T) {
		t.Parallel()
		// generic/317, 318: UID/GID mapping and POSIX ACL enforcement inside CLONE_NEWUSER.
		// Stage the helper binary copy and EROFS mountpoint under /tmp (01777) so
		// host uid 1000 inside the userns can traverse all ancestors even when
		// $TMPDIR or the Go test build directory is under a 0700/0750 directory.
		pubDir, err := os.MkdirTemp("/tmp", "nydus-userns-erofs-*")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(pubDir) })
		require.NoError(t, os.Chmod(pubDir, 0o755))

		helperBin := copyTestBinaryForUserns(t, pubDir)
		mnt := filepath.Join(pubDir, "mnt")
		mountEROFSAt(t, mnt, img.Bootstrap, devices)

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
			t.Skipf("CLONE_NEWUSER unavailable: %v (%s)", err, string(out))
		}
		assert.NoError(t, err, "userns helper output:\n%s", string(out))
	})

	t.Run("UncompressedLogicalSectorDirectIO", func(t *testing.T) {
		t.Parallel()
		// generic/704: 512-byte logical-sector O_DIRECT reads on uncompressed erofs-none.
		noneLayout := fixture.MustLayout(t, "erofs-none")
		mount.MustHaveEROFS(t, noneLayout)

		noneDir := filepath.Join(env.WorkDir(t), "erofs_none")
		noneSrc := filepath.Join(noneDir, "src")
		require.NoError(t, os.MkdirAll(noneSrc, 0o755))
		sectorData := make([]byte, 16384)
		for i := range sectorData {
			sectorData[i] = byte((i*31 + i/512) & 0xff)
		}
		require.NoError(t, os.WriteFile(filepath.Join(noneSrc, "sectors.bin"), sectorData, 0o644))
		noneImg := fixture.BuildImage(t, noneDir, noneSrc, noneLayout)
		noneDevs := mount.DeviceFiles(t, noneImg.Bootstrap, noneImg.BlobDir, "")
		losetup := env.LookPath(t, "losetup")
		primary := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", noneImg.Bootstrap))
		t.Cleanup(func() { _ = exec.Command(losetup, "--detach", primary).Run() })

		// Confirm logical sector size via BLKSSZGET (0x1268).
		const blkSszGet = 0x1268
		lfd, err := unix.Open(primary, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		var sectorSize int32
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(lfd), blkSszGet, uintptr(unsafe.Pointer(&sectorSize)))
		_ = unix.Close(lfd)
		require.Equal(t, unix.Errno(0), errno)
		assert.EqualValues(t, 512, sectorSize)

		var opts []string
		for _, d := range noneDevs {
			dev := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", d))
			t.Cleanup(func() { _ = exec.Command(losetup, "--detach", dev).Run() })
			opts = append(opts, "device="+dev)
		}
		noneMnt := filepath.Join(noneDir, "mnt")
		require.NoError(t, os.MkdirAll(noneMnt, 0o755))
		require.NoError(t, unix.Mount(primary, noneMnt, "erofs", unix.MS_RDONLY, strings.Join(opts, ",")))
		t.Cleanup(func() { mount.Unmount(noneMnt) })

		fd, err := unix.Open(filepath.Join(noneMnt, "sectors.bin"), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(fd) }()

		aligned, err := unix.Mmap(-1, 0, 8192, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		require.NoError(t, err)
		defer func() { _ = unix.Munmap(aligned) }()

		for _, tc := range []struct {
			off int64
			sz  int
		}{
			{0, 512},
			{512, 512},
			{512, 4096},
			{4096, 4096},
		} {
			n, rerr := unix.Pread(fd, aligned[:tc.sz], tc.off)
			if assert.NoError(t, rerr, "O_DIRECT pread off=%d sz=%d", tc.off, tc.sz) {
				assert.Equal(t, tc.sz, n)
				assert.True(t, bytes.Equal(sectorData[tc.off:tc.off+int64(tc.sz)], aligned[:n]))
			}
		}
		// Unaligned offset (13) must be rejected with EINVAL.
		_, uerr := unix.Pread(fd, aligned[:512], 13)
		assert.ErrorIs(t, uerr, unix.EINVAL)
	})

	t.Run("PreEpochTimestamps", func(t *testing.T) {
		t.Parallel()
		// generic/258, 402, 634: signed 64-bit pre-epoch mtime preservation on EROFS.
		mnt, _ := mountWithFlags(t, 0)
		for _, tc := range []struct {
			name string
			sec  int64
			nsec int64
		}{
			{"mtime_pre_epoch_1901", -2_147_483_640, 0},
			{"mtime_pre_epoch_1960", -315_619_200, 500_000_000},
			{"mtime_pre_epoch_1969", -1, 0},
		} {
			var st unix.Stat_t
			require.NoError(t, unix.Lstat(filepath.Join(mnt, tc.name), &st))
			assert.Equal(t, tc.sec, st.Mtim.Sec, "%s mtime sec", tc.name)
			assert.Equal(t, tc.nsec, st.Mtim.Nsec, "%s mtime nsec", tc.name)
		}
	})
}

// TestUsernsEROFSChildHelper is invoked as a subprocess inside CLONE_NEWUSER
// by TestMountOptionsAndExec/UserNamespaceUIDGIDAndACL.
func TestUsernsEROFSChildHelper(t *testing.T) {
	mnt := os.Getenv("NYDUS_USERNS_MNT")
	if mnt == "" {
		t.Skip("helper invoked only by TestMountOptionsAndExec/UserNamespaceUIDGIDAndACL")
	}

	// Host uid 1000 is mapped to container uid 0 -> stat reports uid=0, gid=0 and read succeeds.
	var st1 unix.Stat_t
	require.NoError(t, unix.Stat(filepath.Join(mnt, "uid1000.txt"), &st1))
	assert.EqualValues(t, 0, st1.Uid)
	assert.EqualValues(t, 0, st1.Gid)
	got, err := os.ReadFile(filepath.Join(mnt, "uid1000.txt"))
	require.NoError(t, err)
	assert.Equal(t, "mapped-uid-1000", string(got))

	// Host uid 2000 is unmapped -> stat reports overflowuid (65534) and read is denied.
	var st2 unix.Stat_t
	require.NoError(t, unix.Stat(filepath.Join(mnt, "uid2000.txt"), &st2))
	assert.EqualValues(t, 65534, st2.Uid)
	_, err = os.ReadFile(filepath.Join(mnt, "uid2000.txt"))
	assert.ErrorIs(t, err, os.ErrPermission)

	// Host uid 1000 has named-user ACL read on root-owned file -> readable inside userns.
	aclGot, err := os.ReadFile(filepath.Join(mnt, "acl_uid1000.txt"))
	require.NoError(t, err)
	assert.Equal(t, "acl-for-1000", string(aclGot))
	_ = fmt.Sprintf("userns verified uid=%d", os.Getuid())
}

func encodePOSIXACL(entries []struct {
	tag  uint16
	perm uint16
	id   uint32
}) []byte {
	buf := make([]byte, 4+8*len(entries))
	binary.LittleEndian.PutUint32(buf[0:4], 2) // POSIX_ACL_XATTR_VERSION
	for i, e := range entries {
		off := 4 + 8*i
		binary.LittleEndian.PutUint16(buf[off:off+2], e.tag)
		binary.LittleEndian.PutUint16(buf[off+2:off+4], e.perm)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], e.id)
	}
	return buf
}

func copyTestBinaryForUserns(t *testing.T, dir string) string {
	t.Helper()
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		exe = os.Args[0]
	}
	data, err := os.ReadFile(exe)
	require.NoError(t, err)
	dst := filepath.Join(dir, "kernel.test")
	require.NoError(t, os.WriteFile(dst, data, 0o755))
	return dst
}

func mountEROFSAt(t *testing.T, mnt, bootstrap string, devices []string) {
	t.Helper()
	losetup := env.LookPath(t, "losetup")
	attach := func(path string) string {
		dev := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", path))
		t.Cleanup(func() { _ = exec.Command(losetup, "--detach", dev).Run() })
		return dev
	}
	primary := attach(bootstrap)
	var opts []string
	for _, d := range devices {
		opts = append(opts, "device="+attach(d))
	}
	require.NoError(t, os.MkdirAll(mnt, 0o755))
	t.Cleanup(func() { mount.Unmount(mnt) })
	require.NoError(t, unix.Mount(primary, mnt, "erofs", unix.MS_RDONLY, strings.Join(opts, ",")))
}

// TestHugeSparseEROFS verifies fstests generic/466, 525, 694 on native
// huge-erofs-lz4 (>4GiB sparse files): accurate 64-bit st_size, no 32-bit
// overflow in st_blocks, and boundary reads past 4GiB on kernel EROFS.
func TestHugeSparseEROFS(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	img := fixture.Get(t, fixture.HugePrefix+"erofs-lz4")
	mnt := mountEROFS(t, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))

	for _, tc := range []struct {
		rel  string
		size int64
	}{
		{"huge/4g_minus_1", 4<<30 - 1},
		{"huge/4g", 4 << 30},
		{"huge/4g_plus_4097", 4<<30 + 4097},
	} {
		t.Run(filepath.Base(tc.rel), func(t *testing.T) {
			t.Parallel()
			srcPath := filepath.Join(img.Source, tc.rel)
			mntPath := filepath.Join(mnt, tc.rel)

			var st unix.Stat_t
			require.NoError(t, unix.Stat(mntPath, &st))
			assert.Equal(t, tc.size, st.Size)
			// generic/694: st_blocks must be non-negative and sensible (no 32-bit wrap).
			assert.Positive(t, st.Blocks)

			// Verify head, 4GiB boundary, and tail bytes against source.
			sf, err := os.Open(srcPath)
			require.NoError(t, err)
			defer func() { _ = sf.Close() }()
			mf, err := os.Open(mntPath)
			require.NoError(t, err)
			defer func() { _ = mf.Close() }()

			offsets := []int64{0, 2<<20 - 16, tc.size - 32}
			if tc.size > 4<<30 {
				offsets = append(offsets, 4<<30-16, 4<<30)
			}
			for _, off := range offsets {
				if off < 0 {
					continue
				}
				n := int(min(int64(4096), tc.size-off))
				want, got := make([]byte, n), make([]byte, n)
				_, err := sf.ReadAt(want, off)
				if !errors.Is(err, os.ErrClosed) {
					assert.NoError(t, err)
				}
				_, err = mf.ReadAt(got, off)
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(want, got), "%s mismatch at offset %d", tc.rel, off)
			}
		})
	}
}
