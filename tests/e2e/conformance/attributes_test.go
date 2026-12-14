package conformance

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/proc"
)

func testAttributes(t *testing.T, m *mounted) {
	t.Run("Metadata", func(t *testing.T) {
		t.Parallel()
		metadata(t, m)
	})

	t.Run("InodeIdentity", func(t *testing.T) {
		t.Parallel()
		inodeIdentity(t, m)
	})

	t.Run("Permissions", func(t *testing.T) {
		t.Parallel()
		permissions(t, m)
	})

	t.Run("Statfs", func(t *testing.T) {
		t.Parallel()
		statfs(t, m)
	})

	t.Run("Locks", func(t *testing.T) {
		t.Parallel()
		locks(t, m)
	})

	t.Run("ProcessView", func(t *testing.T) {
		t.Parallel()
		processView(t, m)
	})
}

func metadata(t *testing.T, m *mounted) {
	t.Run("RootMode", func(t *testing.T) {
		t.Parallel()
		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Root, &st)) {
			t.FailNow()
		}
		if !assert.EqualValues(t, unix.S_IFDIR, st.Mode&unix.S_IFMT) {
			t.FailNow()
		}

		want := uint32(0o755)
		if m.isKernelEROFS() {
			var src unix.Stat_t
			if !assert.NoError(t, unix.Stat(m.Image.Source, &src)) {
				t.FailNow()
			}

			want = src.Mode & 0o7777
		}

		assert.Equal(t, want, st.Mode&0o7777)
	})

	t.Run("RootMtimeIsDropped", func(t *testing.T) {
		t.Parallel()
		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Root, &st)) {
			t.FailNow()
		}
		if !assert.Zero(t, st.Mtim.Sec) {
			t.FailNow()
		}

		assert.Zero(t, st.Mtim.Nsec)
	})

	t.Run("DeviceNumbers", func(t *testing.T) {
		t.Parallel()
		for rel, want := range map[string][2]uint32{"special/chardev": {1, 3}, "special/blkdev": {1, 0}} {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Lstat(m.Path(rel), &st)) {
				t.FailNow()
			}
			if !assert.Equal(t, want[0], unix.Major(st.Rdev)) {
				t.FailNow()
			}

			assert.Equal(t, want[1], unix.Minor(st.Rdev))
		}
	})

	t.Run("WideOwners", func(t *testing.T) {
		t.Parallel()
		for rel, want := range map[string][2]uint32{
			"special/large_uid_gid": {70000, 70001},
			"special/uid_65535":     {65535, 65535},
			"special/uid_65536":     {65536, 65536},
		} {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Lstat(m.Path(rel), &st)) {
				t.FailNow()
			}
			if !assert.Equal(t, want[0], st.Uid) {
				t.FailNow()
			}

			assert.Equal(t, want[1], st.Gid)
		}
	})

	t.Run("DirectoryLinkCount", func(t *testing.T) {
		t.Parallel()
		for _, rel := range []string{".", "dirs", "dirs/a", "dirs/empty_dir", "symlinks", "wide/short"} {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(m.Path(rel), &st)) {
				t.FailNow()
			}

			subdirs := 0

			for _, e := range fstest.ReadDirents(t, m.Path(rel), 32<<10) {
				if e.Type == unix.DT_DIR && e.Name != "." && e.Name != ".." {
					subdirs++
				}
			}

			assert.EqualValues(t, subdirs+2, st.Nlink)
		}
	})

	t.Run("BlocksAccountForData", func(t *testing.T) {
		t.Parallel()
		var empty, big unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Path("files/empty"), &empty)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Stat(m.Path("files/large_256k"), &big)) {
			t.FailNow()
		}
		if !assert.Zero(t, empty.Blocks) {
			t.FailNow()
		}
		if !assert.GreaterOrEqual(t, big.Blocks*512, big.Size/2) {
			t.FailNow()
		}
		if !assert.LessOrEqual(t, big.Blocks*512, (big.Size+4095)/4096*4096) {
			t.FailNow()
		}

		if comp := m.Image.Layout.Compressor(); comp == "erofs-lz4" || comp == "erofs-zstd" {
			var sp unix.Stat_t
			if assert.NoError(t, unix.Stat(m.Path("files/sparse_hole"), &sp)) {
				// Compressed regular files report on-disk compressed blocks on
				// both kernel EROFS and FUSE, strictly smaller than logical size.
				assert.Less(t, sp.Blocks*512, sp.Size)
			}
		}

		assert.Positive(t, big.Blksize)
	})

	t.Run("StatxAttributesMask", func(t *testing.T) {
		t.Parallel()
		var stx unix.Statx_t
		if !assert.NoError(t, unix.Statx(unix.AT_FDCWD, m.Path("files/small_100b"), 0, unix.STATX_ALL, &stx)) {
			t.FailNow()
		}

		assert.Zero(t, stx.Attributes&^stx.Attributes_mask)
	})

	t.Run("FstatHardlinkCount", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, m.Path("hardlinks/original"))
		var st unix.Stat_t
		if !assert.NoError(t, unix.Fstat(fd, &st)) {
			t.FailNow()
		}

		assert.EqualValues(t, 4, st.Nlink)
	})
}

func inodeIdentity(t *testing.T, m *mounted) {
	t.Run("HardlinksShareInode", func(t *testing.T) {
		t.Parallel()
		group := []string{"hardlinks/original", "hardlinks/link1", "hardlinks/link2", "hardlinks/subdir/link3"}
		var first unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Path(group[0]), &first)) {
			t.FailNow()
		}
		if !assert.EqualValues(t, len(group), first.Nlink) {
			t.FailNow()
		}

		for _, rel := range group[1:] {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(m.Path(rel), &st)) {
				t.FailNow()
			}
			if !assert.Equal(t, first.Ino, st.Ino) {
				t.FailNow()
			}

			assert.Equal(t, first.Nlink, st.Nlink)
		}

		var many unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Path("inode/many_links"), &many)) {
			t.FailNow()
		}

		var src unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.src("inode/many_links"), &src)) {
			t.FailNow()
		}
		if !assert.Greater(t, src.Nlink, uint64(255)) {
			t.FailNow()
		}

		assert.Equal(t, src.Nlink, many.Nlink)
	})

	t.Run("DistinctFilesHaveDistinctInodes", func(t *testing.T) {
		t.Parallel()
		var a, b unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Path("hardlinks/same_content_a"), &a)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Stat(m.Path("hardlinks/same_content_b"), &b)) {
			t.FailNow()
		}
		if !assert.NotEqual(t, a.Ino, b.Ino) {
			t.FailNow()
		}

		assert.EqualValues(t, 1, a.Nlink)
	})

	t.Run("InodesUniqueAndOneDevice", func(t *testing.T) {
		t.Parallel()
		var root unix.Stat_t
		if !assert.NoError(t, unix.Stat(m.Root, &root)) {
			t.FailNow()
		}

		seen := map[uint64]string{}

		assert.NoError(t, filepath.WalkDir(m.Root, func(path string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			var st unix.Stat_t
			if err := unix.Lstat(path, &st); err != nil {
				return err
			}
			if !assert.Equal(t, root.Dev, st.Dev) {
				t.FailNow()
			}
			if st.Nlink > 1 && st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return nil
			}

			_, dup := seen[st.Ino]
			if !assert.False(t, dup) {
				t.FailNow()
			}

			seen[st.Ino] = path

			return nil
		}))
	})
}

func permissions(t *testing.T, m *mounted) {
	t.Run("ModesSurvive", func(t *testing.T) {
		t.Parallel()
		for rel, want := range map[string]uint32{
			"perms/rwx":       0o777,
			"perms/no_perm":   0,
			"perms/setuid":    0o4755,
			"perms/setgid":    0o2755,
			"perms/sticky":    0o1755,
			"perms/suid_sgid": 0o6755,
			"dirs/sticky_dir": 0o1777,
		} {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(m.Path(rel), &st)) {
				t.FailNow()
			}

			assert.Equal(t, want, st.Mode&0o7777)
		}
	})

	asUser := func(t *testing.T, fn func() error) error {
		t.Helper()
		return proc.RunAsFSID(t, unprivilegedUID, unprivilegedUID, fn)
	}

	openAs := func(t *testing.T, path string) error {
		return asUser(t, func() error { return openErr(path, unix.O_RDONLY, 0) })
	}

	readdirAs := func(t *testing.T, path string) error {
		return asUser(t, func() error {
			fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}

			defer func() { _ = unix.Close(fd) }()
			_, err = unix.Getdents(fd, make([]byte, 4096))

			return err
		})
	}

	for _, tc := range []struct {
		name, rel string
		want      error
	}{
		{"WorldReadableOpens", "perms/other_owner_r", nil},
		{"ReadOnlyFileOpens", "perms/r_only", nil},
		{"OwnerOnlyDenied", "perms/other_owner_none", unix.EACCES},
		{"ModeZeroDenied", "perms/no_perm", unix.EACCES},
		{"TraverseWithoutList", "perms/x_only_dir/hidden", nil},
		{"ListWithoutTraverse", "perms/r_only_dir/listed", unix.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := openAs(t, m.Path(tc.rel))

			if tc.want == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.want)
			}
		})
	}

	t.Run("ListingNeedsRead", func(t *testing.T) {
		t.Parallel()
		if !assert.ErrorIs(t, readdirAs(t, m.Path("perms/x_only_dir")), unix.EACCES) {
			t.FailNow()
		}

		assert.NoError(t, readdirAs(t, m.Path("perms/r_only_dir")))
	})

	t.Run("AccessMatchesOpen", func(t *testing.T) {
		t.Parallel()
		env.MustHaveKernel(t, 5, 8, "faccessat2 AT_EACCESS; the userspace fallback checks euid rather than fsuid")

		access := func(rel string, mode uint32) error {
			return asUser(t, func() error {
				return unix.Faccessat(unix.AT_FDCWD, m.Path(rel), mode, unix.AT_EACCESS)
			})
		}

		if !assert.NoError(t, access("perms/other_owner_r", unix.R_OK)) {
			t.FailNow()
		}
		if !assert.ErrorIs(t, access("perms/other_owner_none", unix.R_OK), unix.EACCES) {
			t.FailNow()
		}
		if !assert.ErrorIs(t, access("perms/r_only", unix.X_OK), unix.EACCES) {
			t.FailNow()
		}

		assert.NoError(t, access("perms/r_x", unix.X_OK))
	})

	t.Run("ACLEnforcement", func(t *testing.T) {
		t.Parallel()
		filePath := m.Path("security/acl_enforce_file")
		assert.NoError(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			data, err := os.ReadFile(filePath)
			if err != nil {
				return err
			}

			assert.Equal(t, "acl-secret", string(data))

			return nil
		}))

		for _, uid := range []int{10002, 10003} {
			assert.ErrorIs(t, proc.RunAsFSID(t, uid, uid, func() error {
				return openErr(filePath, unix.O_RDONLY, 0)
			}), unix.EACCES)
		}

		childPath := m.Path("security/acl_dir_noexec/child")
		assert.ErrorIs(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			return openErr(childPath, unix.O_RDONLY, 0)
		}), unix.EACCES)
		assert.NoError(t, proc.RunAsFSID(t, 10002, 10002, func() error {
			return openErr(childPath, unix.O_RDONLY, 0)
		}))
		assert.NoError(t, openErr(childPath, unix.O_RDONLY, 0))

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
		assert.GreaterOrEqual(t, len(aclVal), 4+64*8)
	})

	t.Run("DACCapabilities", func(t *testing.T) {
		t.Parallel()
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

		withCaps(true, true, func() {
			assert.ErrorIs(t, openErr(noPermFile, unix.O_RDONLY, 0), unix.EACCES)
			assert.ErrorIs(t, openErr(noExecChild, unix.O_RDONLY, 0), unix.EACCES)
		})
		withCaps(true, false, func() {
			assert.NoError(t, openErr(noPermFile, unix.O_RDONLY, 0))
			assert.NoError(t, openErr(noExecChild, unix.O_RDONLY, 0))
		})
		withCaps(false, true, func() {
			assert.NoError(t, openErr(noPermFile, unix.O_RDONLY, 0))
			assert.NoError(t, openErr(noExecChild, unix.O_RDONLY, 0))
		})
	})

	t.Run("ProtectedSymlinks", func(t *testing.T) {
		t.Parallel()
		protBytes, err := os.ReadFile("/proc/sys/fs/protected_symlinks")
		if err != nil || strings.TrimSpace(string(protBytes)) != "1" {
			return
		}

		symPath := m.Path("security/sticky_sym_dir/sym_by_10001")
		assert.ErrorIs(t, proc.RunAsFSID(t, 10002, 10002, func() error {
			return openErr(symPath, unix.O_RDONLY, 0)
		}), unix.EACCES)
		assert.NoError(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			data, rerr := os.ReadFile(symPath)
			if rerr != nil {
				return rerr
			}

			assert.Equal(t, "protected-target", string(data))

			return nil
		}))
	})

	t.Run("CharDeviceNode", func(t *testing.T) {
		t.Parallel()
		var sfs unix.Statfs_t
		if !assert.NoError(t, unix.Statfs(m.Root, &sfs)) {
			t.FailNow()
		}

		fd, err := unix.Open(m.Path("inode/chr_orig"), unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if sfs.Flags&unix.ST_NODEV != 0 {
			assert.ErrorIs(t, err, unix.EACCES)
			if err == nil {
				_ = unix.Close(fd)
			}

			return
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		n, werr := unix.Write(fd, []byte("discarded"))
		assert.NoError(t, werr)
		assert.Equal(t, 9, n)
		assert.NoError(t, unix.Close(fd))
	})
}

func statfs(t *testing.T, m *mounted) {
	var st unix.Statfs_t
	if !assert.NoError(t, unix.Statfs(m.Root, &st)) {
		t.FailNow()
	}

	if m.isKernelEROFS() {
		assert.EqualValues(t, unix.EROFS_SUPER_MAGIC_V1, st.Type)
	} else {
		assert.EqualValues(t, unix.FUSE_SUPER_MAGIC, st.Type)
	}

	if !assert.Positive(t, st.Bsize) {
		t.FailNow()
	}
	if !assert.EqualValues(t, 255, st.Namelen) {
		t.FailNow()
	}
	if !assert.Zero(t, st.Bavail) {
		t.FailNow()
	}
	if !assert.Zero(t, st.Bfree) {
		t.FailNow()
	}
	if !assert.NotZero(t, st.Flags&unix.ST_RDONLY) {
		t.FailNow()
	}

	var sub unix.Statfs_t
	if !assert.NoError(t, unix.Statfs(m.Path("dirs/a/b/c"), &sub)) {
		t.FailNow()
	}
	if !assert.Equal(t, st.Type, sub.Type) {
		t.FailNow()
	}

	assert.Equal(t, st.Fsid, sub.Fsid)
}

func locks(t *testing.T, m *mounted) {
	path := m.Path("files/small_100b")

	t.Run("Flock", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, path)
		if !assert.NoError(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Flock(fd, unix.LOCK_UN)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)) {
			t.FailNow()
		}

		assert.NoError(t, unix.Flock(fd, unix.LOCK_UN))
	})

	t.Run("PosixReadLock", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, path)
		lk := unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET}
		if !assert.NoError(t, unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &lk)) {
			t.FailNow()
		}

		probe := unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET}
		if !assert.NoError(t, unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &probe)) {
			t.FailNow()
		}
		if !assert.EqualValues(t, unix.F_UNLCK, probe.Type) {
			t.FailNow()
		}

		wlk := unix.Flock_t{Type: unix.F_WRLCK, Whence: unix.SEEK_SET}
		assert.ErrorIs(t, unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &wlk), unix.EBADF)
	})

	t.Run("OFDReadLock", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, path)
		lk := unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET}
		if !assert.NoError(t, unix.FcntlFlock(uintptr(fd), unix.F_OFD_SETLK, &lk)) {
			t.FailNow()
		}

		probe := unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET}
		if !assert.NoError(t, unix.FcntlFlock(uintptr(fd), unix.F_OFD_GETLK, &probe)) {
			t.FailNow()
		}

		assert.EqualValues(t, unix.F_UNLCK, probe.Type)
	})

	t.Run("Fsync", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, path)
		err := unix.Fsync(fd)
		if m.isKernelEROFS() && errors.Is(err, unix.EINVAL) {
			return
		}

		assert.NoError(t, err)
		assert.NoError(t, unix.Fdatasync(fd))
	})

	t.Run("FlockProcLocks", func(t *testing.T) {
		t.Parallel()
		lockPath := m.Path("files/tiny_2b")
		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(lockPath, &st)) {
			t.FailNow()
		}

		fd := openRO(t, lockPath)
		if !assert.NoError(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)) {
			t.FailNow()
		}

		defer func() { assert.NoError(t, unix.Flock(fd, unix.LOCK_UN)) }()

		locks, err := os.ReadFile("/proc/locks")
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		pidToken := fmt.Sprintf(" %d ", os.Getpid())
		inoToken := fmt.Sprintf(":%d ", st.Ino)
		found := false

		for line := range strings.SplitSeq(string(locks), "\n") {
			if strings.Contains(line, "FLOCK") && strings.Contains(line, pidToken) && strings.Contains(line, inoToken) {
				found = true
				break
			}
		}

		assert.True(t, found)
	})

	t.Run("ReadLease", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, m.Path("files/ten_blocks"))
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
			assert.Contains(t, []error{unix.EAGAIN, unix.EINVAL, unix.EOPNOTSUPP}, err)
			return
		}

		lease, err := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0)
		assert.NoError(t, err)
		assert.Equal(t, unix.F_RDLCK, lease)

		_, err = unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK)
		assert.NoError(t, err)
	})
}

func processView(t *testing.T, m *mounted) {
	root, err := filepath.EvalSymlinks(m.Root)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	t.Run("Getcwd", func(t *testing.T) {
		t.Parallel()
		cmd := exec.Command("sh", "-c", "pwd -P && cd .. && pwd -P")
		cmd.Dir = m.Path("dirs/a/b/c")
		out, err := cmd.CombinedOutput()
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		want := root + "/dirs/a/b/c\n" + root + "/dirs/a/b\n"
		assert.Equal(t, want, string(out))
	})

	t.Run("ProcFdNamesTheFile", func(t *testing.T) {
		t.Parallel()
		for _, rel := range []string{"files/small_100b", "dirs/a/b/c/d/e/f/deep_file", "hardlinks/link2"} {
			fd := openRO(t, m.Path(rel))
			target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			assert.Equal(t, root+"/"+rel, target)
		}
	})

	t.Run("FileHandle", func(t *testing.T) {
		t.Parallel()
		path := m.Path("files/small_100b")

		handle, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
		if !m.isKernelEROFS() && err != nil {
			assert.Contains(t, []error{unix.EOPNOTSUPP, unix.EPERM, unix.EINVAL}, err)
			return
		}

		if !assert.NoError(t, err) {
			t.FailNow()
		}

		mountFd := openDir(t, m.Root)
		fd, err := unix.OpenByHandleAt(mountFd, handle, unix.O_RDONLY|unix.O_CLOEXEC)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()
		var viaHandle, viaPath unix.Stat_t
		if !assert.NoError(t, unix.Fstat(fd, &viaHandle)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Stat(path, &viaPath)) {
			t.FailNow()
		}

		assert.Equal(t, viaPath.Ino, viaHandle.Ino)
	})
}
