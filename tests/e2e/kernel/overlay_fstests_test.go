package kernel

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/proc"
)

// TestFstestsReadOnlyLower ports the observable operations of selected stock
// fstests cases. Only fixture setup is moved before building the read-only
// lower; writes and assertions still run through a real OverlayFS mount.
func TestFstestsReadOnlyLower(t *testing.T) {
	t.Parallel()
	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)
			t.Run("overlay002", func(t *testing.T) { fstestsPwriteFsync(t, lower) })
			t.Run("overlay003", func(t *testing.T) { fstestsWhiteoutAliases(t, lower) })
			t.Run("overlay004", func(t *testing.T) { fstestsModeOnlyCopyUp(t, lower) })
			t.Run("overlay006", func(t *testing.T) { fstestsRenameIntoUpper(t, lower) })
			t.Run("overlay008", func(t *testing.T) { fstestsRecreateOverWhiteout(t, lower) })
			t.Run("overlay014", func(t *testing.T) { fstestsOpaqueCopyUp(t, lower) })
			t.Run("overlay015", func(t *testing.T) { fstestsSGIDOverWhiteout(t, lower) })
			t.Run("overlay023", func(t *testing.T) { fstestsWorkdirACL(t, lower) })
			t.Run("overlay024", func(t *testing.T) { fstestsWorkdirCleanup(t, lower) })
		})
	}
}

func fstestsPwriteFsync(t *testing.T, lower overlayLower) {
	t.Helper()
	const name = "foobar"
	_, root := lower.build(t, "fstests-002", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, name), nil, 0o644))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	file, err := os.OpenFile(filepath.Join(ov.merged, name), os.O_RDWR, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	want := bytes.Repeat([]byte{0xcd}, 64<<10)
	n, err := file.WriteAt(want, 0)
	require.NoError(t, err)
	require.Equal(t, len(want), n)
	require.NoError(t, file.Sync())
	require.NoError(t, file.Close())
	ov.remount(t)
	got, err := os.ReadFile(filepath.Join(ov.merged, name))
	require.NoError(t, err)
	require.Equal(t, want, got)
	got, err = os.ReadFile(filepath.Join(root, name))
	require.NoError(t, err)
	require.Empty(t, got)
}

func fstestsRenameIntoUpper(t *testing.T, lower overlayLower) {
	t.Helper()
	const name = "lowertestfile"
	_, root := lower.build(t, "fstests-006", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, name), []byte("lower"), 0o644))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	const dir = "uppertestdir"
	require.NoError(t, os.Mkdir(filepath.Join(ov.upper, dir), 0o755))
	ov.remount(t)
	old := filepath.Join(ov.merged, name)
	dst := filepath.Join(ov.merged, dir, name)
	require.NoError(t, os.Rename(old, dst))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, "lower", string(got))
	require.NoError(t, os.Remove(dst))
	ov.remount(t)
	for _, dir := range []string{filepath.Join(ov.merged, dir), filepath.Join(ov.upper, dir)} {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Empty(t, entries)
	}
	_, err = os.Lstat(old)
	require.ErrorIs(t, err, fs.ErrNotExist)
	var st unix.Stat_t
	require.NoError(t, unix.Lstat(filepath.Join(ov.upper, name), &st))
	require.Equal(t, uint32(unix.S_IFCHR), st.Mode&unix.S_IFMT)
	require.Zero(t, st.Rdev)
}

func fstestsRecreateOverWhiteout(t *testing.T, lower overlayLower) {
	t.Helper()
	const uid, gid = 1000, 1000
	const name = "testfile"
	_, root := lower.build(t, "fstests-008", func(src string) {
		path := filepath.Join(src, name)
		require.NoError(t, os.WriteFile(path, nil, 0o644))
		require.NoError(t, os.Chown(path, uid, gid))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	path := filepath.Join(ov.merged, name)
	// The test user owns the writable overlay root, not the immutable lower.
	require.NoError(t, os.Chown(ov.merged, uid, gid))
	for _, isDir := range []bool{false, true} {
		require.NoError(t, os.Remove(path))
		_, err := os.Lstat(path)
		require.ErrorIs(t, err, fs.ErrNotExist)
		require.NoError(t, proc.RunAsFSID(t, uid, gid, func() error {
			if isDir {
				return os.Mkdir(path, 0o755)
			}
			return os.WriteFile(path, []byte("new"), 0o644)
		}))
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path, &st))
		require.EqualValues(t, uid, st.Uid)
		require.EqualValues(t, gid, st.Gid)
		mode := uint32(unix.S_IFREG)
		if isDir {
			mode = unix.S_IFDIR
		}
		require.Equal(t, mode, st.Mode&unix.S_IFMT)
	}
}

func fstestsSGIDOverWhiteout(t *testing.T, lower overlayLower) {
	t.Helper()
	const gid = 1000
	_, root := lower.build(t, "fstests-015", func(src string) {
		dir := filepath.Join(src, "dir")
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.Chown(dir, 0, gid))
		require.NoError(t, unix.Chmod(dir, 0o2775))
		for _, name := range []string{"testdir", "testfile", "hardlink"} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
		}
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	path := func(name string) string { return filepath.Join(ov.merged, "dir", name) }
	require.NoError(t, os.Mkdir(path("newdir"), 0o755))
	require.NoError(t, os.WriteFile(path("newfile"), nil, 0o644))
	for _, name := range []string{"testdir", "testfile", "hardlink"} {
		require.NoError(t, os.Remove(path(name)))
	}
	require.NoError(t, os.Mkdir(path("testdir"), 0o755))
	require.NoError(t, os.WriteFile(path("testfile"), nil, 0o644))
	require.NoError(t, os.Link(path("testfile"), path("hardlink")))
	ov.remount(t)
	var stats = make(map[string]unix.Stat_t)
	for _, name := range []string{"newdir", "newfile", "testdir", "testfile", "hardlink"} {
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path(name), &st))
		require.EqualValues(t, gid, st.Gid, name)
		if name == "newdir" || name == "testdir" {
			require.Equal(t, uint32(unix.S_IFDIR|unix.S_ISGID), st.Mode&(unix.S_IFMT|unix.S_ISGID), name)
		} else {
			require.Equal(t, uint32(unix.S_IFREG), st.Mode&(unix.S_IFMT|unix.S_ISGID), name)
		}
		stats[name] = st
	}
	require.Equal(t, stats["testfile"].Ino, stats["hardlink"].Ino)
}

func fstestsOpaqueCopyUp(t *testing.T, lower overlayLower) {
	t.Helper()
	_, bottom := lower.build(t, "fstests-014-bottom", func(src string) {
		require.NoError(t, os.MkdirAll(filepath.Join(src, "testdir", "hidden"), 0o755))
	})
	_, top := lower.build(t, "fstests-014-top", func(src string) {
		dir := filepath.Join(src, "testdir")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "visibledir"), 0o755))
		require.NoError(t, unix.Lsetxattr(dir, "trusted.overlay.opaque", []byte("y"), 0))
	})
	ov := mountOverlayWith(t, []string{top, bottom}, "ext4", "index=off")
	dir := filepath.Join(ov.merged, "testdir")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "visiblefile"), nil, 0o644))
	ov.remount(t)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, "visibledir", entries[0].Name())
	require.Equal(t, "visiblefile", entries[1].Name())
	_, err = unix.Lgetxattr(filepath.Join(ov.upper, "testdir"), "trusted.overlay.opaque", nil)
	require.ErrorIs(t, err, unix.ENODATA)
}

func fstestsWorkdirACL(t *testing.T, lower overlayLower) {
	t.Helper()
	_, root := lower.build(t, "fstests-023", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "lower"), nil, 0o644))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	mount.Unmount(ov.merged)
	acl := fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: 7, ID: fstest.ACLUndefined},
	})
	require.NoError(t, unix.Lsetxattr(ov.work, "system.posix_acl_default", acl, 0))
	ov.remount(t)
	work := filepath.Join(ov.work, "work")
	st, err := os.Stat(work)
	require.NoError(t, err)
	require.True(t, st.IsDir())
	require.Zero(t, st.Mode().Perm())
	for _, attr := range []string{"system.posix_acl_default", "system.posix_acl_access"} {
		_, err := unix.Lgetxattr(work, attr, nil)
		require.ErrorIs(t, err, unix.ENODATA, attr)
	}
}

func fstestsWorkdirCleanup(t *testing.T, lower overlayLower) {
	t.Helper()
	_, root := lower.build(t, "fstests-024", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "lower"), nil, 0o644))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	mount.Unmount(ov.merged)
	stale := filepath.Join(ov.work, "work", "foo")
	require.NoError(t, os.Mkdir(stale, 0o700))
	ov.remount(t)
	require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "bar"), []byte("write"), 0o644))
	_, err := os.Lstat(stale)
	require.ErrorIs(t, err, fs.ErrNotExist)
	got, err := os.ReadFile(filepath.Join(ov.upper, "bar"))
	require.NoError(t, err)
	require.Equal(t, "write", string(got))
}

func fstestsWhiteoutAliases(t *testing.T, lower overlayLower) {
	t.Helper()
	files := []struct {
		name string
		mode uint32
		dev  uint64
	}{
		{"file", unix.S_IFREG, 0},
		{"cdev", unix.S_IFCHR, unix.Mkdev(2, 3)},
		{"bdev", unix.S_IFBLK, unix.Mkdev(2, 4)},
		{"pipe", unix.S_IFIFO, 0},
	}
	_, root := lower.build(t, "fstests-003", func(src string) {
		for _, f := range files {
			path := filepath.Join(src, f.name)
			require.NoError(t, unix.Mknod(path, f.mode|0o644, int(f.dev)))
			require.NoError(t, os.Link(path, path+".hard"))
			require.NoError(t, os.Symlink(f.name, path+".sym"))
		}
		require.NoError(t, os.Mkdir(filepath.Join(src, "dir"), 0o755))
		require.NoError(t, os.Symlink("dir", filepath.Join(src, "dir.sym")))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	for _, f := range files {
		var st, alias unix.Stat_t
		require.NoError(t, unix.Lstat(filepath.Join(ov.merged, f.name), &st))
		require.NoError(t, unix.Lstat(filepath.Join(ov.merged, f.name+".hard"), &alias))
		require.Equal(t, f.mode, st.Mode&unix.S_IFMT)
		require.Equal(t, f.dev, st.Rdev)
		require.Equal(t, st.Ino, alias.Ino)
	}
	before, err := os.ReadDir(ov.merged)
	require.NoError(t, err)
	require.Len(t, before, 14)
	for _, e := range before {
		require.NoError(t, os.RemoveAll(filepath.Join(ov.merged, e.Name())))
	}
	for range 2 {
		after, err := os.ReadDir(ov.merged)
		require.NoError(t, err)
		require.Empty(t, after)
		for _, e := range before {
			_, err := os.Lstat(filepath.Join(ov.merged, e.Name()))
			require.ErrorIs(t, err, fs.ErrNotExist)
		}
		ov.remount(t)
	}
}

func fstestsModeOnlyCopyUp(t *testing.T, lower overlayLower) {
	t.Helper()
	_, root := lower.build(t, "fstests-004", func(src string) {
		for _, name := range []string{"attr_file1", "attr_file2"} {
			require.NoError(t, os.WriteFile(filepath.Join(src, name), nil, 0))
		}
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	privileged := filepath.Join(ov.merged, "attr_file1")
	unprivileged := filepath.Join(ov.merged, "attr_file2")
	// Equivalent to the successive symbolic chmod operations in overlay/004.
	for _, mode := range []uint32{0o111, 0o111, 0o131, 0o131, 0o131, 0o131, 0o131, 0o031} {
		require.NoError(t, unix.Chmod(privileged, mode))
		err := proc.RunAsFSID(t, 1000, 1000, func() error { return unix.Chmod(unprivileged, mode) })
		require.ErrorIs(t, err, unix.EPERM)
	}
	for path, want := range map[string]fs.FileMode{privileged: 0o031, unprivileged: 0, filepath.Join(root, "attr_file1"): 0} {
		st, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, want, st.Mode().Perm(), path)
	}
	ov.remount(t)
	entries, err := os.ReadDir(ov.upper)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "attr_file1", entries[0].Name())
	st, err := entries[0].Info()
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o031), st.Mode().Perm())
}
