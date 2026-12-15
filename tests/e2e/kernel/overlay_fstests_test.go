package kernel

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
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
			lower.guardDropCaches(t)
			t.Run("overlay002", func(t *testing.T) { fstestsPwriteFsync(t, lower) })
			t.Run("overlay003", func(t *testing.T) { fstestsWhiteoutAliases(t, lower) })
			t.Run("overlay004", func(t *testing.T) { fstestsModeOnlyCopyUp(t, lower) })
			t.Run("overlay006", func(t *testing.T) { fstestsRenameIntoUpper(t, lower) })
			t.Run("overlay008", func(t *testing.T) { fstestsRecreateOverWhiteout(t, lower) })
			t.Run("overlay014", func(t *testing.T) { fstestsOpaqueCopyUp(t, lower) })
			t.Run("overlay015", func(t *testing.T) { fstestsSGIDOverWhiteout(t, lower) })
			t.Run("overlay021_032", func(t *testing.T) { fstestsConcurrentHardlinkCopyUp(t, lower) })
			t.Run("overlay023", func(t *testing.T) { fstestsWorkdirACL(t, lower) })
			t.Run("overlay024", func(t *testing.T) { fstestsWorkdirCleanup(t, lower) })
			t.Run("overlay077", func(t *testing.T) { fstestsReaddirCacheOriginDir(t, lower) })
			t.Run("overlay079_085", func(t *testing.T) { fstestsDataOnlyLower(t, lower) })
			t.Run("unionmountMatrix", func(t *testing.T) { fstestsUnionmountReadOnlyLower(t, lower) })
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

// fstestsConcurrentHardlinkCopyUp covers overlay/021 and overlay/032:
// concurrent copy-up across multiple hardlinks of one lower file with index=on
// must converge on a single upper inode sharing st_ino, nlink, and all writes.
func fstestsConcurrentHardlinkCopyUp(t *testing.T, lower overlayLower) {
	t.Helper()
	const (
		links = 4
		size  = 2 << 20
	)
	base := bytes.Repeat([]byte("L"), size)
	_, root := lower.build(t, "fstests-021-032", func(src string) {
		first := filepath.Join(src, "h0")
		require.NoError(t, os.WriteFile(first, base, 0o644))
		for i := 1; i < links; i++ {
			require.NoError(t, os.Link(first, filepath.Join(src, fmt.Sprintf("h%d", i))))
		}
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=on")

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, links)
	for i := range links {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			p := filepath.Join(ov.merged, fmt.Sprintf("h%d", idx))
			fd, err := unix.Open(p, unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err != nil {
				errs[idx] = err
				return
			}
			defer func() { _ = unix.Close(fd) }()
			block := bytes.Repeat([]byte{byte('0' + idx)}, 4096)
			if _, err := unix.Pwrite(fd, block, int64(idx*4096)); err != nil {
				errs[idx] = err
				return
			}
			if idx == 0 {
				errs[idx] = unix.Fchmod(fd, 0o640)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, "link h%d", i)
	}

	verify := func() {
		var ino0 uint64
		for i := range links {
			var st unix.Stat_t
			require.NoError(t, unix.Lstat(filepath.Join(ov.merged, fmt.Sprintf("h%d", i)), &st))
			if i == 0 {
				ino0 = st.Ino
			} else {
				require.Equal(t, ino0, st.Ino, "h%d must share inode with h0", i)
			}
			require.EqualValues(t, links, st.Nlink, "h%d nlink", i)
			require.Equal(t, uint32(0o640), st.Mode&0o7777)
		}
		got, err := os.ReadFile(filepath.Join(ov.merged, "h1"))
		require.NoError(t, err)
		require.Len(t, got, size)
		for i := range links {
			want := bytes.Repeat([]byte{byte('0' + i)}, 4096)
			require.Equal(t, want, got[i*4096:(i+1)*4096], "block %d", i)
		}
		require.Equal(t, base[links*4096:], got[links*4096:])
	}
	verify()
	ov.remount(t)
	verify()
}

// fstestsReaddirCacheOriginDir covers overlay/077: an open directory fd on a
// merged directory with a lower origin must reflect creates, unlinks, and
// renames after seeking back to offset 0.
func fstestsReaddirCacheOriginDir(t *testing.T, lower overlayLower) {
	t.Helper()
	_, root := lower.build(t, "fstests-077", func(src string) {
		dir := filepath.Join(src, "d")
		require.NoError(t, os.Mkdir(dir, 0o755))
		for i := range 20 {
			require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("low_%02d", i)), []byte("l"), 0o644))
		}
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "index=off")
	d := filepath.Join(ov.merged, "d")

	fd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fd) }()

	// Partially drain readdir to populate overlayfs readdir cache.
	small := make([]byte, 128)
	n, err := unix.Getdents(fd, small)
	require.NoError(t, err)
	require.Positive(t, n)

	// Mutate the merged directory while the directory fd remains open.
	require.NoError(t, os.Remove(filepath.Join(d, "low_00")))
	require.NoError(t, os.Remove(filepath.Join(d, "low_10")))
	require.NoError(t, os.Rename(filepath.Join(d, "low_05"), filepath.Join(d, "renamed_05")))
	require.NoError(t, os.WriteFile(filepath.Join(d, "upper_new"), []byte("u"), 0o644))

	_, err = unix.Seek(fd, 0, unix.SEEK_SET)
	require.NoError(t, err)

	var names []string
	buf := make([]byte, 4096)
	for {
		rn, rerr := unix.Getdents(fd, buf)
		require.NoError(t, rerr)
		if rn == 0 {
			break
		}
		for off := 0; off < rn; {
			reclen := int(uint16(buf[off+16]) | uint16(buf[off+17])<<8)
			raw := buf[off+19 : off+reclen]
			if nul := bytes.IndexByte(raw, 0); nul >= 0 {
				raw = raw[:nul]
			}
			name := string(raw)
			if name != "." && name != ".." {
				names = append(names, name)
			}
			off += reclen
		}
	}
	sort.Strings(names)

	var want []string
	for i := range 20 {
		if i == 0 || i == 5 || i == 10 {
			continue
		}
		want = append(want, fmt.Sprintf("low_%02d", i))
	}
	want = append(want, "renamed_05", "upper_new")
	sort.Strings(want)
	require.Equal(t, want, names)
}

// fstestsDataOnlyLower covers overlay/079 and overlay/085: a nydus lower used
// as a data-only layer (`lowerdir=meta::nydus`) with metacopy + redirect xattrs
// serves file content through the metadata layer while hiding unreferenced
// data-only paths and internal overlay xattrs.
func fstestsDataOnlyLower(t *testing.T, lower overlayLower) {
	t.Helper()
	if !env.KernelAtLeast(6, 6) {
		t.Skip("overlayfs data-only lowerdir (::) requires kernel >= 6.6")
	}
	payload := bytes.Repeat([]byte("data-only-nydus-payload-"), 256)
	_, dataRoot := lower.build(t, "fstests-079-085", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "real_data"), payload, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "hidden_only"), []byte("secret"), 0o644))
	})

	metaDir := filepath.Join(env.WorkDir(t), "meta")
	require.NoError(t, os.MkdirAll(metaDir, 0o755))
	alias := filepath.Join(metaDir, "alias")
	require.NoError(t, os.WriteFile(alias, nil, 0o644))
	require.NoError(t, unix.Lsetxattr(alias, "trusted.overlay.metacopy", nil, 0))
	require.NoError(t, unix.Lsetxattr(alias, "trusted.overlay.redirect", []byte("/real_data"), 0))

	merged := filepath.Join(env.WorkDir(t), "merged-dataonly")
	require.NoError(t, os.MkdirAll(merged, 0o755))
	opts := fmt.Sprintf("lowerdir=%s::%s,metacopy=on,redirect_dir=on,index=off", metaDir, dataRoot)
	require.NoError(t, unix.Mount("overlay", merged, "overlay", unix.MS_RDONLY, opts))
	t.Cleanup(func() { mount.Unmount(merged) })

	got, err := os.ReadFile(filepath.Join(merged, "alias"))
	require.NoError(t, err)
	require.Equal(t, payload, got)

	_, err = os.Lstat(filepath.Join(merged, "hidden_only"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = unix.Lgetxattr(filepath.Join(merged, "alias"), "trusted.overlay.redirect", nil)
	require.ErrorIs(t, err, unix.ENODATA)
}

// fstestsUnionmountReadOnlyLower exercises the core unionmount-testsuite
// (overlay/100..105) matrix against a read-only nydus lower: open-ro, copy-up
// open-rw, truncate, unlink/whiteout, recreate over whiteout, directory
// redirect rename, symlink replace, and opaque directory replacement.
func fstestsUnionmountReadOnlyLower(t *testing.T, lower overlayLower) {
	t.Helper()
	_, root := lower.build(t, "fstests-unionmount", func(src string) {
		require.NoError(t, os.MkdirAll(filepath.Join(src, "dir/sub"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(src, "dir/a"), []byte("lower-a"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "dir/sub/b"), []byte("lower-b"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "trunc"), []byte("0123456789abcdef"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "delme"), []byte("gone"), 0o644))
		require.NoError(t, os.Symlink("dir/a", filepath.Join(src, "sym")))
		require.NoError(t, os.MkdirAll(filepath.Join(src, "opqdir"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(src, "opqdir/old"), []byte("old"), 0o644))
	})
	ov := mountOverlayWith(t, []string{root}, "ext4", "redirect_dir=on,index=off")

	// Open-RO must not copy up; open-RW + truncate copies up cleanly.
	gotA, err := os.ReadFile(filepath.Join(ov.merged, "dir/a"))
	require.NoError(t, err)
	require.Equal(t, "lower-a", string(gotA))
	_, err = os.Lstat(filepath.Join(ov.upper, "dir/a"))
	require.ErrorIs(t, err, fs.ErrNotExist)

	require.NoError(t, os.Truncate(filepath.Join(ov.merged, "trunc"), 6))
	gotTrunc, err := os.ReadFile(filepath.Join(ov.merged, "trunc"))
	require.NoError(t, err)
	require.Equal(t, "012345", string(gotTrunc))

	// Unlink lower file -> ENOENT -> recreate as directory.
	require.NoError(t, os.Remove(filepath.Join(ov.merged, "delme")))
	_, err = os.Lstat(filepath.Join(ov.merged, "delme"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.NoError(t, os.Mkdir(filepath.Join(ov.merged, "delme"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "delme/inside"), []byte("ok"), 0o644))

	// Redirected directory rename of a lower directory with nested children.
	require.NoError(t, os.Rename(filepath.Join(ov.merged, "dir"), filepath.Join(ov.merged, "dir_moved")))
	_, err = os.Lstat(filepath.Join(ov.merged, "dir"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	gotB, err := os.ReadFile(filepath.Join(ov.merged, "dir_moved/sub/b"))
	require.NoError(t, err)
	require.Equal(t, "lower-b", string(gotB))

	// Replace lower symlink with regular file.
	require.NoError(t, os.Remove(filepath.Join(ov.merged, "sym")))
	require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "sym"), []byte("now-file"), 0o644))

	// Remove lower dir contents + rmdir + mkdir (creates opaque upper dir).
	require.NoError(t, os.Remove(filepath.Join(ov.merged, "opqdir/old")))
	require.NoError(t, os.Remove(filepath.Join(ov.merged, "opqdir")))
	require.NoError(t, os.Mkdir(filepath.Join(ov.merged, "opqdir"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "opqdir/new"), []byte("new"), 0o644))

	ov.remount(t)
	gotTrunc, err = os.ReadFile(filepath.Join(ov.merged, "trunc"))
	require.NoError(t, err)
	require.Equal(t, "012345", string(gotTrunc))
	gotInside, err := os.ReadFile(filepath.Join(ov.merged, "delme/inside"))
	require.NoError(t, err)
	require.Equal(t, "ok", string(gotInside))
	gotB, err = os.ReadFile(filepath.Join(ov.merged, "dir_moved/sub/b"))
	require.NoError(t, err)
	require.Equal(t, "lower-b", string(gotB))
	gotSym, err := os.ReadFile(filepath.Join(ov.merged, "sym"))
	require.NoError(t, err)
	require.Equal(t, "now-file", string(gotSym))
	_, err = os.Lstat(filepath.Join(ov.merged, "opqdir/old"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	gotNew, err := os.ReadFile(filepath.Join(ov.merged, "opqdir/new"))
	require.NoError(t, err)
	require.Equal(t, "new", string(gotNew))
}
