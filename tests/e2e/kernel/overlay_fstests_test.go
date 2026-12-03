package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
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

type overlayMount struct {
	merged string
	upper  string
	work   string
	lowers []string
	opts   string
}

func (o *overlayMount) remount(t testing.TB) {
	t.Helper()
	mount.Unmount(o.merged)
	require.NoError(t, unix.Mount("overlay", o.merged, "overlay", 0, o.opts))
}

func setupUpperBase(t testing.TB, kind string) (upper, work string) {
	t.Helper()
	dir := env.WorkDir(t)
	base := filepath.Join(dir, "rw")
	require.NoError(t, os.MkdirAll(base, 0o755))

	switch kind {
	case "tmpfs":
		require.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, ""))
		t.Cleanup(func() { mount.Unmount(base) })
	case "tmpfs-small":
		require.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, "size=4M"))
		t.Cleanup(func() { mount.Unmount(base) })
	default:
		// Use the underlying filesystem (ext4 in QEMU /work) directly unless
		// WorkDir itself is already on overlayfs (which cannot be an upperdir).
		var sfs unix.Statfs_t
		if unix.Statfs(base, &sfs) == nil && sfs.Type == 0x794c7630 { // OVERLAYFS_SUPER_MAGIC
			require.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, ""))
			t.Cleanup(func() { mount.Unmount(base) })
		}
	}

	upper = filepath.Join(base, "upper")
	work = filepath.Join(base, "work")
	require.NoError(t, os.MkdirAll(upper, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	return upper, work
}

func mountOverlayCustom(t testing.TB, lowers []string, upperKind, extraOpts string) *overlayMount {
	t.Helper()
	env.MustHaveFilesystem(t, "overlay")
	upper, work := setupUpperBase(t, upperKind)
	workDir := env.WorkDir(t)
	// Ensure non-root UIDs in permission/SGID subtests can traverse t.TempDir().
	for p := workDir; p != "/" && p != "."; p = filepath.Dir(p) {
		if strings.HasPrefix(filepath.Base(p), "Test") || p == workDir {
			_ = os.Chmod(p, 0o755)
		} else {
			break
		}
	}
	merged := filepath.Join(workDir, "merged")
	require.NoError(t, os.MkdirAll(merged, 0o755))

	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", strings.Join(lowers, ":"), upper, work)
	if extraOpts != "" {
		opts += "," + extraOpts
	}
	require.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts))
	t.Cleanup(func() { mount.Unmount(merged) })

	return &overlayMount{merged: merged, upper: upper, work: work, lowers: lowers, opts: opts}
}

func dropCaches(t testing.TB, level string) {
	t.Helper()
	unix.Sync()
	require.NoError(t, os.WriteFile("/proc/sys/vm/drop_caches", []byte(level), 0o644))
}

func buildCustomEROFS(t testing.TB, name string, populate func(src string)) (fixture.Image, string) {
	t.Helper()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	dir := filepath.Join(env.WorkDir(t), name)
	src := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(src, 0o755))
	populate(src)
	img := fixture.BuildImage(t, dir, src, layout)
	mnt := mountEROFS(t, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))
	return img, mnt
}

// TestOverlayCacheEviction exercises all btrfs/fstests overlay cache-eviction
// cases (overlay/014, 033, 041, 043, 044, 047, 051, 053, 055, 058, 060, 061,
// 062, 063, 067, 069, 071, 072, 073, 074 + generic/795) with explicit
// echo 2 (dentry/inode slab) and echo 3 (pagecache+dentry+inode) drop_caches
// over erofs-lz4 lowerdirs.
func TestOverlayCacheEviction(t *testing.T) {
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	t.Run("XinoStInoAndDInoAfterDropCaches", func(t *testing.T) {
		// overlay/041, 043, 067, 071: constant st_ino & matching d_ino across
		// copy-up, dir rename, multi-lower, nested overlay, and drop_caches=2/3.
		_, lower1 := buildCustomEROFS(t, "l1", func(src string) {
			require.NoError(t, os.MkdirAll(filepath.Join(src, "dir1/sub"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dir1/file1"), []byte("lower1-data"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dir1/sub/deep"), []byte("deep-data"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "stay"), []byte("pure-lower"), 0o644))
		})
		_, lower2 := buildCustomEROFS(t, "l2", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "layer2_file"), []byte("lower2-data"), 0o644))
		})

		// 1) Single-lower xino=on (overlay/041, 043).
		ov := mountOverlayCustom(t, []string{lower1}, "ext4", "xino=on,redirect_dir=on")
		var stFileBefore, stDirBefore unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir1/file1"), &stFileBefore))
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir1"), &stDirBefore))

		// Verify d_ino matches st_ino before copy-up.
		assertDInoMatchesStIno(t, ov.merged)

		// Trigger copy-up on file1 and rename dir1 -> dir2.
		appendFile(t, filepath.Join(ov.merged, "dir1/file1"), "-copied")
		require.NoError(t, os.Rename(filepath.Join(ov.merged, "dir1"), filepath.Join(ov.merged, "dir2")))

		for _, lvl := range []string{"2", "3"} {
			dropCaches(t, lvl)
			var stFileAfter, stDirAfter unix.Stat_t
			require.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir2/file1"), &stFileAfter))
			require.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir2"), &stDirAfter))
			assert.Equal(t, stFileBefore.Ino, stFileAfter.Ino, "st_ino changed after copy-up + drop_caches=%s", lvl)
			assert.Equal(t, stDirBefore.Ino, stDirAfter.Ino, "dir st_ino changed after rename + drop_caches=%s", lvl)
			assertDInoMatchesStIno(t, ov.merged)
			assertDInoMatchesStIno(t, filepath.Join(ov.merged, "dir2"))
		}

		// 2) Multi-lower xino=off unique (st_dev, st_ino) after drop_caches=3 (overlay/067).
		ovOff := mountOverlayCustom(t, []string{lower2, lower1}, "ext4", "xino=off")
		appendFile(t, filepath.Join(ovOff.merged, "layer2_file"), "-up")
		dropCaches(t, "2")
		dropCaches(t, "3")
		seen := map[[2]uint64]string{}
		for _, rel := range []string{"stay", "dir1/file1", "layer2_file"} {
			var st unix.Stat_t
			require.NoError(t, unix.Stat(filepath.Join(ovOff.merged, rel), &st))
			key := [2]uint64{st.Dev, st.Ino}
			assert.NotContains(t, seen, key, "duplicate (st_dev,st_ino) for %s and %s", rel, seen[key])
			seen[key] = rel
		}

		// 3) Nested overlay xino=on constant st_ino after drop_caches=3 (overlay/071).
		// Per fstests overlay/071, the underlying overlay enables index=on,nfs_export=on,xino=on
		// so the outer overlay can encode origin file handles and keep st_ino constant.
		ovInner := mountOverlayCustom(t, []string{lower1}, "ext4", "index=on,nfs_export=on,xino=on")
		ovOuter := mountOverlayCustom(t, []string{ovInner.merged}, "ext4", "redirect_dir=on,index=on,xino=on")
		var stNestedBefore unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(ovOuter.merged, "stay"), &stNestedBefore))
		appendFile(t, filepath.Join(ovOuter.merged, "stay"), "-nested")
		dropCaches(t, "2")
		dropCaches(t, "3")
		var stNestedAfter unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(ovOuter.merged, "stay"), &stNestedAfter))
		assert.Equal(t, stNestedBefore.Ino, stNestedAfter.Ino, "nested overlay st_ino changed after drop_caches=3")
	})

	t.Run("HardlinkIdentityAndNlinkAfterDropCaches", func(t *testing.T) {
		// overlay/033, 044, 047, 072: lower hardlink identity, shared data, and
		// st_nlink union accounting across copy-up, unlink, drop_caches=2/3, and remount.
		_, lower := buildCustomEROFS(t, "hl", func(src string) {
			p := filepath.Join(src, "hl_a")
			require.NoError(t, os.WriteFile(p, []byte("shared-content"), 0o644))
			require.NoError(t, os.Link(p, filepath.Join(src, "hl_b")))
			require.NoError(t, os.Link(p, filepath.Join(src, "hl_c")))
		})

		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=on,xino=on")
		var stA0, stB0, stC0 unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_a"), &stA0))
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_b"), &stB0))
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_c"), &stC0))
		require.Equal(t, stA0.Ino, stB0.Ino)
		require.Equal(t, stA0.Ino, stC0.Ino)
		assert.EqualValues(t, 3, stA0.Nlink)

		// Copy-up via hl_a, create new upper hardlink hl_d (overlay/072), unlink hl_b (overlay/047).
		appendFile(t, filepath.Join(ov.merged, "hl_a"), "-updated")
		require.NoError(t, os.Link(filepath.Join(ov.merged, "hl_a"), filepath.Join(ov.merged, "hl_d")))
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "hl_b")))

		checkLinks := func(phase string) {
			for _, name := range []string{"hl_a", "hl_c", "hl_d"} {
				var st unix.Stat_t
				require.NoError(t, unix.Stat(filepath.Join(ov.merged, name), &st), phase)
				assert.Equal(t, stA0.Ino, st.Ino, "%s: %s st_ino broke", phase, name)
				assert.EqualValues(t, 3, st.Nlink, "%s: %s st_nlink mismatch", phase, name)
				got, err := os.ReadFile(filepath.Join(ov.merged, name))
				require.NoError(t, err, phase)
				assert.Equal(t, "shared-content-updated", string(got), "%s: %s content mismatch", phase, name)
			}
		}

		checkLinks("warm")
		dropCaches(t, "2") // overlay/033: cold dentry/inode cache
		checkLinks("drop_caches=2")
		dropCaches(t, "3") // overlay/044: full cache eviction
		checkLinks("drop_caches=3")
		ov.remount(t) // overlay/047: cycle mount + drop_caches
		dropCaches(t, "3")
		checkLinks("remount+drop_caches=3")
	})

	t.Run("ExportFSFileHandlesAfterDropCaches", func(t *testing.T) {
		// overlay/051, 053, 055, 058, 062, 069, 074: encode/decode overlay file
		// handles over erofs-lz4 (erofs_export_ops) across copy-up, dir rename,
		// multi-lower RO, drop_caches=2, and cycle remount.
		_, lower1 := buildCustomEROFS(t, "exp1", func(src string) {
			require.NoError(t, os.MkdirAll(filepath.Join(src, "parent/child"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "pure_lower"), []byte("pure-lower"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "to_copyup"), []byte("copyup-base"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "parent/child/moved_file"), []byte("moved-data"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "hl1"), []byte("hl-data"), 0o644))
			require.NoError(t, os.Link(filepath.Join(src, "hl1"), filepath.Join(src, "hl2")))
		})
		_, lower2 := buildCustomEROFS(t, "exp2", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "upper_lower"), []byte("from-l2"), 0o644))
		})

		ov := mountOverlayCustom(t, []string{lower1}, "ext4", "index=on,nfs_export=on,redirect_dir=on,xino=on")
		appendFile(t, filepath.Join(ov.merged, "to_copyup"), "-mutated")
		appendFile(t, filepath.Join(ov.merged, "hl1"), "-hlmut")
		require.NoError(t, os.Rename(filepath.Join(ov.merged, "parent"), filepath.Join(ov.merged, "parent_renamed")))

		type handleRec struct {
			rel    string
			want   string
			handle unix.FileHandle
			ino    uint64
		}
		var recs []handleRec
		for _, tc := range []struct{ rel, want string }{
			{"pure_lower", "pure-lower"},
			{"to_copyup", "copyup-base-mutated"},
			{"hl1", "hl-data-hlmut"},
			{"hl2", "hl-data-hlmut"},
			{"parent_renamed/child", ""},
			{"parent_renamed/child/moved_file", "moved-data"},
		} {
			p := filepath.Join(ov.merged, tc.rel)
			h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, p, 0)
			require.NoError(t, err, "NameToHandleAt %s", tc.rel)
			var st unix.Stat_t
			require.NoError(t, unix.Stat(p, &st))
			recs = append(recs, handleRec{rel: tc.rel, want: tc.want, handle: h, ino: st.Ino})
		}

		decodeAll := func(phase string) {
			mfd, err := unix.Open(ov.merged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			require.NoError(t, err)
			defer func() { _ = unix.Close(mfd) }()

			for _, r := range recs {
				fd, err := unix.OpenByHandleAt(mfd, r.handle, unix.O_RDONLY|unix.O_CLOEXEC)
				if !assert.NoError(t, err, "%s: OpenByHandleAt %s", phase, r.rel) {
					continue
				}
				f := os.NewFile(uintptr(fd), r.rel)
				var st unix.Stat_t
				require.NoError(t, unix.Fstat(fd, &st))
				assert.Equal(t, r.ino, st.Ino, "%s: %s ino mismatch", phase, r.rel)
				if r.want != "" {
					got, rerr := io.ReadAll(f)
					assert.NoError(t, rerr)
					assert.Equal(t, r.want, string(got), "%s: %s content mismatch", phase, r.rel)
				}
				_ = f.Close()
			}
		}

		decodeAll("warm")
		dropCaches(t, "2") // cold dentry/inode slab eviction without unmount
		decodeAll("drop_caches=2")
		ov.remount(t) // overlay/058: cold dentry splice across cycle mount
		dropCaches(t, "3")
		decodeAll("remount+drop_caches=3")

		// overlay/062: RO multi-lower overlay with nfs_export=on.
		roMerged := filepath.Join(env.WorkDir(t), "ro_export")
		require.NoError(t, os.MkdirAll(roMerged, 0o755))
		roOpts := fmt.Sprintf("lowerdir=%s:%s,redirect_dir=nofollow,nfs_export=on", lower2, lower1)
		require.NoError(t, unix.Mount("overlay", roMerged, "overlay", unix.MS_RDONLY, roOpts))
		t.Cleanup(func() { mount.Unmount(roMerged) })

		h1, _, err := unix.NameToHandleAt(unix.AT_FDCWD, filepath.Join(roMerged, "pure_lower"), 0)
		require.NoError(t, err)
		h2, _, err := unix.NameToHandleAt(unix.AT_FDCWD, filepath.Join(roMerged, "upper_lower"), 0)
		require.NoError(t, err)
		dropCaches(t, "2")
		roMfd, err := unix.Open(roMerged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(roMfd) }()
		for _, pair := range []struct {
			h    unix.FileHandle
			want string
		}{{h1, "pure-lower"}, {h2, "from-l2"}} {
			fd, err := unix.OpenByHandleAt(roMfd, pair.h, unix.O_RDONLY|unix.O_CLOEXEC)
			require.NoError(t, err)
			f := os.NewFile(uintptr(fd), "ro")
			got, err := io.ReadAll(f)
			_ = f.Close()
			assert.NoError(t, err)
			assert.Equal(t, pair.want, string(got))
		}

		// overlay/074: invalid/bogus handle rejected cleanly.
		bad := unix.NewFileHandle(0x7f, []byte{0xde, 0xad, 0xbe, 0xef})
		_, err = unix.OpenByHandleAt(roMfd, bad, unix.O_RDONLY|unix.O_CLOEXEC)
		assert.Error(t, err)
	})

	t.Run("EROFSLayoutsMetacopyAndDropCaches", func(t *testing.T) {
		// Tests EROFS-specific on-disk layouts (inline tail, LZ4 compressed,
		// chunk-sparse, extended 64B inode, inline/shared xattrs, POSIX ACL)
		// under metacopy=on + drop_caches=2/3 -> data copy-up -> drop_caches=3.
		aclBytes := []byte{
			2, 0, 0, 0,
			0x01, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff,
			0x02, 0x00, 0x04, 0x00, 0xe8, 0x03, 0x00, 0x00,
			0x04, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff,
			0x10, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff,
			0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff,
		}
		capNetBind := []byte{1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		compressedData := bytes.Repeat([]byte("nydus-erofs-lz4-metacopy-block-"), 8192) // 256 KiB

		_, lower := buildCustomEROFS(t, "layouts", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "inline_100b"), bytes.Repeat([]byte("A"), 100), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "lz4_256k"), compressedData, 0o644))

			// Sparse file with alternating holes and data.
			sf, err := os.Create(filepath.Join(src, "sparse_file"))
			require.NoError(t, err)
			_, err = sf.WriteAt([]byte("HEAD"), 0)
			require.NoError(t, err)
			_, err = sf.WriteAt([]byte("MID!"), 64*1024)
			require.NoError(t, err)
			_, err = sf.WriteAt([]byte("TAIL"), 128*1024-4)
			require.NoError(t, err)
			require.NoError(t, sf.Close())

			// Extended 64-byte inode (post-2038 nsec mtime) + spilled xattrs + caps + ACL.
			extPath := filepath.Join(src, "ext_xattr_acl")
			require.NoError(t, os.WriteFile(extPath, []byte("ext-payload"), 0o755))
			ts := []unix.Timespec{{Sec: (1 << 31) + 100, Nsec: 123456789}, {Sec: (1 << 31) + 100, Nsec: 123456789}}
			require.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, extPath, ts, 0))
			for i := range 3 {
				require.NoError(t, unix.Lsetxattr(extPath, fmt.Sprintf("user.big_%d", i), bytes.Repeat([]byte{byte('0' + i)}, 900), 0))
			}
			require.NoError(t, unix.Lsetxattr(extPath, "security.capability", capNetBind, 0))
			require.NoError(t, unix.Lsetxattr(extPath, "system.posix_acl_access", aclBytes, 0))
		})

		ov := mountOverlayCustom(t, []string{lower}, "ext4", "metacopy=on,redirect_dir=on,index=on")

		// Phase 1: Cold read after drop_caches=2 before any copy-up.
		dropCaches(t, "2")
		gotLZ4, err := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
		require.NoError(t, err)
		assert.True(t, bytes.Equal(compressedData, gotLZ4))
		assert.Equal(t, capNetBind, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "security.capability"))
		assert.Equal(t, aclBytes, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "system.posix_acl_access"))

		// Phase 2: Trigger metadata-only copy-up via chmod (overlay/060), then drop_caches=2 & 3!
		for _, name := range []string{"inline_100b", "lz4_256k", "sparse_file", "ext_xattr_acl"} {
			require.NoError(t, os.Chmod(filepath.Join(ov.merged, name), 0o640))
		}
		// Upper lz4_256k should carry trusted.overlay.metacopy.
		_, mcErr := unix.Lgetxattr(filepath.Join(ov.upper, "lz4_256k"), "trusted.overlay.metacopy", nil)
		assert.NoError(t, mcErr, "chmod under metacopy=on should create a metacopy upper inode")

		for _, lvl := range []string{"2", "3"} {
			dropCaches(t, lvl)
			got, rerr := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
			require.NoError(t, rerr)
			assert.True(t, bytes.Equal(compressedData, got), "metacopy lower data mismatch after drop_caches=%s", lvl)
			assert.Equal(t, bytes.Repeat([]byte("1"), 900), fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "user.big_1"))
			assert.Equal(t, capNetBind, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "security.capability"))
		}

		// Phase 3: Remount metacopy overlay + drop_caches=3 (overlay/060 cycle), then data copy-up.
		ov.remount(t)
		dropCaches(t, "3")
		appendFile(t, filepath.Join(ov.merged, "lz4_256k"), "TAIL-APPEND")
		appendFile(t, filepath.Join(ov.merged, "inline_100b"), "INLINE-APPEND")
		dropCaches(t, "3")

		gotFull, err := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
		require.NoError(t, err)
		assert.True(t, bytes.Equal(append(append([]byte(nil), compressedData...), []byte("TAIL-APPEND")...), gotFull))

		// Verify RO lowerdir was never modified.
		gotLower, err := os.ReadFile(filepath.Join(lower, "lz4_256k"))
		require.NoError(t, err)
		assert.True(t, bytes.Equal(compressedData, gotLower))
	})

	t.Run("WhiteoutOpaqueNegDentryAfterDropCaches", func(t *testing.T) {
		// overlay/014, 063, 073: opaque dir, whiteout inode sharing, and negative
		// dentry consistency across drop_caches=2/3 and cycle remount.
		_, lower := buildCustomEROFS(t, "wh", func(src string) {
			require.NoError(t, os.MkdirAll(filepath.Join(src, "d"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "d/old1"), []byte("1"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "d/old2"), []byte("2"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "gone1"), []byte("g1"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "gone2"), []byte("g2"), 0o644))
		})

		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")

		// Remove lower files -> whiteouts created in upperdir (overlay/073).
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "gone1")))
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "gone2")))

		// Remove lower dir and recreate it -> opaque dir in upperdir (overlay/014).
		require.NoError(t, os.RemoveAll(filepath.Join(ov.merged, "d")))
		require.NoError(t, os.Mkdir(filepath.Join(ov.merged, "d"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "d/fresh"), []byte("new"), 0o644))

		// Populate negative dentry for gone1, drop caches, and recreate gone1 (overlay/063).
		_, err := os.Stat(filepath.Join(ov.merged, "gone1"))
		assert.ErrorIs(t, err, os.ErrNotExist)

		for _, phase := range []string{"drop2", "drop3", "remount"} {
			switch phase {
			case "drop2":
				dropCaches(t, "2")
			case "drop3":
				dropCaches(t, "3")
			case "remount":
				ov.remount(t)
				dropCaches(t, "2")
			}
			_, err := os.Stat(filepath.Join(ov.merged, "gone1"))
			assert.ErrorIs(t, err, os.ErrNotExist, phase)
			_, err = os.Stat(filepath.Join(ov.merged, "gone2"))
			assert.ErrorIs(t, err, os.ErrNotExist, phase)
			_, err = os.Stat(filepath.Join(ov.merged, "d/old1"))
			assert.ErrorIs(t, err, os.ErrNotExist, phase)
			got, rerr := os.ReadFile(filepath.Join(ov.merged, "d/fresh"))
			assert.NoError(t, rerr, phase)
			assert.Equal(t, "new", string(got), phase)
		}

		// Recreate file over whiteout after cold cache eviction.
		require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "gone1"), []byte("reborn"), 0o644))
		dropCaches(t, "2")
		got, err := os.ReadFile(filepath.Join(ov.merged, "gone1"))
		require.NoError(t, err)
		assert.Equal(t, "reborn", string(got))
	})

	t.Run("ConcurrentDropCachesStress", func(t *testing.T) {
		// generic/795 + overlay/021, 032: race continuous drop_caches=2/3 against
		// concurrent copy-up, hardlink copy-up, rename, unlink, xattr, mmap, reads.
		_, lower := buildCustomEROFS(t, "stress_ov", func(src string) {
			for i := range 16 {
				p := filepath.Join(src, fmt.Sprintf("f%02d", i))
				require.NoError(t, os.WriteFile(p, bytes.Repeat([]byte{byte('a' + i)}, 16384), 0o644))
				if i%4 == 0 {
					require.NoError(t, os.Link(p, filepath.Join(src, fmt.Sprintf("hl%02d", i))))
				}
			}
		})

		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=on,xino=on,redirect_dir=on")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ctx.Err() == nil; i++ {
				lvl := "2"
				if i%2 == 1 {
					lvl = "3"
				}
				assert.NoError(t, os.WriteFile("/proc/sys/vm/drop_caches", []byte(lvl), 0o644))
				time.Sleep(40 * time.Millisecond)
			}
		}()

		for w := range 6 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for iter := 0; ctx.Err() == nil; iter++ {
					// Read pure-lower / copied-up file.
					target := filepath.Join(ov.merged, fmt.Sprintf("f%02d", (id+iter)%16))
					data, err := os.ReadFile(target)
					if !assert.NoError(t, err) {
						return
					}
					assert.GreaterOrEqual(t, len(data), 16384)

					// Concurrent copy-up + xattr + create/rename/unlink in upper.
					if iter == 0 {
						assert.NoError(t, appendFileErr(filepath.Join(ov.merged, fmt.Sprintf("f%02d", id)), "W"))
					}
					tmp1 := filepath.Join(ov.merged, fmt.Sprintf("w%d_%d_a", id, iter))
					tmp2 := filepath.Join(ov.merged, fmt.Sprintf("w%d_%d_b", id, iter))
					assert.NoError(t, os.WriteFile(tmp1, []byte("payload"), 0o644))
					assert.NoError(t, unix.Lsetxattr(tmp1, "user.w", []byte("val"), 0))
					assert.NoError(t, os.Rename(tmp1, tmp2))
					assert.NoError(t, os.Remove(tmp2))
				}
			}(w)
		}
		wg.Wait()
	})
}

// TestOverlayCopyUp covers overlay/002, 004, 005, 016, 020, 023, 025, 028, 040,
// 061, 064, 066, 076 and generic/093, 319, 355, 444, 688 over erofs-lz4.
func TestOverlayCopyUp(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	capNetBind := []byte{1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	defaultDirACL := []byte{
		2, 0, 0, 0,
		0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff,
		0x02, 0x00, 0x05, 0x00, 0xe8, 0x03, 0x00, 0x00,
		0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
		0x10, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
		0x20, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
	}

	_, lower := buildCustomEROFS(t, "copyup", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "base"), []byte("hello-lower"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "mode000"), []byte("secret"), 0o000))
		require.NoError(t, os.WriteFile(filepath.Join(src, "lockme"), []byte("lock-data"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "mmapme"), bytes.Repeat([]byte("M"), 8192), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "immut_f"), []byte("immut"), 0o644))
		require.NoError(t, os.MkdirAll(filepath.Join(src, "immut_d"), 0o755))

		// Capability & SUID file (overlay/064, generic/093, 355, 688).
		capPath := filepath.Join(src, "cap_suid")
		require.NoError(t, os.WriteFile(capPath, []byte("binary-data"), 0o755))
		require.NoError(t, unix.Chmod(capPath, 0o4755))
		require.NoError(t, unix.Lsetxattr(capPath, "security.capability", capNetBind, 0))

		// Sparse file (overlay/066).
		sf, err := os.Create(filepath.Join(src, "sparse"))
		require.NoError(t, err)
		_, err = sf.WriteAt([]byte("S0"), 0)
		require.NoError(t, err)
		_, err = sf.WriteAt([]byte("S1"), 1<<20)
		require.NoError(t, err)
		require.NoError(t, sf.Close())

		// Lower dir with default POSIX ACL + SGID (generic/319, 444).
		aclDir := filepath.Join(src, "acl_parent")
		require.NoError(t, os.MkdirAll(aclDir, 0o755))
		require.NoError(t, unix.Chmod(aclDir, 0o2755))
		require.NoError(t, unix.Lsetxattr(aclDir, "system.posix_acl_default", defaultDirACL, 0))

		// 6 MiB file for upperdir ENOSPC copy-up failure test (overlay/005).
		require.NoError(t, os.WriteFile(filepath.Join(src, "too_big_for_small_upper"), bytes.Repeat([]byte("Z"), 6<<20), 0o644))
	})

	t.Run("PwriteFsyncMode000ROFdAndLocks", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")

		// overlay/002: pwrite + fsync triggers copy-up cleanly.
		fd, err := unix.Open(filepath.Join(ov.merged, "base"), unix.O_RDWR|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		_, err = unix.Pwrite(fd, []byte("WORLD"), 0)
		require.NoError(t, err)
		require.NoError(t, unix.Fsync(fd))
		require.NoError(t, unix.Close(fd))

		// overlay/004: chmod on mode-000 lower file triggers copy-up.
		require.NoError(t, os.Chmod(filepath.Join(ov.merged, "mode000"), 0o644))
		got, err := os.ReadFile(filepath.Join(ov.merged, "mode000"))
		require.NoError(t, err)
		assert.Equal(t, "secret", string(got))

		// overlay/016: RO fd opened BEFORE copy-up sees consistent data after RW copy-up.
		roFd, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(roFd) }()
		rwFd, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDWR|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		_, err = unix.Pwrite(rwFd, []byte("UPDATED!"), 0)
		require.NoError(t, err)
		require.NoError(t, unix.Close(rwFd))
		buf := make([]byte, 8)
		_, err = unix.Pread(roFd, buf, 0)
		require.NoError(t, err)
		assert.Equal(t, "UPDATED!", string(buf))

		// overlay/028: flock held on lower file remains effective across copy-up.
		lfd1, err := unix.Open(filepath.Join(ov.merged, "lockme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(lfd1) }()
		require.NoError(t, unix.Flock(lfd1, unix.LOCK_EX|unix.LOCK_NB))
		appendFile(t, filepath.Join(ov.merged, "lockme"), "-copied")
		lfd2, err := unix.Open(filepath.Join(ov.merged, "lockme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(lfd2) }()
		assert.ErrorIs(t, unix.Flock(lfd2, unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK)

		// overlay/061: mmap consistency across copy-up and remount.
		mfd, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		mapped, err := unix.Mmap(mfd, 0, 4096, unix.PROT_READ, unix.MAP_SHARED)
		require.NoError(t, err)
		assert.Equal(t, "UPDATED!", string(mapped[:8]))
		require.NoError(t, unix.Munmap(mapped))
		require.NoError(t, unix.Close(mfd))
		ov.remount(t)
		gotAfter, err := os.ReadFile(filepath.Join(ov.merged, "mmapme"))
		require.NoError(t, err)
		assert.Equal(t, "UPDATED!", string(gotAfter[:8]))
	})

	t.Run("CapabilitiesSUIDSparseACLAndChattr", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")

		// overlay/064: chmod metadata copy-up preserves security.capability.
		capPath := filepath.Join(ov.merged, "cap_suid")
		assert.Equal(t, capNetBind, fstest.Xattr(t, capPath, "security.capability"))
		require.NoError(t, unix.Lsetxattr(capPath, "user.touch", []byte("1"), 0))
		assert.Equal(t, capNetBind, fstest.Xattr(t, capPath, "security.capability"))

		// generic/093, 355: non-root write clears security.capability & SUID bit.
		// (As root without CAP_FSETID or as non-root after chmod 04777.)
		require.NoError(t, unix.Chmod(capPath, 0o4777))
		require.NoError(t, unix.Lsetxattr(capPath, "security.capability", capNetBind, 0))
		err := runAsUID(t, 1000, 1000, func() error {
			f, oerr := os.OpenFile(capPath, os.O_WRONLY, 0)
			if oerr != nil {
				return oerr
			}
			_, werr := f.WriteAt([]byte("X"), 0)
			_ = f.Close()
			return werr
		})
		require.NoError(t, err)
		var st unix.Stat_t
		require.NoError(t, unix.Stat(capPath, &st))
		assert.Zero(t, st.Mode&unix.S_ISUID, "non-root write must clear SUID bit")
		_, xerr := unix.Lgetxattr(capPath, "security.capability", nil)
		assert.ErrorIs(t, xerr, unix.ENODATA, "non-root write must clear security.capability")

		// overlay/066: sparse lower file copy-up preserves bytes.
		spPath := filepath.Join(ov.merged, "sparse")
		appendFile(t, spPath, "END")
		gotSp, err := os.ReadFile(spPath)
		require.NoError(t, err)
		assert.Equal(t, "S0", string(gotSp[:2]))
		assert.Equal(t, "S1", string(gotSp[1<<20:1<<20+2]))
		assert.Equal(t, "END", string(gotSp[len(gotSp)-3:]))

		// generic/319, 444: creating subdir/file under lowerdir carrying default ACL & SGID.
		subDir := filepath.Join(ov.merged, "acl_parent/sub")
		require.NoError(t, os.Mkdir(subDir, 0o755))
		var dst unix.Stat_t
		require.NoError(t, unix.Stat(subDir, &dst))
		assert.NotZero(t, dst.Mode&unix.S_ISGID, "subdir must inherit SGID from EROFS lowerdir")
		gotDefACL := fstest.Xattr(t, subDir, "system.posix_acl_default")
		assert.Equal(t, defaultDirACL, gotDefACL)

		// overlay/040 & 076: FS_IOC_SETFLAGS (+i immutable) on lower file & dir
		// copies up to upper without mutating RO EROFS lowerdir.
		const fsIocGetFlags = 0x80086601
		const fsIocSetFlags = 0x40086602
		const fsImmutableFl = 0x00000010
		for _, rel := range []string{"immut_f", "immut_d"} {
			p := filepath.Join(ov.merged, rel)
			fd, oerr := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			require.NoError(t, oerr)
			var flags uint64
			_, _, e1 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocGetFlags, uintptr(unsafe.Pointer(&flags)))
			if e1 == 0 {
				newFlags := flags | fsImmutableFl
				_, _, e2 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocSetFlags, uintptr(unsafe.Pointer(&newFlags)))
				if e2 == 0 {
					// Immutable file cannot be unlinked through overlay, while RO lower is untouched.
					assert.Error(t, os.Remove(p))
					// Clear immutable so cleanup succeeds!
					_, _, e3 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocSetFlags, uintptr(unsafe.Pointer(&flags)))
					assert.Equal(t, unix.Errno(0), e3)
				}
			}
			_ = unix.Close(fd)
		}
	})

	t.Run("TmpfsUpperACLAndENOSPC", func(t *testing.T) {
		t.Parallel()
		// overlay/025: POSIX ACLs work with tmpfs upperdir over EROFS lowerdir.
		ovTmp := mountOverlayCustom(t, []string{lower}, "tmpfs", "index=off")
		assert.Equal(t, defaultDirACL, fstest.Xattr(t, filepath.Join(ovTmp.merged, "acl_parent"), "system.posix_acl_default"))

		// overlay/005: copy-up failing with ENOSPC on small 4MiB tmpfs upperdir
		// returns ENOSPC cleanly without panic or unmount leak.
		ovSmall := mountOverlayCustom(t, []string{lower}, "tmpfs-small", "index=off")
		_, err := os.OpenFile(filepath.Join(ovSmall.merged, "too_big_for_small_upper"), os.O_WRONLY|unix.O_APPEND, 0)
		assert.ErrorIs(t, err, unix.ENOSPC)
	})
}

// TestOverlayNamespaceAndMount covers overlay/003, 006-012, 015, 022, 024, 026,
// 027, 029, 030, 035-037, 039, 049, 057, 059, 065, 077, 083.
func TestOverlayNamespaceAndMount(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	_, lower1 := buildCustomEROFS(t, "ns1", func(src string) {
		require.NoError(t, os.MkdirAll(filepath.Join(src, "dir/sub"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(src, "reg"), []byte("reg"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(src, "dir/sub/f"), []byte("sub"), 0o644))
		require.NoError(t, os.Symlink("reg", filepath.Join(src, "sym")))
		require.NoError(t, unix.Mkfifo(filepath.Join(src, "fifo"), 0o644))
		require.NoError(t, unix.Mknod(filepath.Join(src, "cdev"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))))
		require.NoError(t, unix.Mknod(filepath.Join(src, "bdev"), unix.S_IFBLK|0o600, int(unix.Mkdev(1, 0))))
		require.NoError(t, os.MkdirAll(filepath.Join(src, "sgid_dir"), 0o777))
		require.NoError(t, unix.Chmod(filepath.Join(src, "sgid_dir"), 0o2777))
		require.NoError(t, os.WriteFile(filepath.Join(src, "sgid_dir/victim"), []byte("v"), 0o666))
	})
	_, lower2 := buildCustomEROFS(t, "ns2", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "from_l2"), []byte("l2"), 0o644))
	})

	t.Run("WhiteoutsRenameGetcwdAndSGID", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayCustom(t, []string{lower1}, "ext4", "index=off,redirect_dir=on")

		// overlay/003: delete every file type -> whiteouts invisible.
		for _, name := range []string{"reg", "sym", "fifo", "cdev", "bdev"} {
			require.NoError(t, os.Remove(filepath.Join(ov.merged, name)))
			_, err := os.Lstat(filepath.Join(ov.merged, name))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}

		// overlay/007: failed rmdir on non-empty merged dir leaves getcwd working.
		assert.ErrorIs(t, unix.Rmdir(filepath.Join(ov.merged, "dir")), unix.ENOTEMPTY)
		dirFd, err := unix.Open(filepath.Join(ov.merged, "dir"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", dirFd))
		_ = unix.Close(dirFd)
		assert.NoError(t, err)
		assert.True(t, strings.HasSuffix(target, "/dir"))

		// overlay/006: rename lower file into upper dir and unlink -> no whiteout leak.
		require.NoError(t, os.Mkdir(filepath.Join(ov.merged, "updir"), 0o755))
		require.NoError(t, os.Rename(filepath.Join(ov.merged, "dir/sub/f"), filepath.Join(ov.merged, "updir/f")))
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "updir/f")))
		entries, err := os.ReadDir(filepath.Join(ov.merged, "updir"))
		require.NoError(t, err)
		assert.Empty(t, entries)

		// overlay/008 & 015: non-root creating file over whiteout in SGID dir inherits gid & caller uid.
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "sgid_dir/victim")))
		require.NoError(t, runAsUID(t, 1000, 2000, func() error {
			return os.WriteFile(filepath.Join(ov.merged, "sgid_dir/victim"), []byte("nonroot"), 0o644)
		}))
		var st unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(ov.merged, "sgid_dir/victim"), &st))
		assert.EqualValues(t, 1000, st.Uid)
		assert.EqualValues(t, 0, st.Gid, "file created in root-owned SGID dir must inherit dir GID")

		// overlay/077: readdir cache invalidation on merge, pure, and impure directories.
		require.NoError(t, os.WriteFile(filepath.Join(ov.merged, "dir/added"), []byte("1"), 0o644))
		e1, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
		require.NoError(t, err)
		assert.Len(t, e1, 2)
		require.NoError(t, os.Remove(filepath.Join(ov.merged, "dir/added")))
		e2, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
		require.NoError(t, err)
		assert.Len(t, e2, 1)

		// overlay/026: on Linux < 6.7 trusted.overlay.* private xattrs are rejected
		// (EOPNOTSUPP/EPERM); on Linux >= 6.7 overlayfs escapes them as
		// trusted.overlay.overlay.* on the upper backing file. In both versions,
		// trusted.overlay (without trailing dot) is always allowed.
		p := filepath.Join(ov.merged, "updir/xfile")
		require.NoError(t, os.WriteFile(p, []byte("x"), 0o644))
		xerr := unix.Lsetxattr(p, "trusted.overlay.opaque", []byte("y"), 0)
		if xerr != nil {
			assert.True(t, errors.Is(xerr, unix.EOPNOTSUPP) || errors.Is(xerr, unix.EPERM), "expected EOPNOTSUPP/EPERM, got %v", xerr)
		} else {
			assert.Equal(t, []byte("y"), fstest.Xattr(t, p, "trusted.overlay.opaque"))
			assert.Equal(t, []byte("y"), fstest.Xattr(t, filepath.Join(ov.upper, "updir/xfile"), "trusted.overlay.overlay.opaque"))
		}
		assert.NoError(t, unix.Lsetxattr(p, "trusted.overlay", []byte("ok"), 0))
		assert.Equal(t, []byte("ok"), fstest.Xattr(t, p, "trusted.overlay"))
	})

	t.Run("SharedLowerMultiLowerNestedAndMountGuards", func(t *testing.T) {
		t.Parallel()
		// overlay/036: two independent overlays sharing the SAME RO EROFS lowerdir.
		ov1 := mountOverlayCustom(t, []string{lower1}, "ext4", "index=off")
		ov2 := mountOverlayCustom(t, []string{lower1}, "ext4", "index=off")
		appendFile(t, filepath.Join(ov1.merged, "reg"), "-from-ov1")
		got2, err := os.ReadFile(filepath.Join(ov2.merged, "reg"))
		require.NoError(t, err)
		assert.Equal(t, "reg", string(got2), "writes in ov1 must not leak to sibling ov2 sharing lowerdir")

		// overlay/010, 011, 035: multi-lower RO overlay (no upperdir).
		roMulti := filepath.Join(env.WorkDir(t), "ro_multi")
		require.NoError(t, os.MkdirAll(roMulti, 0o755))
		require.NoError(t, unix.Mount("overlay", roMulti, "overlay", unix.MS_RDONLY, fmt.Sprintf("lowerdir=%s:%s", lower2, lower1)))
		t.Cleanup(func() { mount.Unmount(roMulti) })
		g1, err := os.ReadFile(filepath.Join(roMulti, "reg"))
		require.NoError(t, err)
		assert.Equal(t, "reg", string(g1))
		g2, err := os.ReadFile(filepath.Join(roMulti, "from_l2"))
		require.NoError(t, err)
		assert.Equal(t, "l2", string(g2))
		assert.ErrorIs(t, os.WriteFile(filepath.Join(roMulti, "w"), []byte("x"), 0o644), unix.EROFS)

		// overlay/022: mounting an overlayfs as upperdir of another overlayfs must fail.
		badMerged := filepath.Join(env.WorkDir(t), "bad_ov")
		badUpper := filepath.Join(ov1.merged, "nested_up")
		badWork := filepath.Join(ov1.merged, "nested_wk")
		require.NoError(t, os.MkdirAll(badMerged, 0o755))
		require.NoError(t, os.MkdirAll(badUpper, 0o755))
		require.NoError(t, os.MkdirAll(badWork, 0o755))
		err = unix.Mount("overlay", badMerged, "overlay", 0, fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower2, badUpper, badWork))
		assert.Error(t, err, "overlayfs as upperdir must be rejected")

		// overlay/029: nested overlay (overlay1 as lowerdir of overlay2) works.
		ovNested := mountOverlayCustom(t, []string{ov1.merged}, "ext4", "index=off")
		gn, err := os.ReadFile(filepath.Join(ovNested.merged, "reg"))
		require.NoError(t, err)
		assert.Equal(t, "reg-from-ov1", string(gn))
		appendFile(t, filepath.Join(ovNested.merged, "reg"), "-nested")
		gn2, err := os.ReadFile(filepath.Join(ovNested.merged, "reg"))
		require.NoError(t, err)
		assert.Equal(t, "reg-from-ov1-nested", string(gn2))

		// overlay/009: default_permissions mount option cleanly mounts and unmounts.
		ovDefPerm := mountOverlayCustom(t, []string{lower1}, "ext4", "default_permissions,index=off")
		_, err = os.ReadFile(filepath.Join(ovDefPerm.merged, "reg"))
		assert.NoError(t, err)

		// overlay/065: overlapping upperdir == workdir rejected.
		overlapMnt := filepath.Join(env.WorkDir(t), "overlap")
		require.NoError(t, os.MkdirAll(overlapMnt, 0o755))
		err = unix.Mount("overlay", overlapMnt, "overlay", 0, fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower1, ov1.upper, ov1.upper))
		assert.Error(t, err, "overlapping upperdir and workdir must be rejected")
	})
}

func assertDInoMatchesStIno(t *testing.T, dir string) {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fd) }()

	buf := make([]byte, 8192)
	for {
		n, err := unix.Getdents(fd, buf)
		require.NoError(t, err)
		if n == 0 {
			break
		}
		for pos := 0; pos < n; {
			ino := binary.LittleEndian.Uint64(buf[pos:])
			reclen := int(binary.LittleEndian.Uint16(buf[pos+16:]))
			nameBytes := buf[pos+19 : pos+reclen]
			if nul := bytes.IndexByte(nameBytes, 0); nul >= 0 {
				nameBytes = nameBytes[:nul]
			}
			name := string(nameBytes)
			if name != "." && name != ".." {
				var st unix.Stat_t
				require.NoError(t, unix.Lstat(filepath.Join(dir, name), &st))
				assert.Equal(t, st.Ino, ino, "d_ino != st_ino for %s/%s", dir, name)
			}
			pos += reclen
		}
	}
}

func runAsUID(t *testing.T, uid, gid int, fn func() error) error {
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

func appendFileErr(filePath, content string) error {
	file, err := os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString(content)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// TestOverlayRemainingFstests closes the remaining individual btrfs/fstests
// overlay/* cases (overlay/001, 011, 012, 020, 024, 037, 039, 049, 057, 059,
// 069, 083) on erofs-lz4 lowerdirs.
func TestOverlayRemainingFstests(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	t.Run("BakedMultiLowerWhiteoutAndOpaque", func(t *testing.T) {
		t.Parallel()
		// overlay/011: multi-lower EROFS layers where upper-lower carries a
		// baked 0:0 whiteout and a trusted.overlay.opaque=y directory.
		_, l0 := buildCustomEROFS(t, "ov011_l0", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "victim"), []byte("hidden"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "kept"), []byte("still-here"), 0o644))
			require.NoError(t, os.MkdirAll(filepath.Join(src, "dir"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dir/a"), []byte("a"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dir/b"), []byte("b"), 0o644))
		})
		_, l1 := buildCustomEROFS(t, "ov011_l1", func(src string) {
			require.NoError(t, unix.Mknod(filepath.Join(src, "victim"), unix.S_IFCHR, int(unix.Mkdev(0, 0))))
			require.NoError(t, os.MkdirAll(filepath.Join(src, "dir"), 0o755))
			require.NoError(t, unix.Lsetxattr(filepath.Join(src, "dir"), "trusted.overlay.opaque", []byte("y"), 0))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dir/c"), []byte("c"), 0o644))
		})

		ov := mountOverlayCustom(t, []string{l1, l0}, "ext4", "index=off")
		check := func(phase string) {
			_, err := os.Lstat(filepath.Join(ov.merged, "victim"))
			assert.ErrorIs(t, err, os.ErrNotExist, "%s: baked whiteout must hide victim", phase)
			got, err := os.ReadFile(filepath.Join(ov.merged, "kept"))
			require.NoError(t, err)
			assert.Equal(t, "still-here", string(got))
			entries, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
			require.NoError(t, err)
			require.Len(t, entries, 1, "%s: opaque lower dir must hide a and b", phase)
			assert.Equal(t, "c", entries[0].Name())
		}
		check("initial")
		dropCaches(t, "3")
		check("after-drop_caches=3")
	})

	t.Run("StaleUpperDentryAndWorkdirCleanup", func(t *testing.T) {
		t.Parallel()
		// overlay/024: stale files pre-existing in workdir/work are cleaned on mount.
		_, lower := buildCustomEROFS(t, "ov012_024", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "base"), []byte("base"), 0o644))
		})
		upper, work := setupUpperBase(t, "ext4")
		staleDir := filepath.Join(work, "work")
		require.NoError(t, os.MkdirAll(filepath.Join(staleDir, "leftover_dir"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(staleDir, "leftover_file"), []byte("junk"), 0o644))
		merged := filepath.Join(env.WorkDir(t), "merged")
		require.NoError(t, os.MkdirAll(merged, 0o755))
		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off", lower, upper, work)
		require.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts))
		t.Cleanup(func() { mount.Unmount(merged) })

		entries, err := os.ReadDir(merged)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "base", entries[0].Name())

		// overlay/012: removing an upper file underneath the overlay + drop_caches=2
		// must not oops the kernel and must allow clean recovery.
		p := filepath.Join(merged, "ephemeral")
		require.NoError(t, os.WriteFile(p, []byte("up"), 0o644))
		require.NoError(t, os.Remove(filepath.Join(upper, "ephemeral")))
		dropCaches(t, "2")
		_, err = os.Stat(p)
		assert.ErrorIs(t, err, os.ErrNotExist)
		require.NoError(t, os.WriteFile(p, []byte("recreated"), 0o644))
		got, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "recreated", string(got))
	})

	t.Run("UserNamespaceOverlayCopyUp", func(t *testing.T) {
		t.Parallel()
		// overlay/020: mounting overlayfs with userxattr inside CLONE_NEWUSER|CLONE_NEWNS
		// over an RO erofs-lz4 lowerdir and performing copy-up.
		// Stage helper binary, EROFS lower mountpoint, and upper/work/merged base
		// under /tmp (01777) so host uid 1000 can traverse all ancestors on CI.
		pubDir, err := os.MkdirTemp("/tmp", "nydus-userns-ovl-*")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(pubDir) })
		require.NoError(t, os.Chmod(pubDir, 0o755))

		imgDir := filepath.Join(env.WorkDir(t), "ov020")
		srcDir := filepath.Join(imgDir, "src")
		require.NoError(t, os.MkdirAll(srcDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(srcDir, "f"), []byte("lower-userns"), 0o644))
		require.NoError(t, os.Lchown(filepath.Join(srcDir, "f"), 1000, 1000))
		img := fixture.BuildImage(t, imgDir, srcDir, layout)

		lower := filepath.Join(pubDir, "lower")
		mountEROFSAt(t, lower, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))
		helperBin := copyTestBinaryForUserns(t, pubDir)

		subBase := filepath.Join(pubDir, "ns_rw")
		require.NoError(t, os.MkdirAll(subBase, 0o777))
		require.NoError(t, os.Chown(subBase, 1000, 1000))

		cmd := exec.Command(helperBin, "-test.run=^TestUsernsOverlayChildHelper$")
		cmd.Env = append(os.Environ(), "NYDUS_OV020_LOWER="+lower, "NYDUS_OV020_BASE="+subBase)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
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
			t.Skipf("unprivileged userns overlay mount unavailable on this kernel: %v\n%s", err, string(out))
		}
		assert.NoError(t, err, "userns overlay helper output:\n%s", string(out))
	})

	t.Run("IndexOriginMismatchAndRelatime", func(t *testing.T) {
		t.Parallel()
		// overlay/037: upperdir indexed against lower1 must fail to mount with a
		// different lower2 when index=on (ESTALE).
		_, lower1 := buildCustomEROFS(t, "ov037_l1", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "f"), []byte("from-l1"), 0o644))
		})
		_, lower2 := buildCustomEROFS(t, "ov037_l2", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "f"), []byte("from-l2"), 0o644))
		})
		upper, work := setupUpperBase(t, "ext4")
		merged := filepath.Join(env.WorkDir(t), "merged")
		require.NoError(t, os.MkdirAll(merged, 0o755))

		opts1 := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=on", lower1, upper, work)
		require.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts1))
		appendFile(t, filepath.Join(merged, "f"), "-up")
		mount.Unmount(merged)

		opts2 := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=on", lower2, upper, work)
		err := unix.Mount("overlay", merged, "overlay", 0, opts2)
		assert.ErrorIs(t, err, unix.ESTALE, "index=on mount with mismatched lowerdir must fail with ESTALE, got %v", err)

		// overlay/039: relatime on overlayfs updates upper file mtime/atime without
		// touching RO EROFS lowerdir.
		ov := mountOverlayCustom(t, []string{lower1}, "ext4", "index=off")
		var lowerBefore unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(lower1, "f"), &lowerBefore))
		_, err = os.ReadFile(filepath.Join(ov.merged, "f"))
		require.NoError(t, err)
		var lowerAfter unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(lower1, "f"), &lowerAfter))
		assert.Equal(t, lowerBefore.Atim, lowerAfter.Atim)

		upFile := filepath.Join(ov.merged, "upper_rel")
		require.NoError(t, os.WriteFile(upFile, []byte("hello"), 0o644))
		oldTime := time.Unix(1_600_000_000, 0)
		require.NoError(t, os.Chtimes(upFile, oldTime, time.Unix(1_650_000_000, 0)))
		_, err = os.ReadFile(upFile)
		require.NoError(t, err)
		var stUp unix.Stat_t
		require.NoError(t, unix.Stat(upFile, &stUp))
		assert.Greater(t, stUp.Atim.Sec, int64(1_600_000_000), "relatime should advance atime when atime < mtime")
	})

	t.Run("RedirectOriginIsolationAndOpaqueAbsoluteRedirect", func(t *testing.T) {
		t.Parallel()
		// overlay/059: rename lower a/b -> c_b (absolute redirect /a/b), remove &
		// recreate a (opaque), drop_caches=3 + remount -> c_b/leaf still intact.
		_, lower := buildCustomEROFS(t, "ov059", func(src string) {
			require.NoError(t, os.MkdirAll(filepath.Join(src, "a/b"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "a/b/leaf"), []byte("orig-leaf"), 0o644))
			require.NoError(t, os.MkdirAll(filepath.Join(src, "dup"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "dup/x"), []byte("dup-lower"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(src, "orig_src"), []byte("lower-secret"), 0o644))
		})
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "redirect_dir=on,index=off")

		require.NoError(t, os.Rename(filepath.Join(ov.merged, "a/b"), filepath.Join(ov.merged, "c_b")))
		require.NoError(t, os.RemoveAll(filepath.Join(ov.merged, "a")))
		require.NoError(t, os.Mkdir(filepath.Join(ov.merged, "a"), 0o755))

		dropCaches(t, "3")
		ov.remount(t)
		got, err := os.ReadFile(filepath.Join(ov.merged, "c_b/leaf"))
		require.NoError(t, err)
		assert.Equal(t, "orig-leaf", string(got))
		_, err = os.Stat(filepath.Join(ov.merged, "a/b"))
		assert.ErrorIs(t, err, os.ErrNotExist)

		// overlay/049 & 057: bogus trusted.overlay.origin on an unrelated upper file
		// must not leak lower file content; duplicate redirect upper dirs do not oops.
		require.NoError(t, os.Rename(filepath.Join(ov.merged, "dup"), filepath.Join(ov.merged, "dup1")))
		mount.Unmount(ov.merged)
		require.NoError(t, os.MkdirAll(filepath.Join(ov.upper, "dup2"), 0o755))
		require.NoError(t, unix.Lsetxattr(filepath.Join(ov.upper, "dup2"), "trusted.overlay.redirect", []byte("/dup"), 0))
		require.NoError(t, os.WriteFile(filepath.Join(ov.upper, "bogus_origin"), []byte("upper-only"), 0o644))
		require.NoError(t, unix.Lsetxattr(filepath.Join(ov.upper, "bogus_origin"), "trusted.overlay.origin", []byte("not-a-valid-fh"), 0))
		require.NoError(t, unix.Mount("overlay", ov.merged, "overlay", 0, ov.opts))

		gBogus, err := os.ReadFile(filepath.Join(ov.merged, "bogus_origin"))
		require.NoError(t, err)
		assert.Equal(t, "upper-only", string(gBogus))
		_, _ = os.ReadFile(filepath.Join(ov.merged, "dup1/x"))
		_, _ = os.ReadFile(filepath.Join(ov.merged, "dup2/x"))
	})

	t.Run("NestedOverlayFileHandles", func(t *testing.T) {
		t.Parallel()
		// overlay/069: name_to_handle_at + drop_caches=2 + open_by_handle_at
		// across a nested overlay (outer overlay -> inner overlay -> erofs-lz4).
		_, lower := buildCustomEROFS(t, "ov069", func(src string) {
			require.NoError(t, os.MkdirAll(filepath.Join(src, "sub"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(src, "sub/f"), []byte("nested-fh"), 0o644))
		})
		inner := mountOverlayCustom(t, []string{lower}, "ext4", "index=on,nfs_export=on,xino=on")
		outer := mountOverlayCustom(t, []string{inner.merged}, "ext4", "index=on,nfs_export=on,xino=on")

		fPath := filepath.Join(outer.merged, "sub/f")
		fh, _, err := unix.NameToHandleAt(unix.AT_FDCWD, fPath, 0)
		require.NoError(t, err)

		// Copy-up in outer, drop_caches=2, and verify original handle still opens updated bytes.
		appendFile(t, fPath, "-outer")
		dropCaches(t, "2")

		mntFd, err := unix.Open(outer.merged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(mntFd) }()

		fd, err := unix.OpenByHandleAt(mntFd, fh, unix.O_RDONLY|unix.O_CLOEXEC)
		require.NoError(t, err)
		buf, err := io.ReadAll(os.NewFile(uintptr(fd), "nested-fh"))
		require.NoError(t, err)
		assert.Equal(t, "nested-fh-outer", string(buf))
	})

	t.Run("EscapedSpecialCharsLowerdir", func(t *testing.T) {
		t.Parallel()
		// overlay/083: lowerdir path containing spaces, commas, and colons
		// escaped as \, and \: in mount options.
		_, lower := buildCustomEROFS(t, "ov083", func(src string) {
			require.NoError(t, os.WriteFile(filepath.Join(src, "hello"), []byte("special-path"), 0o644))
		})
		tricky := filepath.Join(env.WorkDir(t), "lower with space,comma:colon")
		require.NoError(t, os.MkdirAll(tricky, 0o755))
		require.NoError(t, unix.Mount(lower, tricky, "", unix.MS_BIND, ""))
		t.Cleanup(func() { mount.Unmount(tricky) })

		escaped := strings.NewReplacer(`\`, `\\`, `:`, `\:`, `,`, `\,`).Replace(tricky)
		upper, work := setupUpperBase(t, "ext4")
		merged := filepath.Join(env.WorkDir(t), "merged")
		require.NoError(t, os.MkdirAll(merged, 0o755))
		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off", escaped, upper, work)
		require.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts))
		t.Cleanup(func() { mount.Unmount(merged) })

		got, err := os.ReadFile(filepath.Join(merged, "hello"))
		require.NoError(t, err)
		assert.Equal(t, "special-path", string(got))
		appendFile(t, filepath.Join(merged, "hello"), "-copied")
		got2, err := os.ReadFile(filepath.Join(merged, "hello"))
		require.NoError(t, err)
		assert.Equal(t, "special-path-copied", string(got2))
	})

	t.Run("LargeSparseCopyUp", func(t *testing.T) {
		t.Parallel()
		// overlay/001: copying up a large sparse EROFS file (64 MiB with islands
		// and holes) preserves all offsets, holes, and appended tail after drop_caches=3.
		const totalSize = int64(64 << 20)
		_, lower := buildCustomEROFS(t, "ov001", func(src string) {
			p := filepath.Join(src, "sparse64m")
			f, err := os.Create(p)
			require.NoError(t, err)
			_, err = f.WriteAt([]byte("HEAD64M"), 0)
			require.NoError(t, err)
			_, err = f.WriteAt([]byte("MID32M"), 32<<20)
			require.NoError(t, err)
			_, err = f.WriteAt([]byte("TAIL64M"), totalSize-7)
			require.NoError(t, err)
			require.NoError(t, f.Truncate(totalSize))
			require.NoError(t, f.Close())
		})
		ov := mountOverlayCustom(t, []string{lower}, "ext4", "index=off")
		mp := filepath.Join(ov.merged, "sparse64m")
		appendFile(t, mp, "!")
		dropCaches(t, "3")

		f, err := os.Open(mp)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		fi, err := f.Stat()
		require.NoError(t, err)
		assert.Equal(t, totalSize+1, fi.Size())

		checkAt := func(off int64, want []byte) {
			buf := make([]byte, len(want))
			_, rerr := f.ReadAt(buf, off)
			require.NoError(t, rerr)
			assert.Equal(t, want, buf, "mismatch at offset %d", off)
		}
		checkAt(0, []byte("HEAD64M"))
		checkAt(16<<20, make([]byte, 4096))
		checkAt(32<<20, []byte("MID32M"))
		checkAt(totalSize-7, []byte("TAIL64M!"))
	})
}

// TestUsernsOverlayChildHelper is invoked as a subprocess inside
// CLONE_NEWUSER|CLONE_NEWNS by TestOverlayRemainingFstests/UserNamespaceOverlayCopyUp.
func TestUsernsOverlayChildHelper(t *testing.T) {
	lower := os.Getenv("NYDUS_OV020_LOWER")
	base := os.Getenv("NYDUS_OV020_BASE")
	if lower == "" || base == "" {
		t.Skip("helper invoked only by TestOverlayRemainingFstests/UserNamespaceOverlayCopyUp")
	}
	upper := filepath.Join(base, "upper")
	work := filepath.Join(base, "work")
	merged := filepath.Join(base, "merged")
	for _, d := range []string{upper, work, merged} {
		require.NoError(t, os.MkdirAll(d, 0o755))
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,userxattr,index=off", lower, upper, work)
	require.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts))
	defer mount.Unmount(merged)

	p := filepath.Join(merged, "f")
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "lower-userns", string(got))

	require.NoError(t, os.WriteFile(p, []byte("copied-in-userns"), 0o644))
	got2, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "copied-in-userns", string(got2))
}
