package kernel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/proc"
)

func TestOverlayNamespace(t *testing.T) {
	t.Parallel()
	for _, b := range overlayLowerBackends {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			b.require(t)
			runOverlayNamespace(t, b)
		})
	}
}

func runOverlayNamespace(t *testing.T, b overlayLowerBackend) {
	_, lower1 := b.buildCustomLower(t, "ns1", func(src string) {
		if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "dir/sub"), 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "reg"), []byte("reg"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir/sub/f"), []byte("sub"), 0o644)) ||
			!assert.NoError(t, os.Symlink("reg", filepath.Join(src, "sym"))) ||
			!assert.NoError(t, unix.Mkfifo(filepath.Join(src, "fifo"), 0o644)) ||
			!assert.NoError(t, unix.Mknod(filepath.Join(src, "cdev"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3)))) ||
			!assert.NoError(t, unix.Mknod(filepath.Join(src, "bdev"), unix.S_IFBLK|0o600, int(unix.Mkdev(1, 0)))) ||
			!assert.NoError(t, os.MkdirAll(filepath.Join(src, "sgid_dir"), 0o777)) ||
			!assert.NoError(t, unix.Chmod(filepath.Join(src, "sgid_dir"), 0o2777)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "sgid_dir/victim"), []byte("v"), 0o666)) {
			t.FailNow()
		}
	})
	_, lower2 := b.buildCustomLower(t, "ns2", func(src string) {
		if !assert.NoError(t, os.WriteFile(filepath.Join(src, "from_l2"), []byte("l2"), 0o644)) {
			t.FailNow()
		}
	})

	t.Run("WhiteoutsRenameGetcwdAndSGID", func(t *testing.T) {
		t.Parallel()
		guardAgainstDropCaches(t, b)
		ov := mountOverlayWith(t, []string{lower1}, "ext4", "index=off,redirect_dir=on")

		for _, name := range []string{"reg", "sym", "fifo", "cdev", "bdev"} {
			if !assert.NoError(t, os.Remove(filepath.Join(ov.merged, name))) {
				t.FailNow()
			}

			_, err := os.Lstat(filepath.Join(ov.merged, name))
			assert.ErrorIs(t, err, os.ErrNotExist)
		}

		assert.ErrorIs(t, unix.Rmdir(filepath.Join(ov.merged, "dir")), unix.ENOTEMPTY)
		dirFD, err := unix.Open(filepath.Join(ov.merged, "dir"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", dirFD))
		_ = unix.Close(dirFD)
		assert.NoError(t, err)
		assert.True(t, strings.HasSuffix(target, "/dir"))

		if !assert.NoError(t, os.Mkdir(filepath.Join(ov.merged, "updir"), 0o755)) ||
			!assert.NoError(t, os.Rename(filepath.Join(ov.merged, "dir/sub/f"), filepath.Join(ov.merged, "updir/f"))) ||
			!assert.NoError(t, os.Remove(filepath.Join(ov.merged, "updir/f"))) {
			t.FailNow()
		}

		entries, err := os.ReadDir(filepath.Join(ov.merged, "updir"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Empty(t, entries)

		if !assert.NoError(t, os.Remove(filepath.Join(ov.merged, "sgid_dir/victim"))) ||
			!assert.NoError(t, proc.RunAsFSID(t, 1000, 2000, func() error {
				return os.WriteFile(filepath.Join(ov.merged, "sgid_dir/victim"), []byte("nonroot"), 0o644)
			})) {
			t.FailNow()
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "sgid_dir/victim"), &st)) {
			t.FailNow()
		}

		assert.EqualValues(t, 1000, st.Uid)
		assert.Zero(t, st.Gid)

		if !assert.NoError(t, os.WriteFile(filepath.Join(ov.merged, "dir/added"), []byte("1"), 0o644)) {
			t.FailNow()
		}

		e1, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Len(t, e1, 2)

		if !assert.NoError(t, os.Remove(filepath.Join(ov.merged, "dir/added"))) {
			t.FailNow()
		}

		e2, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Len(t, e2, 1)

		p := filepath.Join(ov.merged, "updir/xfile")
		if !assert.NoError(t, os.WriteFile(p, []byte("x"), 0o644)) {
			t.FailNow()
		}

		xerr := unix.Lsetxattr(p, "trusted.overlay.opaque", []byte("y"), 0)
		if xerr != nil {
			assert.True(t, errors.Is(xerr, unix.EOPNOTSUPP) || errors.Is(xerr, unix.EPERM))
		} else {
			assert.Equal(t, []byte("y"), fstest.Xattr(t, p, "trusted.overlay.opaque"))
			assert.Equal(t, []byte("y"), fstest.Xattr(t, filepath.Join(ov.upper, "updir/xfile"), "trusted.overlay.overlay.opaque"))
		}

		assert.NoError(t, unix.Lsetxattr(p, "trusted.overlay", []byte("ok"), 0))
		assert.Equal(t, []byte("ok"), fstest.Xattr(t, p, "trusted.overlay"))
	})

	t.Run("SharedLowerMultiLowerNestedAndMountGuards", func(t *testing.T) {
		t.Parallel()
		ov1 := mountOverlayWith(t, []string{lower1}, "ext4", "index=off")
		ov2 := mountOverlayWith(t, []string{lower1}, "ext4", "index=off")
		appendFile(t, filepath.Join(ov1.merged, "reg"), "-from-ov1")

		got2, err := os.ReadFile(filepath.Join(ov2.merged, "reg"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "reg", string(got2))

		roMulti := filepath.Join(env.WorkDir(t), "ro_multi")
		if !assert.NoError(t, os.MkdirAll(roMulti, 0o755)) ||
			!assert.NoError(t, unix.Mount("overlay", roMulti, "overlay", unix.MS_RDONLY, fmt.Sprintf("lowerdir=%s:%s", lower2, lower1))) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(roMulti) })

		g1, err := os.ReadFile(filepath.Join(roMulti, "reg"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "reg", string(g1))

		g2, err := os.ReadFile(filepath.Join(roMulti, "from_l2"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "l2", string(g2))
		assert.ErrorIs(t, os.WriteFile(filepath.Join(roMulti, "w"), []byte("x"), 0o644), unix.EROFS)

		badMerged := filepath.Join(env.WorkDir(t), "bad_ov")
		badUpper := filepath.Join(ov1.merged, "nested_up")
		badWork := filepath.Join(ov1.merged, "nested_wk")
		for _, d := range []string{badMerged, badUpper, badWork} {
			if !assert.NoError(t, os.MkdirAll(d, 0o755)) {
				t.FailNow()
			}
		}

		assert.Error(t, unix.Mount("overlay", badMerged, "overlay", 0, fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower2, badUpper, badWork)))

		ovNested := mountOverlayWith(t, []string{ov1.merged}, "ext4", "index=off")
		gn, err := os.ReadFile(filepath.Join(ovNested.merged, "reg"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "reg-from-ov1", string(gn))
		appendFile(t, filepath.Join(ovNested.merged, "reg"), "-nested")

		gn2, err := os.ReadFile(filepath.Join(ovNested.merged, "reg"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "reg-from-ov1-nested", string(gn2))

		ovDefPerm := mountOverlayWith(t, []string{lower1}, "ext4", "default_permissions,index=off")
		_, err = os.ReadFile(filepath.Join(ovDefPerm.merged, "reg"))
		assert.NoError(t, err)

		overlapMnt := filepath.Join(env.WorkDir(t), "overlap")
		if !assert.NoError(t, os.MkdirAll(overlapMnt, 0o755)) {
			t.FailNow()
		}

		assert.Error(t, unix.Mount("overlay", overlapMnt, "overlay", 0, fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower1, ov1.upper, ov1.upper)))
	})

	t.Run("BakedMultiLowerWhiteoutAndOpaque", func(t *testing.T) {
		t.Parallel()
		_, l0 := b.buildCustomLower(t, "ov_baked_l0", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "victim"), []byte("hidden"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "kept"), []byte("still-here"), 0o644)) ||
				!assert.NoError(t, os.MkdirAll(filepath.Join(src, "dir"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir/a"), []byte("a"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir/b"), []byte("b"), 0o644)) {
				t.FailNow()
			}
		})
		_, l1 := b.buildCustomLower(t, "ov_baked_l1", func(src string) {
			if !assert.NoError(t, unix.Mknod(filepath.Join(src, "victim"), unix.S_IFCHR, int(unix.Mkdev(0, 0)))) ||
				!assert.NoError(t, os.MkdirAll(filepath.Join(src, "dir"), 0o755)) ||
				!assert.NoError(t, unix.Lsetxattr(filepath.Join(src, "dir"), "trusted.overlay.opaque", []byte("y"), 0)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir/c"), []byte("c"), 0o644)) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{l1, l0}, "ext4", "index=off")
		check := func() {
			_, err := os.Lstat(filepath.Join(ov.merged, "victim"))
			assert.ErrorIs(t, err, os.ErrNotExist)

			got, err := os.ReadFile(filepath.Join(ov.merged, "kept"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			assert.Equal(t, "still-here", string(got))

			entries, err := os.ReadDir(filepath.Join(ov.merged, "dir"))
			if !assert.NoError(t, err) || !assert.Len(t, entries, 1) {
				t.FailNow()
			}

			assert.Equal(t, "c", entries[0].Name())
		}

		check()
		fstest.DropCaches(t, "3")
		check()
	})

	t.Run("StaleUpperDentryAndWorkdirCleanup", func(t *testing.T) {
		t.Parallel()
		_, lower := b.buildCustomLower(t, "ov_stale", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "base"), []byte("base"), 0o644)) {
				t.FailNow()
			}
		})

		upper, work := setupOverlayUpper(t, "ext4")
		staleDir := filepath.Join(work, "work")
		if !assert.NoError(t, os.MkdirAll(filepath.Join(staleDir, "leftover_dir"), 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(staleDir, "leftover_file"), []byte("junk"), 0o644)) {
			t.FailNow()
		}

		merged := filepath.Join(env.WorkDir(t), "merged")
		if !assert.NoError(t, os.MkdirAll(merged, 0o755)) {
			t.FailNow()
		}

		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off", lower, upper, work)
		if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(merged) })

		entries, err := os.ReadDir(merged)
		if !assert.NoError(t, err) || !assert.Len(t, entries, 1) {
			t.FailNow()
		}

		assert.Equal(t, "base", entries[0].Name())

		p := filepath.Join(merged, "ephemeral")
		if !assert.NoError(t, os.WriteFile(p, []byte("up"), 0o644)) ||
			!assert.NoError(t, os.Remove(filepath.Join(upper, "ephemeral"))) {
			t.FailNow()
		}

		fstest.DropCaches(t, "2")
		_, err = os.Stat(p)
		assert.ErrorIs(t, err, os.ErrNotExist)

		if !assert.NoError(t, os.WriteFile(p, []byte("recreated"), 0o644)) {
			t.FailNow()
		}

		got, err := os.ReadFile(p)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "recreated", string(got))
	})

	t.Run("IndexOriginMismatchAndRelatime", func(t *testing.T) {
		t.Parallel()
		_, idxLower1 := b.buildCustomLower(t, "ov_idx_l1", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "f"), []byte("from-l1"), 0o644)) {
				t.FailNow()
			}
		})

		// Verifying index=on rejects an upperdir mounted against a different
		// lowerdir with ESTALE requires distinct non-null superblock UUIDs.
		if b.hasUUID {
			_, idxLower2 := b.buildCustomLower(t, "ov_idx_l2", func(src string) {
				if !assert.NoError(t, os.WriteFile(filepath.Join(src, "f"), []byte("from-l2"), 0o644)) {
					t.FailNow()
				}
			})

			upper, work := setupOverlayUpper(t, "ext4")
			merged := filepath.Join(env.WorkDir(t), "merged")
			if !assert.NoError(t, os.MkdirAll(merged, 0o755)) {
				t.FailNow()
			}

			opts1 := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=on", idxLower1, upper, work)
			if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts1)) {
				t.FailNow()
			}

			appendFile(t, filepath.Join(merged, "f"), "-up")
			mount.Unmount(merged)

			opts2 := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=on", idxLower2, upper, work)
			assert.ErrorIs(t, unix.Mount("overlay", merged, "overlay", 0, opts2), unix.ESTALE)
		}

		ov := mountOverlayWith(t, []string{idxLower1}, "ext4", "index=off")
		var lowerBefore unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(idxLower1, "f"), &lowerBefore)) {
			t.FailNow()
		}
		if _, err := os.ReadFile(filepath.Join(ov.merged, "f")); !assert.NoError(t, err) {
			t.FailNow()
		}

		var lowerAfter unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(idxLower1, "f"), &lowerAfter)) {
			t.FailNow()
		}

		assert.Equal(t, lowerBefore.Atim, lowerAfter.Atim)

		upFile := filepath.Join(ov.merged, "upper_rel")
		if !assert.NoError(t, os.WriteFile(upFile, []byte("hello"), 0o644)) ||
			!assert.NoError(t, os.Chtimes(upFile, time.Unix(1_600_000_000, 0), time.Unix(1_650_000_000, 0))) {
			t.FailNow()
		}
		if _, err := os.ReadFile(upFile); !assert.NoError(t, err) {
			t.FailNow()
		}

		var stUp unix.Stat_t
		if !assert.NoError(t, unix.Stat(upFile, &stUp)) {
			t.FailNow()
		}

		assert.Greater(t, stUp.Atim.Sec, int64(1_600_000_000))
	})

	t.Run("RedirectOriginIsolationAndOpaqueAbsoluteRedirect", func(t *testing.T) {
		t.Parallel()
		_, lower := b.buildCustomLower(t, "ov_redir", func(src string) {
			if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "a/b"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "a/b/leaf"), []byte("orig-leaf"), 0o644)) ||
				!assert.NoError(t, os.MkdirAll(filepath.Join(src, "dup"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dup/x"), []byte("dup-lower"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "orig_src"), []byte("lower-secret"), 0o644)) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{lower}, "ext4", "redirect_dir=on,index=off")
		if !assert.NoError(t, os.Rename(filepath.Join(ov.merged, "a/b"), filepath.Join(ov.merged, "c_b"))) ||
			!assert.NoError(t, os.RemoveAll(filepath.Join(ov.merged, "a"))) ||
			!assert.NoError(t, os.Mkdir(filepath.Join(ov.merged, "a"), 0o755)) {
			t.FailNow()
		}

		fstest.DropCaches(t, "3")
		ov.remount(t)

		got, err := os.ReadFile(filepath.Join(ov.merged, "c_b/leaf"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "orig-leaf", string(got))

		_, err = os.Stat(filepath.Join(ov.merged, "a/b"))
		assert.ErrorIs(t, err, os.ErrNotExist)

		if !assert.NoError(t, os.Rename(filepath.Join(ov.merged, "dup"), filepath.Join(ov.merged, "dup1"))) {
			t.FailNow()
		}

		mount.Unmount(ov.merged)
		if !assert.NoError(t, os.MkdirAll(filepath.Join(ov.upper, "dup2"), 0o755)) ||
			!assert.NoError(t, unix.Lsetxattr(filepath.Join(ov.upper, "dup2"), "trusted.overlay.redirect", []byte("/dup"), 0)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(ov.upper, "bogus_origin"), []byte("upper-only"), 0o644)) ||
			!assert.NoError(t, unix.Lsetxattr(filepath.Join(ov.upper, "bogus_origin"), "trusted.overlay.origin", []byte("not-a-valid-fh"), 0)) ||
			!assert.NoError(t, unix.Mount("overlay", ov.merged, "overlay", 0, ov.opts)) {
			t.FailNow()
		}

		gotBogus, err := os.ReadFile(filepath.Join(ov.merged, "bogus_origin"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "upper-only", string(gotBogus))
		_, _ = os.ReadFile(filepath.Join(ov.merged, "dup1/x"))
		_, _ = os.ReadFile(filepath.Join(ov.merged, "dup2/x"))
	})

	t.Run("NestedOverlayFileHandles", func(t *testing.T) {
		t.Parallel()
		_, lower := b.buildCustomLower(t, "ov_nested_fh", func(src string) {
			if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "sub"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "sub/f"), []byte("nested-fh"), 0o644)) {
				t.FailNow()
			}
		})

		inner := mountOverlayWith(t, []string{lower}, "ext4", "index=on,nfs_export=on,xino=on")
		outer := mountOverlayWith(t, []string{inner.merged}, "ext4", "index=on,nfs_export=on,xino=on")

		fPath := filepath.Join(outer.merged, "sub/f")
		fh, _, err := unix.NameToHandleAt(unix.AT_FDCWD, fPath, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		appendFile(t, fPath, "-outer")
		fstest.DropCaches(t, "2")

		mntFD, err := unix.Open(outer.merged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(mntFD) }()

		fd, err := unix.OpenByHandleAt(mntFD, fh, unix.O_RDONLY|unix.O_CLOEXEC)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		f := os.NewFile(uintptr(fd), "nested-fh")
		defer func() { _ = f.Close() }()

		buf, err := io.ReadAll(f)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "nested-fh-outer", string(buf))
	})

	t.Run("EscapedSpecialCharsLowerdir", func(t *testing.T) {
		t.Parallel()
		_, lower := b.buildCustomLower(t, "ov_escaped", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "hello"), []byte("special-path"), 0o644)) {
				t.FailNow()
			}
		})

		tricky := filepath.Join(env.WorkDir(t), "lower with space,comma:colon")
		if !assert.NoError(t, os.MkdirAll(tricky, 0o755)) ||
			!assert.NoError(t, unix.Mount(lower, tricky, "", unix.MS_BIND, "")) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(tricky) })

		escaped := strings.NewReplacer(`\`, `\\`, `:`, `\:`, `,`, `\,`).Replace(tricky)
		upper, work := setupOverlayUpper(t, "ext4")
		merged := filepath.Join(env.WorkDir(t), "merged")
		if !assert.NoError(t, os.MkdirAll(merged, 0o755)) {
			t.FailNow()
		}

		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off,redirect_dir=off,xino=off", escaped, upper, work)
		if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(merged) })

		got, err := os.ReadFile(filepath.Join(merged, "hello"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "special-path", string(got))
		appendFile(t, filepath.Join(merged, "hello"), "-copied")

		got2, err := os.ReadFile(filepath.Join(merged, "hello"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "special-path-copied", string(got2))
	})
}
