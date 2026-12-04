package kernel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	overlayDropStressDuration = 5 * time.Second
	overlayDropInterval       = 40 * time.Millisecond
)

func TestOverlayCacheEviction(t *testing.T) {
	for _, b := range overlayLowerBackends {
		t.Run(b.name, func(t *testing.T) {
			b.require(t)
			runOverlayCacheEviction(t, b)
		})
	}
}

func runOverlayCacheEviction(t *testing.T, b overlayLowerBackend) {
	t.Run("XinoStInoAndDInoAfterDropCaches", func(t *testing.T) {
		_, lower1 := b.buildCustomLower(t, "l1", func(src string) {
			if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "dir1/sub"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir1/file1"), []byte("lower1-data"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "dir1/sub/deep"), []byte("deep-data"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "stay"), []byte("pure-lower"), 0o644)) {
				t.FailNow()
			}
		})
		_, lower2 := b.buildCustomLower(t, "l2", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "layer2_file"), []byte("lower2-data"), 0o644)) {
				t.FailNow()
			}
		})

		// On a null-UUID lower fs (FUSE), overlayfs requires index=on to enable
		// lower origin decoding (fs/overlayfs/super.c:ovl_lower_uuid_ok).
		xinoOpts := "xino=on,redirect_dir=on"
		if !b.hasUUID {
			xinoOpts = "index=on,xino=on,redirect_dir=on"
		}
		ov := mountOverlayWith(t, []string{lower1}, "ext4", xinoOpts)
		var stFileBefore, stDirBefore unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir1/file1"), &stFileBefore)) ||
			!assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir1"), &stDirBefore)) {
			t.FailNow()
		}

		assertDirentInos(t, ov.merged)

		appendFile(t, filepath.Join(ov.merged, "dir1/file1"), "-copied")
		if !assert.NoError(t, os.Rename(filepath.Join(ov.merged, "dir1"), filepath.Join(ov.merged, "dir2"))) {
			t.FailNow()
		}

		for _, lvl := range []string{"2", "3"} {
			fstest.DropCaches(t, lvl)
			var stFileAfter, stDirAfter unix.Stat_t
			if !assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir2/file1"), &stFileAfter)) ||
				!assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "dir2"), &stDirAfter)) {
				t.FailNow()
			}

			assert.Equal(t, stFileBefore.Ino, stFileAfter.Ino)
			assert.Equal(t, stDirBefore.Ino, stDirAfter.Ino)
			assertDirentInos(t, ov.merged)
			assertDirentInos(t, filepath.Join(ov.merged, "dir2"))
		}

		ovOff := mountOverlayWith(t, []string{lower2, lower1}, "ext4", "xino=off")
		appendFile(t, filepath.Join(ovOff.merged, "layer2_file"), "-up")
		fstest.DropCaches(t, "2")
		fstest.DropCaches(t, "3")

		seen := map[[2]uint64]string{}
		for _, rel := range []string{"stay", "dir1/file1", "layer2_file"} {
			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(filepath.Join(ovOff.merged, rel), &st)) {
				t.FailNow()
			}

			key := [2]uint64{st.Dev, st.Ino}
			assert.NotContains(t, seen, key)
			seen[key] = rel
		}

		ovInner := mountOverlayWith(t, []string{lower1}, "ext4", "index=on,nfs_export=on,xino=on")
		ovOuter := mountOverlayWith(t, []string{ovInner.merged}, "ext4", "redirect_dir=on,index=on,xino=on")
		var stNestedBefore unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(ovOuter.merged, "stay"), &stNestedBefore)) {
			t.FailNow()
		}

		appendFile(t, filepath.Join(ovOuter.merged, "stay"), "-nested")
		fstest.DropCaches(t, "2")
		fstest.DropCaches(t, "3")

		var stNestedAfter unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(ovOuter.merged, "stay"), &stNestedAfter)) {
			t.FailNow()
		}

		assert.Equal(t, stNestedBefore.Ino, stNestedAfter.Ino)
	})

	t.Run("HardlinkIdentityAndNlinkAfterDropCaches", func(t *testing.T) {
		_, lower := b.buildCustomLower(t, "hl", func(src string) {
			p := filepath.Join(src, "hl_a")
			if !assert.NoError(t, os.WriteFile(p, []byte("shared-content"), 0o644)) ||
				!assert.NoError(t, os.Link(p, filepath.Join(src, "hl_b"))) ||
				!assert.NoError(t, os.Link(p, filepath.Join(src, "hl_c"))) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{lower}, "ext4", "index=on,xino=on")
		var stA0, stB0, stC0 unix.Stat_t
		if !assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_a"), &stA0)) ||
			!assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_b"), &stB0)) ||
			!assert.NoError(t, unix.Stat(filepath.Join(ov.merged, "hl_c"), &stC0)) ||
			!assert.Equal(t, stA0.Ino, stB0.Ino) ||
			!assert.Equal(t, stA0.Ino, stC0.Ino) {
			t.FailNow()
		}

		assert.EqualValues(t, 3, stA0.Nlink)

		appendFile(t, filepath.Join(ov.merged, "hl_a"), "-updated")
		if !assert.NoError(t, os.Link(filepath.Join(ov.merged, "hl_a"), filepath.Join(ov.merged, "hl_d"))) ||
			!assert.NoError(t, os.Remove(filepath.Join(ov.merged, "hl_b"))) {
			t.FailNow()
		}

		checkLinks := func() {
			for _, name := range []string{"hl_a", "hl_c", "hl_d"} {
				p := filepath.Join(ov.merged, name)
				f, err := os.Open(p)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				var st unix.Stat_t
				statErr := unix.Fstat(int(f.Fd()), &st)
				got, readErr := io.ReadAll(f)
				closeErr := f.Close()
				if !assert.NoError(t, statErr) || !assert.NoError(t, readErr) || !assert.NoError(t, closeErr) {
					t.FailNow()
				}

				assert.Equal(t, stA0.Ino, st.Ino)
				assert.EqualValues(t, 3, st.Nlink)
				assert.Equal(t, "shared-content-updated", string(got))

				// On EROFS (all kernels) and FUSE (Linux < 6.16), also verify immediate
				// cached dentry revalidation on the decoded lower origin before hl_c
				// splices the disconnected dentry (regression guard for FUSE lookup("/")).
				if !fuseDisconnectedEpochBug(b) {
					var st2 unix.Stat_t
					if !assert.NoError(t, unix.Stat(p, &st2)) {
						t.FailNow()
					}

					assert.Equal(t, stA0.Ino, st2.Ino)
				}
			}
		}

		checkLinks()
		fstest.DropCaches(t, "2")
		checkLinks()
		fstest.DropCaches(t, "3")
		checkLinks()
		ov.remount(t)
		fstest.DropCaches(t, "3")
		checkLinks()
	})

	t.Run("ExportFSFileHandlesAfterDropCaches", func(t *testing.T) {
		_, lower1 := b.buildCustomLower(t, "exp1", func(src string) {
			if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "parent/child"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "pure_lower"), []byte("pure-lower"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "to_copyup"), []byte("copyup-base"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "parent/child/moved_file"), []byte("moved-data"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "hl1"), []byte("hl-data"), 0o644)) ||
				!assert.NoError(t, os.Link(filepath.Join(src, "hl1"), filepath.Join(src, "hl2"))) {
				t.FailNow()
			}
		})
		_, lower2 := b.buildCustomLower(t, "exp2", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "upper_lower"), []byte("from-l2"), 0o644)) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{lower1}, "ext4", "index=on,nfs_export=on,redirect_dir=on,xino=on")
		appendFile(t, filepath.Join(ov.merged, "to_copyup"), "-mutated")
		appendFile(t, filepath.Join(ov.merged, "hl1"), "-hlmut")
		if !assert.NoError(t, os.Rename(filepath.Join(ov.merged, "parent"), filepath.Join(ov.merged, "parent_renamed"))) {
			t.FailNow()
		}

		type handleRecord struct {
			rel    string
			want   string
			handle unix.FileHandle
			ino    uint64
		}

		var records []handleRecord
		for _, tc := range []struct{ rel, want string }{
			{rel: "pure_lower", want: "pure-lower"},
			{rel: "to_copyup", want: "copyup-base-mutated"},
			{rel: "hl1", want: "hl-data-hlmut"},
			{rel: "hl2", want: "hl-data-hlmut"},
			{rel: "parent_renamed/child", want: ""},
			{rel: "parent_renamed/child/moved_file", want: "moved-data"},
		} {
			p := filepath.Join(ov.merged, tc.rel)
			h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, p, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			var st unix.Stat_t
			if !assert.NoError(t, unix.Stat(p, &st)) {
				t.FailNow()
			}

			records = append(records, handleRecord{rel: tc.rel, want: tc.want, handle: h, ino: st.Ino})
		}

		decodeAll := func() {
			mfd, err := unix.Open(ov.merged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			defer func() { _ = unix.Close(mfd) }()

			for _, r := range records {
				fd, err := unix.OpenByHandleAt(mfd, r.handle, unix.O_RDONLY|unix.O_CLOEXEC)
				if !assert.NoError(t, err) {
					continue
				}

				f := os.NewFile(uintptr(fd), r.rel)
				var st unix.Stat_t
				if !assert.NoError(t, unix.Fstat(fd, &st)) {
					_ = f.Close()
					t.FailNow()
				}

				assert.Equal(t, r.ino, st.Ino)
				if r.want != "" {
					got, rerr := io.ReadAll(f)
					assert.NoError(t, rerr)
					assert.Equal(t, r.want, string(got))
				}

				_ = f.Close()
			}
		}

		decodeAll()
		fstest.DropCaches(t, "2")
		decodeAll()
		ov.remount(t)
		fstest.DropCaches(t, "3")
		decodeAll()

		// RO multi-lower overlay with nfs_export=on requires distinct non-null
		// superblock UUIDs on the lower layers (ovl_lower_uuid_ok).
		if b.hasUUID {
			roMerged := filepath.Join(env.WorkDir(t), "ro_export")
			if !assert.NoError(t, os.MkdirAll(roMerged, 0o755)) {
				t.FailNow()
			}

			roOpts := fmt.Sprintf("lowerdir=%s:%s,redirect_dir=nofollow,nfs_export=on", lower2, lower1)
			if !assert.NoError(t, unix.Mount("overlay", roMerged, "overlay", unix.MS_RDONLY, roOpts)) {
				t.FailNow()
			}

			t.Cleanup(func() { mount.Unmount(roMerged) })

			h1, _, err := unix.NameToHandleAt(unix.AT_FDCWD, filepath.Join(roMerged, "pure_lower"), 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			h2, _, err := unix.NameToHandleAt(unix.AT_FDCWD, filepath.Join(roMerged, "upper_lower"), 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			fstest.DropCaches(t, "2")
			roMFD, err := unix.Open(roMerged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			defer func() { _ = unix.Close(roMFD) }()

			for _, pair := range []struct {
				handle unix.FileHandle
				want   string
			}{
				{handle: h1, want: "pure-lower"},
				{handle: h2, want: "from-l2"},
			} {
				fd, err := unix.OpenByHandleAt(roMFD, pair.handle, unix.O_RDONLY|unix.O_CLOEXEC)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				f := os.NewFile(uintptr(fd), "ro")
				got, err := io.ReadAll(f)
				_ = f.Close()
				assert.NoError(t, err)
				assert.Equal(t, pair.want, string(got))
			}

			bad := unix.NewFileHandle(0x7f, []byte{0xde, 0xad, 0xbe, 0xef})
			_, err = unix.OpenByHandleAt(roMFD, bad, unix.O_RDONLY|unix.O_CLOEXEC)
			assert.Error(t, err)
		}
	})

	t.Run("EROFSLayoutsMetacopyAndDropCaches", func(t *testing.T) {
		aclBytes := fstest.EncodePOSIXACL([]fstest.ACLEntry{
			{Tag: fstest.ACLUserObj, Perm: 6, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLUser, Perm: 4, ID: 1000},
			{Tag: fstest.ACLGroupObj, Perm: 4, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLMask, Perm: 4, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLOther, Perm: 4, ID: fstest.ACLUndefined},
		})
		capNetBind := fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0)
		compressedData := bytes.Repeat([]byte("nydus-erofs-lz4-metacopy-block-"), 8192)

		_, lower := b.buildCustomLower(t, "layouts", func(src string) {
			if !assert.NoError(t, os.WriteFile(filepath.Join(src, "inline_100b"), bytes.Repeat([]byte("A"), 100), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "lz4_256k"), compressedData, 0o644)) {
				t.FailNow()
			}

			sf, err := os.Create(filepath.Join(src, "sparse_file"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = sf.WriteAt([]byte("HEAD"), 0); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = sf.WriteAt([]byte("MID!"), 64*1024); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = sf.WriteAt([]byte("TAIL"), 128*1024-4); !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.NoError(t, sf.Close()) {
				t.FailNow()
			}

			extPath := filepath.Join(src, "ext_xattr_acl")
			if !assert.NoError(t, os.WriteFile(extPath, []byte("ext-payload"), 0o755)) {
				t.FailNow()
			}

			ts := []unix.Timespec{{Sec: (1 << 31) + 100, Nsec: 123456789}, {Sec: (1 << 31) + 100, Nsec: 123456789}}
			if !assert.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, extPath, ts, 0)) {
				t.FailNow()
			}

			for i := range 3 {
				if !assert.NoError(t, unix.Lsetxattr(extPath, fmt.Sprintf("user.big_%d", i), bytes.Repeat([]byte{byte('0' + i)}, 900), 0)) {
					t.FailNow()
				}
			}
			if !assert.NoError(t, unix.Lsetxattr(extPath, "security.capability", capNetBind, 0)) ||
				!assert.NoError(t, unix.Lsetxattr(extPath, "system.posix_acl_access", aclBytes, 0)) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{lower}, "ext4", "metacopy=on,redirect_dir=on,index=on")

		fstest.DropCaches(t, "2")
		gotLZ4, err := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(compressedData, gotLZ4))
		assert.Equal(t, capNetBind, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "security.capability"))
		assert.Equal(t, aclBytes, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "system.posix_acl_access"))

		for _, name := range []string{"inline_100b", "lz4_256k", "sparse_file", "ext_xattr_acl"} {
			if !assert.NoError(t, os.Chmod(filepath.Join(ov.merged, name), 0o640)) {
				t.FailNow()
			}
		}

		_, mcErr := unix.Lgetxattr(filepath.Join(ov.upper, "lz4_256k"), "trusted.overlay.metacopy", nil)
		assert.NoError(t, mcErr)

		for _, lvl := range []string{"2", "3"} {
			fstest.DropCaches(t, lvl)
			got, rerr := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}

			assert.True(t, bytes.Equal(compressedData, got))
			assert.Equal(t, bytes.Repeat([]byte("1"), 900), fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "user.big_1"))
			assert.Equal(t, capNetBind, fstest.Xattr(t, filepath.Join(ov.merged, "ext_xattr_acl"), "security.capability"))
		}

		ov.remount(t)
		fstest.DropCaches(t, "3")
		appendFile(t, filepath.Join(ov.merged, "lz4_256k"), "TAIL-APPEND")
		appendFile(t, filepath.Join(ov.merged, "inline_100b"), "INLINE-APPEND")
		fstest.DropCaches(t, "3")

		gotFull, err := os.ReadFile(filepath.Join(ov.merged, "lz4_256k"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(append(append([]byte(nil), compressedData...), []byte("TAIL-APPEND")...), gotFull))

		gotLower, err := os.ReadFile(filepath.Join(lower, "lz4_256k"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(compressedData, gotLower))
	})

	t.Run("WhiteoutOpaqueNegDentryAfterDropCaches", func(t *testing.T) {
		_, lower := b.buildCustomLower(t, "wh", func(src string) {
			if !assert.NoError(t, os.MkdirAll(filepath.Join(src, "d"), 0o755)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "d/old1"), []byte("1"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "d/old2"), []byte("2"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "gone1"), []byte("g1"), 0o644)) ||
				!assert.NoError(t, os.WriteFile(filepath.Join(src, "gone2"), []byte("g2"), 0o644)) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{lower}, "ext4", "index=off")

		if !assert.NoError(t, os.Remove(filepath.Join(ov.merged, "gone1"))) ||
			!assert.NoError(t, os.Remove(filepath.Join(ov.merged, "gone2"))) ||
			!assert.NoError(t, os.RemoveAll(filepath.Join(ov.merged, "d"))) ||
			!assert.NoError(t, os.Mkdir(filepath.Join(ov.merged, "d"), 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(ov.merged, "d/fresh"), []byte("new"), 0o644)) {
			t.FailNow()
		}

		_, err := os.Stat(filepath.Join(ov.merged, "gone1"))
		assert.ErrorIs(t, err, os.ErrNotExist)

		for _, phase := range []string{"drop2", "drop3", "remount"} {
			switch phase {
			case "drop2":
				fstest.DropCaches(t, "2")

			case "drop3":
				fstest.DropCaches(t, "3")

			case "remount":
				ov.remount(t)
				fstest.DropCaches(t, "2")
			}

			_, err = os.Stat(filepath.Join(ov.merged, "gone1"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			_, err = os.Stat(filepath.Join(ov.merged, "gone2"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			_, err = os.Stat(filepath.Join(ov.merged, "d/old1"))
			assert.ErrorIs(t, err, os.ErrNotExist)

			got, rerr := os.ReadFile(filepath.Join(ov.merged, "d/fresh"))
			assert.NoError(t, rerr)
			assert.Equal(t, "new", string(got))
		}

		if !assert.NoError(t, os.WriteFile(filepath.Join(ov.merged, "gone1"), []byte("reborn"), 0o644)) {
			t.FailNow()
		}

		fstest.DropCaches(t, "2")
		got, err := os.ReadFile(filepath.Join(ov.merged, "gone1"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "reborn", string(got))
	})

	t.Run("ConcurrentDropCachesStress", func(t *testing.T) {
		_, lower := b.buildCustomLower(t, "stress_ov", func(src string) {
			for i := range 16 {
				p := filepath.Join(src, fmt.Sprintf("f%02d", i))
				if !assert.NoError(t, os.WriteFile(p, bytes.Repeat([]byte{byte('a' + i)}, 16384), 0o644)) {
					t.FailNow()
				}
				if i%4 == 0 && !assert.NoError(t, os.Link(p, filepath.Join(src, fmt.Sprintf("hl%02d", i)))) {
					t.FailNow()
				}
			}
		})

		stressOpts := "index=on,xino=on,redirect_dir=on"
		if fuseDisconnectedEpochBug(b) {
			// On Linux >= 6.16 (through 7.0), fuse_get_dentry() leaves disconnected
			// dentries at d_time=0 < fc->epoch=1, so any overlayfs origin decode
			// after drop_caches permanently fails subsequent revalidations with ESTALE.
			// Setting index=off,xino=off,redirect_dir=off satisfies ovl_allow_offline_changes
			// and disables origin handle decoding for the null-UUID FUSE lowerdir while
			// still stressing concurrent copy-up, reads, xattrs, renames, unlinks, and
			// drop_caches=2/3 without ignoring any errors.
			stressOpts = "index=off,xino=off,redirect_dir=off"
		}
		ov := mountOverlayWith(t, []string{lower}, "ext4", stressOpts)
		ctx, cancel := context.WithTimeout(t.Context(), overlayDropStressDuration)
		defer cancel()

		var wg sync.WaitGroup
		wg.Go(func() {
			tick := time.NewTicker(overlayDropInterval)
			defer tick.Stop()

			for i := 0; ; i++ {
				lvl := "2"
				if i%2 == 1 {
					lvl = "3"
				}

				assert.NoError(t, fstest.WriteDropCaches(lvl))

				select {
				case <-ctx.Done():
					return

				case <-tick.C:
				}
			}
		})

		for id := range 6 {
			wg.Go(func() {
				for iter := 0; ctx.Err() == nil; iter++ {
					target := filepath.Join(ov.merged, fmt.Sprintf("f%02d", (id+iter)%16))
					data, err := os.ReadFile(target)
					if !assert.NoError(t, err) {
						return
					}

					assert.GreaterOrEqual(t, len(data), 16384)

					if iter == 0 {
						f, err := os.OpenFile(filepath.Join(ov.merged, fmt.Sprintf("f%02d", id)), os.O_WRONLY|os.O_APPEND, 0)
						if assert.NoError(t, err) {
							_, werr := f.WriteString("W")
							assert.NoError(t, werr)
							assert.NoError(t, f.Close())
						}
					}

					tmp1 := filepath.Join(ov.merged, fmt.Sprintf("w%d_%d_a", id, iter))
					tmp2 := filepath.Join(ov.merged, fmt.Sprintf("w%d_%d_b", id, iter))
					assert.NoError(t, os.WriteFile(tmp1, []byte("payload"), 0o644))
					assert.NoError(t, unix.Lsetxattr(tmp1, "user.w", []byte("val"), 0))
					assert.NoError(t, os.Rename(tmp1, tmp2))
					assert.NoError(t, os.Remove(tmp2))
				}
			})
		}

		wg.Wait()
	})
}
