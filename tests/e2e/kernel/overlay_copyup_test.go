package kernel

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/proc"
)

const (
	fsIocGetFlags = 0x80086601
	fsIocSetFlags = 0x40086602
	fsImmutableFl = 0x00000010
)

func TestOverlayCopyUp(t *testing.T) {
	t.Parallel()
	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)
			runOverlayCopyUp(t, lower)
		})
	}
}

func runOverlayCopyUp(t *testing.T, lower overlayLower) {
	capNetBind := fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0)
	defaultDirACL := fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLUser, Perm: 5, ID: 1000},
		{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLMask, Perm: 5, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: 5, ID: fstest.ACLUndefined},
	})

	_, lowerDir := lower.build(t, "copyup", func(src string) {
		if !assert.NoError(t, os.WriteFile(filepath.Join(src, "base"), []byte("hello-lower"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "mode000"), []byte("secret"), 0o000)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "lockme"), []byte("lock-data"), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "mmapme"), bytes.Repeat([]byte("M"), 8192), 0o644)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(src, "immut_f"), []byte("immut"), 0o644)) ||
			!assert.NoError(t, os.MkdirAll(filepath.Join(src, "immut_d"), 0o755)) {
			t.FailNow()
		}

		capPath := filepath.Join(src, "cap_suid")
		if !assert.NoError(t, os.WriteFile(capPath, []byte("binary-data"), 0o755)) ||
			!assert.NoError(t, unix.Chmod(capPath, 0o4755)) ||
			!assert.NoError(t, unix.Lsetxattr(capPath, "security.capability", capNetBind, 0)) {
			t.FailNow()
		}

		sf, err := os.Create(filepath.Join(src, "sparse"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if _, err = sf.WriteAt([]byte("S0"), 0); !assert.NoError(t, err) {
			t.FailNow()
		}
		if _, err = sf.WriteAt([]byte("S1"), 1<<20); !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.NoError(t, sf.Close()) {
			t.FailNow()
		}

		aclDir := filepath.Join(src, "acl_parent")
		if !assert.NoError(t, os.MkdirAll(aclDir, 0o755)) ||
			!assert.NoError(t, unix.Chmod(aclDir, 0o2755)) ||
			!assert.NoError(t, unix.Lsetxattr(aclDir, "system.posix_acl_default", defaultDirACL, 0)) {
			t.FailNow()
		}

		aclEnforce := filepath.Join(src, "acl_enforce")
		enforceACL := fstest.EncodePOSIXACL([]fstest.ACLEntry{
			{Tag: fstest.ACLUserObj, Perm: 6, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLUser, Perm: 4, ID: 10001},
			{Tag: fstest.ACLGroupObj, Perm: 0, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLMask, Perm: 4, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLOther, Perm: 0, ID: fstest.ACLUndefined},
		})
		if !assert.NoError(t, os.WriteFile(aclEnforce, []byte("acl-lower-secret"), 0o600)) ||
			!assert.NoError(t, unix.Lsetxattr(aclEnforce, "system.posix_acl_access", enforceACL, 0)) {
			t.FailNow()
		}

		aclDefDir := filepath.Join(src, "acl_def_dir")
		defEnforceACL := fstest.EncodePOSIXACL([]fstest.ACLEntry{
			{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLUser, Perm: 6, ID: 10001},
			{Tag: fstest.ACLGroupObj, Perm: 0, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLMask, Perm: 6, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLOther, Perm: 0, ID: fstest.ACLUndefined},
		})
		if !assert.NoError(t, os.MkdirAll(aclDefDir, 0o755)) ||
			!assert.NoError(t, unix.Lsetxattr(aclDefDir, "system.posix_acl_default", defEnforceACL, 0)) {
			t.FailNow()
		}

		if !assert.NoError(t, os.WriteFile(filepath.Join(src, "too_big_for_small_upper"), bytes.Repeat([]byte("Z"), 6<<20), 0o644)) {
			t.FailNow()
		}
	})

	t.Run("PwriteFsyncMode000ROFdAndLocks", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

		fd, err := unix.Open(filepath.Join(ov.merged, "base"), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if _, err = unix.Pwrite(fd, []byte("WORLD"), 0); !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Fsync(fd)) || !assert.NoError(t, unix.Close(fd)) {
			t.FailNow()
		}

		if !assert.NoError(t, os.Chmod(filepath.Join(ov.merged, "mode000"), 0o644)) {
			t.FailNow()
		}

		got, err := os.ReadFile(filepath.Join(ov.merged, "mode000"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "secret", string(got))

		roFD, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(roFD) }()

		rwFD, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if _, err = unix.Pwrite(rwFD, []byte("UPDATED!"), 0); !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Close(rwFD)) {
			t.FailNow()
		}

		buf := make([]byte, 8)
		if _, err = unix.Pread(roFD, buf, 0); !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "UPDATED!", string(buf))

		lfd1, err := unix.Open(filepath.Join(ov.merged, "lockme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(lfd1) }()
		if !assert.NoError(t, unix.Flock(lfd1, unix.LOCK_EX|unix.LOCK_NB)) {
			t.FailNow()
		}

		appendFile(t, filepath.Join(ov.merged, "lockme"), "-copied")

		lfd2, err := unix.Open(filepath.Join(ov.merged, "lockme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(lfd2) }()
		assert.ErrorIs(t, unix.Flock(lfd2, unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK)

		mfd, err := unix.Open(filepath.Join(ov.merged, "mmapme"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		mapped, err := unix.Mmap(mfd, 0, 4096, unix.PROT_READ, unix.MAP_SHARED)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "UPDATED!", string(mapped[:8]))
		if !assert.NoError(t, unix.Munmap(mapped)) || !assert.NoError(t, unix.Close(mfd)) {
			t.FailNow()
		}

		ov.remount(t)
		gotAfter, err := os.ReadFile(filepath.Join(ov.merged, "mmapme"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "UPDATED!", string(gotAfter[:8]))
	})

	t.Run("CapabilitiesSUIDSparseACLAndChattr", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

		capPath := filepath.Join(ov.merged, "cap_suid")
		assert.Equal(t, capNetBind, fstest.Xattr(t, capPath, "security.capability"))
		if !assert.NoError(t, unix.Lsetxattr(capPath, "user.touch", []byte("1"), 0)) {
			t.FailNow()
		}

		assert.Equal(t, capNetBind, fstest.Xattr(t, capPath, "security.capability"))

		if !assert.NoError(t, unix.Chmod(capPath, 0o4777)) ||
			!assert.NoError(t, unix.Lsetxattr(capPath, "security.capability", capNetBind, 0)) {
			t.FailNow()
		}

		err := proc.RunAsFSID(t, 1000, 1000, func() error {
			f, oerr := os.OpenFile(capPath, os.O_WRONLY, 0)
			if oerr != nil {
				return oerr
			}

			_, werr := f.WriteAt([]byte("X"), 0)
			_ = f.Close()

			return werr
		})
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Stat(capPath, &st)) {
			t.FailNow()
		}

		assert.Zero(t, st.Mode&unix.S_ISUID)

		_, xerr := unix.Lgetxattr(capPath, "security.capability", nil)
		assert.ErrorIs(t, xerr, unix.ENODATA)

		spPath := filepath.Join(ov.merged, "sparse")
		appendFile(t, spPath, "END")
		gotSp, err := os.ReadFile(spPath)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "S0", string(gotSp[:2]))
		assert.Equal(t, "S1", string(gotSp[1<<20:1<<20+2]))
		assert.Equal(t, "END", string(gotSp[len(gotSp)-3:]))

		subDir := filepath.Join(ov.merged, "acl_parent/sub")
		if !assert.NoError(t, os.Mkdir(subDir, 0o755)) {
			t.FailNow()
		}

		var dst unix.Stat_t
		if !assert.NoError(t, unix.Stat(subDir, &dst)) {
			t.FailNow()
		}

		assert.NotZero(t, dst.Mode&unix.S_ISGID)
		assert.Equal(t, defaultDirACL, fstest.Xattr(t, subDir, "system.posix_acl_default"))

		for _, rel := range []string{"immut_f", "immut_d"} {
			p := filepath.Join(ov.merged, rel)
			fd, oerr := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, oerr) {
				t.FailNow()
			}

			var flags uint64
			_, _, e1 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocGetFlags, uintptr(unsafe.Pointer(&flags)))
			if e1 == 0 {
				newFlags := flags | fsImmutableFl
				_, _, e2 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocSetFlags, uintptr(unsafe.Pointer(&newFlags)))
				if e2 == 0 {
					assert.Error(t, os.Remove(p))
					_, _, e3 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocSetFlags, uintptr(unsafe.Pointer(&flags)))
					assert.Zero(t, e3)
				}
			}

			_ = unix.Close(fd)
		}
	})

	t.Run("TmpfsUpperACLAndENOSPC", func(t *testing.T) {
		t.Parallel()
		ovTmp := mountOverlayWith(t, []string{lowerDir}, "tmpfs", "index=off")
		assert.Equal(t, defaultDirACL, fstest.Xattr(t, filepath.Join(ovTmp.merged, "acl_parent"), "system.posix_acl_default"))

		ovSmall := mountOverlayWith(t, []string{lowerDir}, "tmpfs-small", "index=off")
		_, err := os.OpenFile(filepath.Join(ovSmall.merged, "too_big_for_small_upper"), os.O_WRONLY|unix.O_APPEND, 0)
		assert.ErrorIs(t, err, unix.ENOSPC)
	})

	t.Run("LargeSparseCopyUp", func(t *testing.T) {
		t.Parallel()
		const totalSize = int64(64 << 20)

		_, sparseLower := lower.build(t, "ov_sparse64m", func(src string) {
			p := filepath.Join(src, "sparse64m")
			f, err := os.Create(p)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("HEAD64M"), 0); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("MID32M"), 32<<20); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("TAIL64M"), totalSize-7); !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.NoError(t, f.Truncate(totalSize)) || !assert.NoError(t, f.Close()) {
				t.FailNow()
			}
		})

		ov := mountOverlayWith(t, []string{sparseLower}, "ext4", "index=off")
		mp := filepath.Join(ov.merged, "sparse64m")
		appendFile(t, mp, "!")
		fstest.DropCaches(t, "3")

		f, err := os.Open(mp)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = f.Close() }()

		fi, err := f.Stat()
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, totalSize+1, fi.Size())

		checkAt := func(off int64, want []byte) {
			buf := make([]byte, len(want))
			_, rerr := f.ReadAt(buf, off)
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}

			assert.Equal(t, want, buf)
		}

		checkAt(0, []byte("HEAD64M"))
		checkAt(16<<20, make([]byte, 4096))
		checkAt(32<<20, []byte("MID32M"))
		checkAt(totalSize-7, []byte("TAIL64M!"))

		// Stream-verify EVERY byte of the 64 MiB sparse file so both 32 MiB
		// holes are confirmed all-zero rather than only sampled.
		buf := make([]byte, 1<<20)
		zeroBuf := make([]byte, 1<<20)
		for off := int64(0); off < totalSize+1; off += int64(len(buf)) {
			n := int(min(int64(len(buf)), totalSize+1-off))
			if _, rerr := io.ReadFull(io.NewSectionReader(f, off, int64(n)), buf[:n]); !assert.NoError(t, rerr) {
				t.FailNow()
			}
			// Mask out the three non-zero marker ranges before comparing against zeros.
			checkSpan := func(start int64, want []byte) {
				end := start + int64(len(want))
				if end <= off || start >= off+int64(n) {
					return
				}
				lo := max(start, off)
				hi := min(end, off+int64(n))
				assert.Equal(t, want[lo-start:hi-start], buf[lo-off:hi-off])
				clear(buf[lo-off : hi-off])
			}
			checkSpan(0, []byte("HEAD64M"))
			checkSpan(32<<20, []byte("MID32M"))
			checkSpan(totalSize-7, []byte("TAIL64M!"))
			assert.True(t, bytes.Equal(buf[:n], zeroBuf[:n]), "non-zero byte inside sparse hole at offset %d", off)
		}

		// Lower file must remain untouched after upper copy-up.
		lowerFile, lerr := os.Open(filepath.Join(sparseLower, "sparse64m"))
		if !assert.NoError(t, lerr) {
			t.FailNow()
		}
		defer func() { _ = lowerFile.Close() }()
		lfi, lerr := lowerFile.Stat()
		if assert.NoError(t, lerr) {
			assert.Equal(t, totalSize, lfi.Size())
		}
		tailBuf := make([]byte, 7)
		if _, lerr := lowerFile.ReadAt(tailBuf, totalSize-7); assert.NoError(t, lerr) {
			assert.Equal(t, []byte("TAIL64M"), tailBuf)
		}
	})

	// Modeled on upstream fstests overlay/001: copy-up of sparse files across
	// the 4 GiB boundary (<4 GiB, =4 GiB, >4 GiB) on both FUSE and Kernel EROFS
	// lowers, verifying upper data and lower immutability. Uses the chunk-based
	// erofs-none layout so 4 GiB holes encode as EROFS_NULL_ADDR without
	// compressing or decompressing gigabytes of zeros during build or copy-up.
	t.Run("FourGiBBoundaryCopyUp", func(t *testing.T) {
		t.Parallel()
		const fourGiB = int64(4 << 30)
		var sfs unix.Statfs_t
		if err := unix.Statfs(env.WorkDir(t), &sfs); err == nil {
			avail := sfs.Bavail * uint64(sfs.Bsize)
			if avail < uint64(6<<30) {
				env.Skipf(t, "need >= 6 GiB free for 4 GiB copy-up (have %d MiB)", avail>>20)
			}
		}

		cases := []struct {
			name   string
			size   int64
			midOff int64
		}{
			{name: "under_4g", size: fourGiB - 4096, midOff: 2 << 30},
			{name: "exact_4g", size: fourGiB, midOff: 2 << 30},
			{name: "over_4g", size: fourGiB + 4096, midOff: fourGiB - 4},
		}

		workDir := filepath.Join(env.WorkDir(t), "ov_4g_copyup")
		srcDir := filepath.Join(workDir, "src")
		if !assert.NoError(t, os.MkdirAll(srcDir, 0o755)) {
			t.FailNow()
		}
		for _, tc := range cases {
			p := filepath.Join(srcDir, tc.name)
			f, err := os.Create(p)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("HEAD4G!!"), 0); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("MID4G!!!"), tc.midOff); !assert.NoError(t, err) {
				t.FailNow()
			}
			if _, err = f.WriteAt([]byte("TAIL4G!!"), tc.size-8); !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.NoError(t, f.Truncate(tc.size)) || !assert.NoError(t, f.Close()) {
				t.FailNow()
			}
		}
		img := fixture.BuildImage(t, workDir, srcDir, fixture.MustLayout(t, "erofs-none"))
		bigLower := lower.mount(t, img)

		// Copy up each size sequentially and remove the upper copy immediately
		// after verification so peak upper disk usage stays bounded to ~4 GiB.
		for _, tc := range cases {
			ov := mountOverlayWith(t, []string{bigLower}, "ext4", "index=off")
			mp := filepath.Join(ov.merged, tc.name)
			appendFile(t, mp, "!")
			fstest.DropCaches(t, "3")

			f, err := os.Open(mp)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			fi, err := f.Stat()
			if assert.NoError(t, err) {
				assert.Equal(t, tc.size+1, fi.Size(), tc.name)
			}
			checkAt := func(off int64, want []byte) {
				buf := make([]byte, len(want))
				_, rerr := f.ReadAt(buf, off)
				if assert.NoError(t, rerr, "%s@%d", tc.name, off) {
					assert.Equal(t, want, buf, "%s@%d", tc.name, off)
				}
			}
			checkAt(0, []byte("HEAD4G!!"))
			checkAt(1<<30, make([]byte, 4096))
			checkAt(tc.midOff, []byte("MID4G!!!"))
			checkAt(tc.size-8, []byte("TAIL4G!!!"))
			assert.NoError(t, f.Close())

			// Confirm the lower file is untouched.
			lf, lerr := os.Open(filepath.Join(bigLower, tc.name))
			if assert.NoError(t, lerr) {
				lfi, serr := lf.Stat()
				if assert.NoError(t, serr) {
					assert.Equal(t, tc.size, lfi.Size(), tc.name)
				}
				tail := make([]byte, 8)
				if _, rerr := lf.ReadAt(tail, tc.size-8); assert.NoError(t, rerr) {
					assert.Equal(t, []byte("TAIL4G!!"), tail, tc.name)
				}
				assert.NoError(t, lf.Close())
			}

			// Reclaim upper file space before copying up the next 4 GiB file.
			mount.Unmount(ov.merged)
			_ = os.Remove(filepath.Join(ov.upper, tc.name))
		}
	})

	t.Run("UserNamespaceOverlayCopyUp", func(t *testing.T) {
		t.Parallel()
		pubDir, err := os.MkdirTemp("/tmp", "nydus-userns-ovl-*")
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		t.Cleanup(func() { _ = os.RemoveAll(pubDir) })
		if !assert.NoError(t, os.Chmod(pubDir, 0o755)) {
			t.FailNow()
		}

		imgDir := filepath.Join(env.WorkDir(t), "ov_userns")
		srcDir := filepath.Join(imgDir, "src")
		if !assert.NoError(t, os.MkdirAll(srcDir, 0o755)) ||
			!assert.NoError(t, os.WriteFile(filepath.Join(srcDir, "f"), []byte("lower-userns"), 0o644)) ||
			!assert.NoError(t, os.Lchown(filepath.Join(srcDir, "f"), 1000, 1000)) {
			t.FailNow()
		}

		img := fixture.BuildImage(t, imgDir, srcDir, fixture.MustLayout(t, overlayLowerLayout))
		lowerSrc := lower.mount(t, img)
		usernsLower := filepath.Join(pubDir, "lower")
		if !assert.NoError(t, os.MkdirAll(usernsLower, 0o755)) ||
			!assert.NoError(t, unix.Mount(lowerSrc, usernsLower, "", unix.MS_BIND, "")) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(usernsLower) })
		helperBin := copyTestBinaryForUserns(t, pubDir)

		subBase := filepath.Join(pubDir, "ns_rw")
		if !assert.NoError(t, os.MkdirAll(subBase, 0o777)) ||
			!assert.NoError(t, os.Chown(subBase, 1000, 1000)) {
			t.FailNow()
		}

		cmd := exec.Command(helperBin, "-test.run=^TestUsernsOverlayChildHelper$")
		cmd.Env = append(os.Environ(), "NYDUS_USERNS_OVL_LOWER="+usernsLower, "NYDUS_USERNS_OVL_BASE="+subBase)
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
			env.Skipf(t, "unprivileged userns overlay mount unavailable: %v (%s)", err, string(out))
		}

		assert.NoError(t, err)
	})

	t.Run("POSIXACLEnforcementAcrossCopyUp", func(t *testing.T) {
		t.Parallel()
		ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
		p := filepath.Join(ov.merged, "acl_enforce")

		// Before copy-up: UID 10001 is granted read by lower POSIX ACL; UID 10002 is denied.
		assert.NoError(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			assert.Equal(t, "acl-lower-secret", string(data))
			return nil
		}))
		assert.ErrorIs(t, proc.RunAsFSID(t, 10002, 10002, func() error {
			_, err := os.ReadFile(p)
			return err
		}), unix.EACCES)

		// chmod(0600) triggers copy-up and clears ACL_MASK to ---, revoking UID 10001.
		if !assert.NoError(t, os.Chmod(p, 0o600)) {
			t.FailNow()
		}
		assert.ErrorIs(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			_, err := os.ReadFile(p)
			return err
		}), unix.EACCES)

		fstest.DropCaches(t, "3")
		assert.ErrorIs(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			_, err := os.ReadFile(p)
			return err
		}), unix.EACCES)

		// New file created under lower dir with default ACL inherits u:10001 access
		// while still denying unrelated UID 10002.
		inherited := filepath.Join(ov.merged, "acl_def_dir", "child")
		if !assert.NoError(t, os.WriteFile(inherited, []byte("from-default-acl"), 0o640)) {
			t.FailNow()
		}
		assert.NoError(t, proc.RunAsFSID(t, 10001, 10001, func() error {
			data, err := os.ReadFile(inherited)
			if err != nil {
				return err
			}
			assert.Equal(t, "from-default-acl", string(data))
			return nil
		}))
		assert.ErrorIs(t, proc.RunAsFSID(t, 10002, 10002, func() error {
			_, err := os.ReadFile(inherited)
			return err
		}), unix.EACCES)
	})
}

func TestUsernsOverlayChildHelper(t *testing.T) {
	lower := os.Getenv("NYDUS_USERNS_OVL_LOWER")
	base := os.Getenv("NYDUS_USERNS_OVL_BASE")
	if lower == "" || base == "" {
		return
	}

	upper := filepath.Join(base, "upper")
	work := filepath.Join(base, "work")
	merged := filepath.Join(base, "merged")
	for _, d := range []string{upper, work, merged} {
		if !assert.NoError(t, os.MkdirAll(d, 0o755)) {
			t.FailNow()
		}
	}

	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,userxattr,index=off", lower, upper, work)
	if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
		t.FailNow()
	}

	defer mount.Unmount(merged)

	p := filepath.Join(merged, "f")
	got, err := os.ReadFile(p)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Equal(t, "lower-userns", string(got))

	if !assert.NoError(t, os.WriteFile(p, []byte("copied-in-userns"), 0o644)) {
		t.FailNow()
	}

	got2, err := os.ReadFile(p)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Equal(t, "copied-in-userns", string(got2))
}
