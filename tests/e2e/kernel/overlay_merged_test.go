package kernel

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

func buildTarBytes(t *testing.T, write func(tw *tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	write(tw)
	if !assert.NoError(t, tw.Close()) {
		t.FailNow()
	}

	return buf.Bytes()
}

// TestMergedMultiLayerOverlay exercises a real multi-layer merged EROFS image
// (multi-device table, concatenated packed_inode fragments, >64 KiB big
// pclusters, merged-/usr symlink layout, and cross-layer hardlinks) as an
// OverlayFS lowerdir under production `index=off` options, on both Kernel
// EROFS and FUSE.
func TestMergedMultiLayerOverlay(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "tar-erofs-lz4")
	mtime := time.Unix(1700000000, 0)

	compBig := make([]byte, 192*1024)
	for i := range compBig {
		compBig[i] = byte('A' + (i/4096)%26)
	}
	randBig := make([]byte, 192*1024)
	for i := range randBig {
		randBig[i] = byte((uint32(i)*2654435761 + 29) >> 11)
	}
	l0Frag := bytes.Repeat([]byte("l0-frag-"), 600)
	l1Frag := bytes.Repeat([]byte("l1-frag-"), 700)
	l2Frag := bytes.Repeat([]byte("l2-frag-"), 800)

	l0 := buildTarBytes(t, func(tw *tar.Writer) {
		for _, d := range []string{"usr/", "usr/bin/", "lower_dir/"} {
			assert.NoError(t, tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}))
		}
		assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin", Mode: 0o777, ModTime: mtime}))

		writeReg := func(name string, body []byte) {
			assert.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: mtime}))
			_, err := tw.Write(body)
			assert.NoError(t, err)
		}
		writeReg("usr/bin/base_tool", l0Frag)
		writeReg("usr/bin/obsolete", []byte("bye"))
		writeReg("big_comp.bin", compBig)
		writeReg("hl1", l0Frag)
		assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "hl2", Typeflag: tar.TypeLink, Linkname: "hl1", Mode: 0o644, ModTime: mtime}))
		writeReg("lower_dir/item", []byte("inside-lower-dir"))
	})

	l1 := buildTarBytes(t, func(tw *tar.Writer) {
		writeReg := func(name string, body []byte) {
			assert.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: mtime}))
			_, err := tw.Write(body)
			assert.NoError(t, err)
		}
		// Write into canonical `usr/bin/` (accessible through lower `bin -> usr/bin`)
		// and white out `obsolete`, matching real OCI overlayfs diffs.
		writeReg("usr/bin/upper_tool", l1Frag)
		writeReg("usr/bin/.wh.obsolete", nil)
		writeReg("big_rand.bin", randBig)
	})

	l2 := buildTarBytes(t, func(tw *tar.Writer) {
		assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "layer2_frag.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(l2Frag)), ModTime: mtime}))
		_, err := tw.Write(l2Frag)
		assert.NoError(t, err)
	})

	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)

			work := env.WorkDir(t)
			blobDir := filepath.Join(work, "blobs")
			if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
				t.FailNow()
			}
			var blobs []string
			for i, data := range [][]byte{l0, l1, l2} {
				b, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l"+string(rune('0'+i))+".boot"), bytes.NewReader(data), layout)
				blobs = append(blobs, b)
			}
			mergedBoot := filepath.Join(work, "merged.boot")
			env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", mergedBoot}, blobs...)...)

			img := fixture.Image{
				Layout:    layout,
				Bootstrap: mergedBoot,
				BlobDir:   blobDir,
				Blobs:     blobs,
				Merged:    true,
			}
			lowerDir := lower.mount(t, img)
			// Production containerd mounts OverlayFS with `index=off`.
			ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

			// 1. Verify merged tree contents across all 3 devices & concatenated packed_inode.
			gotBase, err := os.ReadFile(filepath.Join(ov.merged, "bin/base_tool"))
			assert.NoError(t, err)
			assert.Equal(t, l0Frag, gotBase)

			gotUpper, err := os.ReadFile(filepath.Join(ov.merged, "usr/bin/upper_tool"))
			assert.NoError(t, err)
			assert.Equal(t, l1Frag, gotUpper)

			gotL2, err := os.ReadFile(filepath.Join(ov.merged, "layer2_frag.txt"))
			assert.NoError(t, err)
			assert.Equal(t, l2Frag, gotL2)

			_, err = os.Lstat(filepath.Join(ov.merged, "usr/bin/obsolete"))
			assert.ErrorIs(t, err, os.ErrNotExist)

			// 2. O_RDONLY | O_DIRECT on uncopied multi-layer big-pcluster files (no copy-up).
			//    Only compressed kernel EROFS lowers may lack O_DIRECT support on
			//    upstream kernels; probe the lower mount independently per file so
			//    FUSE or supported kernels never silently skip on EINVAL.
			isKernelEROFS := mount.TraitsOf(lower.adapter).Daemonless
			for _, tc := range []struct {
				name string
				want []byte
			}{
				{name: "big_comp.bin", want: compBig},
				{name: "big_rand.bin", want: randBig},
			} {
				t.Run("DirectIO/"+tc.name, func(t *testing.T) {
					buf := fstest.AlignedBuffer(t, 16*1024)
					fd, oerr := unix.Open(filepath.Join(ov.merged, tc.name), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
					if isKernelEROFS && errors.Is(oerr, unix.EINVAL) {
						// Kernel z_erofs has no a_ops->direct_IO on compressed inodes;
						// assert the lower mount itself rejects O_DIRECT with EINVAL and
						// that opening via overlay did not trigger a copy-up.
						probeFD, perr := unix.Open(filepath.Join(lowerDir, tc.name), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
						if probeFD >= 0 {
							_ = unix.Close(probeFD)
						}
						assert.ErrorIs(t, perr, unix.EINVAL)
						_, stErr := os.Lstat(filepath.Join(ov.upper, tc.name))
						assert.ErrorIs(t, stErr, os.ErrNotExist)
						return
					}
					if !assert.NoError(t, oerr) {
						t.FailNow()
					}
					fstest.DropCaches(t, "3")
					for _, off := range []int{0, 60 * 1024, 64 * 1024, 128 * 1024} {
						n, rerr := unix.Pread(fd, buf, int64(off))
						if assert.NoError(t, rerr) && assert.Equal(t, len(buf), n) {
							assert.True(t, bytes.Equal(tc.want[off:off+n], buf[:n]))
						}
					}
					assert.NoError(t, unix.Close(fd))

					_, stErr := os.Lstat(filepath.Join(ov.upper, tc.name))
					assert.ErrorIs(t, stErr, os.ErrNotExist, "O_RDONLY|O_DIRECT must not copy up %s", tc.name)
				})
			}

			// 3. copy_file_range (or sendfile fallback when kernel returns EXDEV for
			//    cross-sb lower->upper copy_file_range on Linux 5.12..5.18) from
			//    multi-device lower compressed file to upperdir.
			srcFD, err := unix.Open(filepath.Join(ov.merged, "big_comp.bin"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			dstPath := filepath.Join(ov.merged, "copied_from_multi_lower.bin")
			dstFD, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
			if !assert.NoError(t, err) {
				_ = unix.Close(srcFD)
				t.FailNow()
			}
			var roff, woff int64
			cfrEXDEV := false
			for roff < int64(len(compBig)) {
				n, cerr := unix.CopyFileRange(srcFD, &roff, dstFD, &woff, len(compBig)-int(roff), 0)
				if roff == 0 && errors.Is(cerr, unix.EXDEV) {
					cfrEXDEV = true
					break
				}
				if !assert.NoError(t, cerr) || !assert.Positive(t, n) {
					break
				}
			}
			if cfrEXDEV {
				var sfOff int64
				for sfOff < int64(len(compBig)) {
					n, serr := unix.Sendfile(dstFD, srcFD, &sfOff, len(compBig)-int(sfOff))
					if !assert.NoError(t, serr) || !assert.Positive(t, n) {
						break
					}
				}
			}
			_ = unix.Close(dstFD)
			_ = unix.Close(srcFD)

			fstest.DropCaches(t, "3")
			gotCopied, err := os.ReadFile(dstPath)
			assert.NoError(t, err)
			assert.True(t, bytes.Equal(compBig, gotCopied))
			_, stErr := os.Lstat(filepath.Join(ov.upper, "big_comp.bin"))
			assert.ErrorIs(t, stErr, os.ErrNotExist, "zero-copy read must not copy up lower source")

			// 4. Production index=off semantics:
			//    - Modifying one hardlink copies it up independently (breaks link).
			//    - Renaming a lower directory returns EXDEV unless redirect_dir=on is enabled.
			appendFile(t, filepath.Join(ov.merged, "hl1"), "-mutated")
			gotHL1, err := os.ReadFile(filepath.Join(ov.merged, "hl1"))
			assert.NoError(t, err)
			assert.Equal(t, append(append([]byte{}, l0Frag...), []byte("-mutated")...), gotHL1)

			gotHL2, err := os.ReadFile(filepath.Join(ov.merged, "hl2"))
			assert.NoError(t, err)
			assert.Equal(t, l0Frag, gotHL2, "with index=off, hl2 retains lower data")

			// Test lower dir rename under explicit index=off,redirect_dir=off.
			ovNoRedir := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off,redirect_dir=off")
			assert.ErrorIs(t, os.Rename(filepath.Join(ovNoRedir.merged, "lower_dir"), filepath.Join(ovNoRedir.merged, "renamed_dir")), unix.EXDEV)
		})
	}
}

// TestFUSENoXattrWithOverlay verifies that a zero-xattr image (which sets
// trusted.nydus.no_xattr=1: FUSE returns empty list for listxattr and
// ENOSYS/EOPNOTSUPP for getxattr) works cleanly as an OverlayFS lowerdir:
// lower-only listxattr, reads, copy-ups, and new user.*/security.capability
// xattrs on the upperdir all succeed.
func TestFUSENoXattrWithOverlay(t *testing.T) {
	t.Parallel()
	fuseLower := overlayLower{name: "FUSE", adapter: mount.FUSE{}, hasUUID: false}
	fuseLower.require(t)

	_, lowerDir := fuseLower.build(t, "fuse_noxattr", func(src string) {
		if !assert.NoError(t, os.WriteFile(filepath.Join(src, "plain.txt"), []byte("no-xattrs-here"), 0o644)) {
			t.FailNow()
		}
	})

	// Directly on FUSE mount: listxattr returns empty (matching kernel EROFS),
	// while getxattr keeps the zero-round-trip ENOSYS/EOPNOTSUPP fast path.
	n, lerr := unix.Llistxattr(filepath.Join(lowerDir, "plain.txt"), nil)
	assert.NoError(t, lerr)
	assert.Equal(t, 0, n)
	_, gerr := unix.Lgetxattr(filepath.Join(lowerDir, "plain.txt"), "user.missing", nil)
	assert.ErrorIs(t, gerr, unix.EOPNOTSUPP)

	// Under OverlayFS: lower-only listxattr returns empty, and copy-up + newly
	// set xattrs on upperdir must succeed.
	ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
	p := filepath.Join(ov.merged, "plain.txt")
	n, lerr = unix.Llistxattr(p, nil)
	assert.NoError(t, lerr)
	assert.Equal(t, 0, n)
	got, err := os.ReadFile(p)
	assert.NoError(t, err)
	assert.Equal(t, "no-xattrs-here", string(got))

	assert.NoError(t, unix.Lsetxattr(p, "user.added", []byte("from-upper"), 0))
	assert.Equal(t, []byte("from-upper"), fstest.Xattr(t, p, "user.added"))

	capNetBind := fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0)
	assert.NoError(t, unix.Lsetxattr(p, "security.capability", capNetBind, 0))
	assert.Equal(t, capNetBind, fstest.Xattr(t, p, "security.capability"))

	fstest.DropCaches(t, "3")
	assert.Equal(t, []byte("from-upper"), fstest.Xattr(t, p, "user.added"))
	assert.Equal(t, capNetBind, fstest.Xattr(t, p, "security.capability"))
}

// TestIDMappedMount verifies `open_tree(OPEN_TREE_CLONE)` +
// `mount_setattr(MOUNT_ATTR_IDMAP)` on both Kernel EROFS (Linux >= 6.12) and
// Nydus FUSE (`FUSE_ALLOW_IDMAP`, Linux >= 6.3), skipping cleanly on older
// host kernels.
func TestIDMappedMount(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)

			_, mnt := lower.build(t, "idmap", func(src string) {
				p := filepath.Join(src, "owned")
				if !assert.NoError(t, os.WriteFile(p, []byte("idmap-ok"), 0o644)) ||
					!assert.NoError(t, os.Lchown(p, 1000, 2000)) {
					t.FailNow()
				}
			})

			// Spawn a helper process inside a mapped user namespace so we can
			// pass its `/proc/<pid>/ns/user` fd to `mount_setattr(MOUNT_ATTR_IDMAP)`.
			cmd := exec.Command("/bin/sh", "-c", "echo ready; read _")
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags: unix.CLONE_NEWUSER,
				Credential: &syscall.Credential{Uid: 0, Gid: 0},
				UidMappings: []syscall.SysProcIDMap{
					{ContainerID: 0, HostID: 100000, Size: 65536},
				},
				GidMappings: []syscall.SysProcIDMap{
					{ContainerID: 0, HostID: 200000, Size: 65536},
				},
			}
			stdin, err := cmd.StdinPipe()
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			stdout, err := cmd.StdoutPipe()
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if err := cmd.Start(); err != nil {
				env.Skipf(t, "CLONE_NEWUSER helper unavailable: %v", err)
			}
			defer func() {
				_ = stdin.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}()

			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "ready\n" {
				env.Skipf(t, "CLONE_NEWUSER helper did not become ready: %q (%v)", line, err)
			}

			usernsFD, err := unix.Open(fmt.Sprintf("/proc/%d/ns/user", cmd.Process.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { _ = unix.Close(usernsFD) }()

			treeFD, err := unix.OpenTree(unix.AT_FDCWD, mnt, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
			if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
				t.Skipf("open_tree(OPEN_TREE_CLONE) unsupported on this kernel: %v", err)
			}
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { _ = unix.Close(treeFD) }()

			attr := &unix.MountAttr{
				Attr_set:  unix.MOUNT_ATTR_IDMAP,
				Userns_fd: uint64(usernsFD),
			}
			if err := unix.MountSetattr(treeFD, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
				if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
					t.Skipf("MOUNT_ATTR_IDMAP unsupported on %s on this kernel: %v", lower.name, err)
				}
				assert.NoError(t, err)
				t.FailNow()
			}

			target := filepath.Join(env.WorkDir(t), "idmapped")
			if !assert.NoError(t, os.MkdirAll(target, 0o755)) {
				t.FailNow()
			}
			if !assert.NoError(t, unix.MoveMount(treeFD, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH)) {
				t.FailNow()
			}
			t.Cleanup(func() { mount.Unmount(target) })

			var st unix.Stat_t
			if !assert.NoError(t, unix.Lstat(filepath.Join(target, "owned"), &st)) {
				t.FailNow()
			}
			assert.Equal(t, uint32(101000), st.Uid)
			assert.Equal(t, uint32(202000), st.Gid)

			data, err := os.ReadFile(filepath.Join(target, "owned"))
			assert.NoError(t, err)
			assert.Equal(t, "idmap-ok", string(data))
		})
	}
}
