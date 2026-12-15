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
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, tw.Close())

	return buf.Bytes()
}

func writeTarReg(t *testing.T, tw *tar.Writer, name string, body []byte, mtime time.Time) {
	t.Helper()
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     name,
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(body)),
		ModTime:  mtime,
	}))
	_, err := tw.Write(body)
	require.NoError(t, err)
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

	compBig, randBig := bigTestPayloads(29)
	l0Frag := bytes.Repeat([]byte("l0-frag-"), 600)
	l1Frag := bytes.Repeat([]byte("l1-frag-"), 700)
	l2Frag := bytes.Repeat([]byte("l2-frag-"), 800)

	l0 := buildTarBytes(t, func(tw *tar.Writer) {
		for _, d := range []string{"usr/", "usr/bin/", "lower_dir/"} {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}))
		}
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin", Mode: 0o777, ModTime: mtime}))

		writeTarReg(t, tw, "usr/bin/base_tool", l0Frag, mtime)
		writeTarReg(t, tw, "usr/bin/obsolete", []byte("bye"), mtime)
		writeTarReg(t, tw, "big_comp.bin", compBig, mtime)
		writeTarReg(t, tw, "hl1", l0Frag, mtime)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "hl2", Typeflag: tar.TypeLink, Linkname: "hl1", Mode: 0o644, ModTime: mtime}))
		writeTarReg(t, tw, "lower_dir/item", []byte("inside-lower-dir"), mtime)
	})

	l1 := buildTarBytes(t, func(tw *tar.Writer) {
		writeTarReg(t, tw, "usr/bin/upper_tool", l1Frag, mtime)
		writeTarReg(t, tw, "usr/bin/.wh.obsolete", nil, mtime)
		writeTarReg(t, tw, "big_rand.bin", randBig, mtime)
	})

	l2 := buildTarBytes(t, func(tw *tar.Writer) {
		writeTarReg(t, tw, "layer2_frag.txt", l2Frag, mtime)
	})

	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			assert := assert.New(t)
			require := require.New(t)
			lower.require(t)

			work := env.WorkDir(t)
			blobDir := filepath.Join(work, "blobs")
			require.NoError(os.MkdirAll(blobDir, 0o755))

			var blobs []string
			for i, data := range [][]byte{l0, l1, l2} {
				b, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, fmt.Sprintf("l%d.boot", i)), bytes.NewReader(data), layout)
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
			ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")

			for rel, want := range map[string][]byte{
				"bin/base_tool":      l0Frag,
				"usr/bin/upper_tool": l1Frag,
				"layer2_frag.txt":    l2Frag,
			} {
				got, err := os.ReadFile(filepath.Join(ov.merged, rel))
				if assert.NoError(err, rel) {
					assert.Equal(want, got, rel)
				}
			}

			_, err := os.Lstat(filepath.Join(ov.merged, "usr/bin/obsolete"))
			assert.ErrorIs(err, os.ErrNotExist)

			for _, tc := range []struct {
				name string
				want []byte
			}{
				{name: "big_comp.bin", want: compBig},
				{name: "big_rand.bin", want: randBig},
			} {
				t.Run("DirectIO/"+tc.name, func(t *testing.T) {
					ov.assertReadOnlyDirectIO(
						t, tc.name, tc.want,
						[]int{0, 60 * 1024, 64 * 1024, 128 * 1024},
						mount.TraitsOf(lower.adapter).Daemonless,
					)
				})
			}

			srcPath := filepath.Join(ov.merged, "big_comp.bin")
			dstPath := filepath.Join(ov.merged, "copied_from_multi_lower.bin")
			if !copyFileRange(t, srcPath, dstPath, len(compBig)) {
				sendfileRange(t, srcPath, dstPath, 0, len(compBig))
			}

			fstest.DropCaches(t, "3")
			gotCopied, err := os.ReadFile(dstPath)
			assert.NoError(err)
			assert.True(bytes.Equal(compBig, gotCopied))
			_, stErr := os.Lstat(filepath.Join(ov.upper, "big_comp.bin"))
			assert.ErrorIs(stErr, os.ErrNotExist)

			appendFile(t, filepath.Join(ov.merged, "hl1"), "-mutated")
			gotHL1, err := os.ReadFile(filepath.Join(ov.merged, "hl1"))
			assert.NoError(err)
			assert.Equal(slices.Concat(l0Frag, []byte("-mutated")), gotHL1)

			gotHL2, err := os.ReadFile(filepath.Join(ov.merged, "hl2"))
			assert.NoError(err)
			assert.Equal(l0Frag, gotHL2)

			ovNoRedir := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off,redirect_dir=off")
			assert.ErrorIs(os.Rename(filepath.Join(ovNoRedir.merged, "lower_dir"), filepath.Join(ovNoRedir.merged, "renamed_dir")), unix.EXDEV)
		})
	}
}

// TestFUSENoXattrWithOverlay verifies that a zero-xattr image (which sets
// trusted.nydus.no_xattr=1) works cleanly as an OverlayFS lowerdir.
func TestFUSENoXattrWithOverlay(t *testing.T) {
	t.Parallel()
	assert := assert.New(t)
	fuseLower.require(t)

	_, lowerDir := fuseLower.build(t, "fuse_noxattr", func(src string) {
		require.NoError(t, os.WriteFile(filepath.Join(src, "plain.txt"), []byte("no-xattrs-here"), 0o644))
	})

	n, err := unix.Llistxattr(filepath.Join(lowerDir, "plain.txt"), nil)
	assert.NoError(err)
	assert.Zero(n)
	_, err = unix.Lgetxattr(filepath.Join(lowerDir, "plain.txt"), "user.missing", nil)
	assert.ErrorIs(err, unix.EOPNOTSUPP)

	ov := mountOverlayWith(t, []string{lowerDir}, "ext4", "index=off")
	p := filepath.Join(ov.merged, "plain.txt")
	n, err = unix.Llistxattr(p, nil)
	assert.NoError(err)
	assert.Zero(n)
	got, err := os.ReadFile(p)
	assert.NoError(err)
	assert.Equal("no-xattrs-here", string(got))

	assert.NoError(unix.Lsetxattr(p, "user.added", []byte("from-upper"), 0))
	assert.Equal([]byte("from-upper"), fstest.Xattr(t, p, "user.added"))

	capNetBind := fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0)
	assert.NoError(unix.Lsetxattr(p, "security.capability", capNetBind, 0))
	assert.Equal(capNetBind, fstest.Xattr(t, p, "security.capability"))

	fstest.DropCaches(t, "3")
	assert.Equal([]byte("from-upper"), fstest.Xattr(t, p, "user.added"))
	assert.Equal(capNetBind, fstest.Xattr(t, p, "security.capability"))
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
			assert := assert.New(t)
			require := require.New(t)
			lower.require(t)

			_, mnt := lower.build(t, "idmap", func(src string) {
				p := filepath.Join(src, "owned")
				require.NoError(os.WriteFile(p, []byte("idmap-ok"), 0o644))
				require.NoError(os.Lchown(p, 1000, 2000))
			})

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
			require.NoError(err)
			stdout, err := cmd.StdoutPipe()
			require.NoError(err)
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
			require.NoError(err)
			defer func() { _ = unix.Close(usernsFD) }()

			treeFD, err := unix.OpenTree(unix.AT_FDCWD, mnt, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
			if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
				t.Skipf("open_tree(OPEN_TREE_CLONE) unsupported on this kernel: %v", err)
			}
			require.NoError(err)
			defer func() { _ = unix.Close(treeFD) }()

			attr := &unix.MountAttr{
				Attr_set:  unix.MOUNT_ATTR_IDMAP,
				Userns_fd: uint64(usernsFD),
			}
			if err := unix.MountSetattr(treeFD, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
				if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
					t.Skipf("MOUNT_ATTR_IDMAP unsupported on %s on this kernel: %v", lower.name, err)
				}
				require.NoError(err)
			}

			target := filepath.Join(env.WorkDir(t), "idmapped")
			require.NoError(os.MkdirAll(target, 0o755))
			require.NoError(unix.MoveMount(treeFD, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH))
			t.Cleanup(func() { mount.Unmount(target) })

			var st unix.Stat_t
			require.NoError(unix.Lstat(filepath.Join(target, "owned"), &st))
			assert.Equal(uint32(101000), st.Uid)
			assert.Equal(uint32(202000), st.Gid)

			data, err := os.ReadFile(filepath.Join(target, "owned"))
			assert.NoError(err)
			assert.Equal("idmap-ok", string(data))
		})
	}
}
