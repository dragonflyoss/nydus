package tar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/containerd/v2/pkg/archive/tartest"
	contfstest "github.com/containerd/continuity/fs/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// TestMultiLayerTarMergeEROFS tests true multi-layer OCI tar -> erofs-lz4 ->
// nydus merge -> kernel EROFS mount against containerd's sequential
// archive.Apply reference tree (with real whiteout execution).
func TestMultiLayerTarMergeEROFS(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "tar-erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	tc := tartest.TarContext{}.WithUIDGID(0, 0).WithModTime(time.Unix(1700000000, 0))
	mtime := time.Unix(1700000000, 0)

	tarOf := func(t *testing.T, writers ...tartest.WriterToTar) []byte {
		t.Helper()
		b, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(writers...)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		return b
	}

	tarEntries := func(t *testing.T, entries ...tarEntry) []byte {
		t.Helper()
		b, err := writeGoTar(entries...)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		return b
	}

	reg := func(name string, body string, mode int64) tarEntry {
		return tarEntry{
			hdr:  tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body)), ModTime: mtime},
			body: []byte(body),
		}
	}
	dir := func(name string, mode int64) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode, ModTime: mtime}}
	}
	sym := func(name, target string) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: mtime}}
	}
	lnk := func(name, target string) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644, ModTime: mtime}}
	}
	withXattr := func(e tarEntry, kv ...string) tarEntry {
		e.hdr.Format = tar.FormatPAX
		e.hdr.PAXRecords = map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			e.hdr.PAXRecords["SCHILY.xattr."+kv[i]] = kv[i+1]
		}
		return e
	}

	// Build repeated opaque whiteout case from containerd TestRepeatedOpaqueWhiteout (tar_test.go:1470-1526).
	repeatedOpaqueEntries := []tarEntry{dir("dir/", 0o755)}
	for i := range 200 {
		repeatedOpaqueEntries = append(repeatedOpaqueEntries,
			reg(fmt.Sprintf("dir/file%03d", i), fmt.Sprintf("v%d", i), 0o644),
			reg("dir/.wh..wh..opq", "", 0o644),
		)
	}

	// Multi-block (>4KiB) merged directory entries.
	var lowerBigDir, upperBigDir []tarEntry
	lowerBigDir = append(lowerBigDir, dir("bigdir/", 0o755))
	upperBigDir = append(upperBigDir, dir("bigdir/", 0o755))
	for i := range 200 {
		lowerBigDir = append(lowerBigDir, reg(fmt.Sprintf("bigdir/a-%03d-%s", i, strings.Repeat("x", 40)), "lo", 0o644))
	}
	for i := range 50 {
		upperBigDir = append(upperBigDir, reg(fmt.Sprintf("bigdir/.wh.a-%03d-%s", i, strings.Repeat("x", 40)), "", 0o644))
	}
	for i := range 200 {
		upperBigDir = append(upperBigDir, reg(fmt.Sprintf("bigdir/b-%03d-%s", i, strings.Repeat("y", 40)), "hi", 0o644))
	}

	// POSIX ACLs (minimal + extended user 1000 r--).
	aclAccess := string([]byte{
		2, 0, 0, 0, // version 2
		0x01, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff, // ACL_USER_OBJ rw-
		0x02, 0x00, 0x04, 0x00, 0xe8, 0x03, 0x00, 0x00, // ACL_USER 1000 r--
		0x04, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // ACL_GROUP_OBJ r--
		0x10, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // ACL_MASK r--
		0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // ACL_OTHER r--
	})
	capNetBind := string([]byte{1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})

	type mergeCase struct {
		name         string
		layers       [][]byte
		expectReject bool
		checkXattrs  bool
		checkNlink   bool
	}

	cases := []mergeCase{
		// --- Containerd TestBreakouts 2-layer whiteout cases ---
		{
			name: "WhiteoutSymlink",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Symlink("/etc", "localetc")),
				tarOf(t, tc.File(".wh.localetc", []byte{}, 0o644)),
			},
		},
		{
			name: "WhiteoutDirectoryName",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644)),
				tarOf(t, tc.File(".wh.etc/somefile", []byte("keep"), 0o644)),
			},
		},
		{
			name: "WhiteoutRelativePath",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644)),
				tarOf(t, tc.File("dne/../.wh.etc", []byte{}, 0o644)),
			},
		},
		{
			name: "WhiteoutOpaque",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("etc/passwd", []byte("old"), 0o644), tc.File("etc/shadow", []byte("secret"), 0o600)),
				tarOf(t, tc.Dir("etc", 0o755), tc.File("etc/.wh..wh..opq", []byte{}, 0o644), tc.File("etc/group", []byte("new"), 0o644)),
			},
		},
		{
			name: "WhiteoutOpaqueOutOfOrder",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("etc/passwd", []byte("old"), 0o644), tc.File("etc/shadow", []byte("secret"), 0o600)),
				tarOf(t, tc.Dir("etc", 0o755), tc.File("etc/group", []byte("new"), 0o644), tc.File("etc/.wh..wh..opq", []byte{}, 0o644)),
			},
		},
		{
			name: "RepeatedOpaqueWhiteout",
			layers: [][]byte{
				tarEntries(t, dir("dir/", 0o755), reg("dir/oldfile", "stale", 0o644)),
				tarEntries(t, repeatedOpaqueEntries...),
			},
		},
		{
			name: "WhiteoutRootOpaque",
			layers: [][]byte{
				tarEntries(t, dir("a/", 0o755), reg("a/1", "x", 0o644), reg("top", "y", 0o644)),
				tarEntries(t, reg(".wh..wh..opq", "", 0o644), reg("fresh", "z", 0o644)),
			},
		},
		{
			name: "WhiteoutPrefixCollision",
			layers: [][]byte{
				tarEntries(t, dir("dir1/", 0o755), reg("dir1/f", "gone", 0o644), dir("dir1-before/", 0o755), reg("dir1-before/f", "stay", 0o644)),
				tarEntries(t, reg(".wh.dir1", "", 0o644)),
			},
		},
		{
			name: "WhiteoutThenRecreateSameLayer",
			layers: [][]byte{
				tarEntries(t, dir("foo/", 0o755), reg("foo/old", "old1", 0o644)),
				tarEntries(t, reg(".wh.foo", "", 0o644), reg("foo", "new1", 0o600)),
			},
		},
		{
			name: "WhiteoutOnlyAndEmptyLayers",
			layers: [][]byte{
				tarEntries(t, dir("d/", 0o755), reg("d/a", "a", 0o644), reg("d/b", "b", 0o644)),
				make([]byte, 2*512), // empty middle layer
				tarEntries(t, dir("d/", 0o755), reg("d/.wh.a", "", 0o644)),
				make([]byte, 2*512), // empty top layer
			},
		},
		{
			name: "InvalidWhiteoutRootDot",
			layers: [][]byte{
				tarEntries(t, reg("keep", "1", 0o644)),
				tarEntries(t, reg(".wh..", "", 0o644)),
			},
			expectReject: true,
		},
		{
			name: "InvalidWhiteoutRootParent",
			layers: [][]byte{
				tarEntries(t, reg("keep", "1", 0o644)),
				tarEntries(t, reg(".wh...", "", 0o644)),
			},
			expectReject: true,
		},
		{
			name: "InvalidWhiteoutSubdirParent",
			layers: [][]byte{
				tarEntries(t, dir("etc/", 0o755), reg("etc/passwd", "1", 0o644)),
				tarEntries(t, reg("etc/.wh...", "", 0o644)),
			},
			expectReject: true,
		},

		// --- Cross-layer hardlink in standalone OCI tar must be rejected ---
		{
			name: "SymlinkOverrideDirectoryCrossLayerHardlinkRejected",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Dir("/localetc/", 0o755)),
				tarOf(t, tc.Symlink("/etc", "localetc"), tc.Link("/etc/passwd", "/localetc/localpasswd")),
			},
			expectReject: true,
		},
		{
			name: "SymlinkOverrideDirectoryRelativeCrossLayerHardlinkRejected",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Dir("/localetc/", 0o755)),
				tarOf(t, tc.Symlink("../../etc", "localetc"), tc.Link("/etc/passwd", "/localetc/localpasswd")),
			},
			expectReject: true,
		},
		// --- Valid 2-layer symlink overriding directory (without cross-layer hardlink) ---
		{
			name: "SymlinkOverrideDirectory",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Dir("/localetc/", 0o755)),
				tarOf(t, tc.Symlink("/etc", "localetc")),
			},
		},
		{
			name: "DirectoryOverrideSymlink",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Symlink("/etc", "localetc")),
				tarOf(t, tc.Dir("/localetc/", 0o755), tc.File("/localetc/localpasswd", []byte("newdir"), 0o644)),
			},
		},
		{
			name: "DirectoryOverrideSymlinkAndHardlink",
			layers: [][]byte{
				tarOf(t, tc.Dir("etc", 0o755), tc.File("/etc/passwd", []byte("inside"), 0o644), tc.Symlink("etc", "localetc"), tc.Link("/etc/passwd", "/localetc/localpasswd")),
				tarOf(t, tc.Dir("/localetc/", 0o755), tc.File("/localetc/localpasswd", []byte("different"), 0o644)),
			},
		},
		{
			name: "SymlinkToDirCase5",
			layers: [][]byte{
				tarEntries(t, dir("bin/", 0o755), reg("bin/actualbinary", "bin", 0o755), sym("bin/myapp", "actualbinary")),
				tarEntries(t, dir("bin/", 0o755), reg("bin/.wh.myapp", "", 0o644), dir("bin/myapp/", 0o755), reg("bin/myapp/sub", "ok", 0o644)),
			},
		},
		{
			name: "TypeFlipFlop3Layers",
			layers: [][]byte{
				tarEntries(t, dir("a/", 0o755), reg("a/child", "1", 0o644), reg("b", "file1", 0o644), sym("c", "b")),
				tarEntries(t, reg("a", "nowfile", 0o644), dir("b/", 0o750), reg("b/sub", "2", 0o644), dir("c/", 0o755), reg("c/x", "3", 0o644)),
				tarEntries(t, dir("a/", 0o700), reg("a/new", "4", 0o644), reg("b", "file2", 0o600), sym("c", "a/new")),
			},
		},
		{
			name: "SpecialFileReplacements",
			layers: [][]byte{
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "node1", Typeflag: tar.TypeChar, Mode: 0o600, Devmajor: 1, Devminor: 3, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "node2", Typeflag: tar.TypeBlock, Mode: 0o600, Devmajor: 1, Devminor: 0, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "pipe1", Typeflag: tar.TypeFifo, Mode: 0o644, ModTime: mtime}},
				),
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "node1", Typeflag: tar.TypeBlock, Mode: 0o600, Devmajor: 8, Devminor: 1, ModTime: mtime}},
					dir("node2/", 0o755), reg("node2/f", "dirnow", 0o644),
					tarEntry{hdr: tar.Header{Name: "pipe1", Typeflag: tar.TypeChar, Mode: 0o666, Devmajor: 1, Devminor: 5, ModTime: mtime}},
				),
			},
		},

		// --- Implicit parent dir metadata preservation across layers (TestOverlayApplyNoParents) ---
		{
			name: "ImplicitParentPreservesLowerMeta",
			layers: [][]byte{
				tarEntries(t,
					withXattr(tarEntry{hdr: tar.Header{Name: "d1/", Typeflag: tar.TypeDir, Mode: 0o700, Uid: 1000, Gid: 1001, ModTime: mtime}}, "user.dir", "lower"),
					reg("d1/lower.txt", "lo", 0o644),
				),
				// Upper layer writes d1/upper.txt WITHOUT an explicit d1/ directory header!
				tarEntries(t, reg("d1/upper.txt", "hi", 0o644)),
			},
			checkXattrs: true,
		},

		// --- Cross-layer hardlink group shrinking & non-regular hardlinks ---
		{
			name: "HardlinksAcrossLayers",
			layers: [][]byte{
				tarEntries(t,
					reg("h1", "shared", 0o644),
					lnk("h2", "h1"),
					lnk("h3", "h1"),
					sym("s1", "target"),
					lnk("s2", "s1"),
					tarEntry{hdr: tar.Header{Name: "p1", Typeflag: tar.TypeFifo, Mode: 0o644, ModTime: mtime}},
					lnk("p2", "p1"),
				),
				tarEntries(t,
					reg(".wh.h2", "", 0o644),
					reg("h3", "replaced", 0o600),
					reg(".wh.s2", "", 0o644),
				),
			},
			checkNlink: true,
		},

		// --- Xattrs, POSIX ACLs, special bits, non-UTF8, >4KiB multi-block dirs ---
		// Note: In layered OCI / Linux overlayfs, an upper explicit directory's xattr
		// set replaces (not union-merges) the lower directory's xattrs; verify xdir
		// explicitly in the loop below.
		{
			name: "XattrACLSpecialBitsNonUTF8AndBigDir",
			layers: [][]byte{
				tarEntries(t, append([]tarEntry{
					withXattr(dir("xdir/", 0o755), "user.a", "1", "user.b", "2"),
					withXattr(reg("capfile", "bin", 0o4755), "security.capability", capNetBind),
					withXattr(reg("selinuxfile", "se", 0o2644), "security.selinux", "unconfined_u:object_r:default_t:s0\x00"),
					withXattr(reg("aclfile", "acl", 0o644), "system.posix_acl_access", aclAccess),
					tarEntry{hdr: tar.Header{Name: "caf\xe9-lo", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("lo")},
				}, lowerBigDir...)...),
				tarEntries(t, append([]tarEntry{
					withXattr(dir("xdir/", 0o1755), "user.a", "updated", "user.b", "2"),
					tarEntry{hdr: tar.Header{Name: "caf\xe9-hi", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("hi")},
				}, upperBigDir...)...),
			},
			checkXattrs: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			blobDir := filepath.Join(work, "blobs")
			if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
				t.FailNow()
			}

			var blobs []string
			var buildErr error
			for i, layer := range tc.layers {
				boot := filepath.Join(work, fmt.Sprintf("l%d.boot", i))
				args := append([]string{"build", "--blob-dir", blobDir, "--bootstrap", boot}, layout.Args...)
				args = append(args, "--source-type", "tar", "/dev/stdin")
				before := fixture.ListDir(t, blobDir)
				cmd := env.Command(t, env.Nydus(t), args...)
				cmd.Stdin = bytes.NewReader(layer)
				out, err := cmd.CombinedOutput()
				if err != nil {
					buildErr = fmt.Errorf("layer %d build: %w: %s", i, err, out)
					break
				}
				for name := range fixture.ListDir(t, blobDir) {
					if !before[name] && !strings.HasSuffix(name, ".blob.meta") {
						blobs = append(blobs, filepath.Join(blobDir, name))
					}
				}
			}

			if tc.expectReject {
				assert.Error(t, buildErr, "expected invalid layer to be rejected")
				return
			}
			if !assert.NoError(t, buildErr) {
				t.FailNow()
			}

			mergedBoot := filepath.Join(work, "merged.boot")
			env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", mergedBoot}, blobs...)...)

			mnt := filepath.Join(work, "kernel")
			mount.EROFS(t, mnt, mergedBoot, blobs)

			// Apply layers sequentially to reference directory using containerd archive.Apply.
			ref := filepath.Join(work, "ref")
			if !assert.NoError(t, os.Mkdir(ref, 0o755)) {
				t.FailNow()
			}
			for i, layer := range tc.layers {
				_, err := archive.Apply(context.Background(), ref, bytes.NewReader(layer))
				if !assert.NoError(t, err, "archive.Apply layer %d", i) {
					t.FailNow()
				}
			}

			if err := contfstest.CheckDirectoryEqual(ref, mnt); err != nil {
				t.Errorf("merged EROFS tree differs from sequential archive.Apply:\n%v", err)
			}

			if tc.checkXattrs || tc.checkNlink {
				want := fstest.ScanTree(t, ref)
				got := fstest.ScanTree(t, mnt)
				// CompareTree compares paths, mode, uid, gid, content, xattrs, nlink;
				// ignore mtime because archive.Apply updates parent dir mtime when writing children.
				compareEntriesIgnoringDirMtime(t, want, got, tc.checkNlink)
			}
		})
	}
}

// TestDeepLayerStackMergeEROFS merges 12 erofs-lz4 tar layers and mounts them
// natively on kernel EROFS over 12 extra loop devices.
func TestDeepLayerStackMergeEROFS(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "tar-erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	const numLayers = 12
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}
	ref := filepath.Join(work, "ref")
	if !assert.NoError(t, os.Mkdir(ref, 0o755)) {
		t.FailNow()
	}

	mtime := time.Unix(1700000000, 0)
	var blobs []string
	for i := range numLayers {
		entries := []tarEntry{
			{hdr: tar.Header{Name: "layers/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}},
			{
				hdr:  tar.Header{Name: fmt.Sprintf("layers/l%02d.txt", i), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(4096 + i*17), ModTime: mtime},
				body: bytes.Repeat([]byte{byte('a' + i)}, 4096+i*17),
			},
			{
				hdr:  tar.Header{Name: "layers/shared.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 16, ModTime: mtime},
				body: []byte(fmt.Sprintf("from-layer-%02d!!!", i)),
			},
		}
		if i > 0 && i%3 == 0 {
			entries = append(entries, tarEntry{
				hdr: tar.Header{Name: fmt.Sprintf("layers/.wh.l%02d.txt", i-1), Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime},
			})
		}

		data, err := writeGoTar(entries...)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		_, err = archive.Apply(context.Background(), ref, bytes.NewReader(data))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		boot := filepath.Join(work, fmt.Sprintf("l%02d.boot", i))
		blob, _ := fixture.BuildTar(t, blobDir, boot, bytes.NewReader(data), layout)
		blobs = append(blobs, blob)
	}

	mergedBoot := filepath.Join(work, "merged.boot")
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", mergedBoot}, blobs...)...)

	mnt := filepath.Join(work, "kernel")
	mount.EROFS(t, mnt, mergedBoot, blobs)

	assert.NoError(t, contfstest.CheckDirectoryEqual(ref, mnt))
}

// TestLargeFileMergedEROFS merges a >4GiB file in a lower erofs-lz4 tar layer
// with upper-layer additions and verifies >4GiB reads on kernel EROFS.
func TestLargeFileMergedEROFS(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "tar-erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	const bigSize = int64(4<<30 + 4097)
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}

	content := &markedZeros{size: bigSize, marks: []int64{0, 1<<32 - 8, 1 << 32, bigSize - 8}}
	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()
	go func() {
		tw := tar.NewWriter(pw)
		err := tw.WriteHeader(&tar.Header{
			Name: "big.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: bigSize,
			ModTime: time.Unix(1700000000, 0), Format: tar.FormatPAX,
		})
		if err == nil {
			_, err = io.Copy(tw, content)
		}
		if err == nil {
			err = tw.Close()
		}
		_ = pw.CloseWithError(err)
	}()

	blob1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), pr, layout)

	upperTar, err := writeGoTar(tarEntry{
		hdr:  tar.Header{Name: "upper.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5, ModTime: time.Unix(1700000000, 0)},
		body: []byte("hello"),
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	blob2, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l2.boot"), bytes.NewReader(upperTar), layout)

	mergedBoot := filepath.Join(work, "merged.boot")
	env.Run(t, env.Nydus(t), "merge", "--bootstrap", mergedBoot, blob1, blob2)

	mnt := filepath.Join(work, "kernel")
	mount.EROFS(t, mnt, mergedBoot, []string{blob1, blob2})

	gotUpper, err := os.ReadFile(filepath.Join(mnt, "upper.txt"))
	assert.NoError(t, err)
	assert.Equal(t, "hello", string(gotUpper))

	f, err := os.Open(filepath.Join(mnt, "big.bin"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if !assert.NoError(t, unix.Fstat(int(f.Fd()), &st)) {
		t.FailNow()
	}
	assert.Equal(t, bigSize, st.Size)

	for _, mark := range content.marks {
		off := max(mark-16, 0)
		want, got := make([]byte, 4096), make([]byte, 4096)
		n, rerr := f.ReadAt(got, off)
		if !errors.Is(rerr, io.EOF) {
			assert.NoError(t, rerr)
		}
		if !assert.Equal(t, int(min(int64(len(got)), bigSize-off)), n) {
			t.FailNow()
		}
		content.fill(want[:n], off)
		assert.True(t, bytes.Equal(want[:n], got[:n]))
	}
}

func compareEntriesIgnoringDirMtime(t *testing.T, want, got []fstest.Entry, checkNlink bool) {
	t.Helper()
	norm := func(in []fstest.Entry) []fstest.Entry {
		out := make([]fstest.Entry, len(in))
		copy(out, in)
		for i := range out {
			if out[i].Type == fstest.TypeDir {
				out[i].MtimeSec = 0
				out[i].MtimeNsec = 0
			}
			// Drop internal trusted.nydus.* if present.
			if out[i].Xattrs != nil {
				filtered := map[string]fstest.Bytes{}
				for k, v := range out[i].Xattrs {
					if !strings.HasPrefix(k, "trusted.nydus.") {
						filtered[k] = v
					}
				}
				if len(filtered) == 0 {
					out[i].Xattrs = nil
				} else {
					out[i].Xattrs = filtered
				}
			}
		}
		return out
	}
	fstest.CompareTree(t, norm(want), norm(got), fstest.CompareOptions{Nlink: checkNlink})
}

// TestMultiLayerTarMergeBoundariesEROFS documents and pins the intentional
// OCI per-layer boundaries where independent tar-to-EROFS conversion + nydus
// merge differs from flat containerd archive.Apply:
//  1. CrossLayerHardlinkRejected: OCI forbids hardlinks referencing a lower layer.
//  2. WhiteoutThroughLowerSymlink: an upper whiteout under a path that was a
//     symlink in layer 0 cannot follow the lower symlink during independent
//     layer build; the upper implicit dir replaces the lower symlink cleanly.
//  3. SameLayerFileThenWhiteout: a regular file followed by .wh.<name> in the
//     same layer retains the file in the layer (whiteouts target lower layers).
func TestMultiLayerTarMergeBoundariesEROFS(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "tar-erofs-lz4")
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
	tc := tartest.TarContext{}.WithUIDGID(0, 0).WithModTime(time.Unix(1700000000, 0))

	t.Run("CrossLayerHardlinkRejected", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		upperTar, err := io.ReadAll(tartest.TarFromWriterTo(tc.Link("etc/passwd", "etc/link")))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		// Independent layer build must reject a dangling cross-layer hardlink.
		cmd := exec.Command(env.Nydus(t), "build",
			"--source-type", "tar",
			"--source", "-",
			"--bootstrap", filepath.Join(work, "l1.boot"),
			"--blob-dir", filepath.Join(work, "blobs"),
			"--compressor", "lz4",
			"--fs-version", "erofs",
		)
		cmd.Stdin = bytes.NewReader(upperTar)
		out, berr := cmd.CombinedOutput()
		assert.Error(t, berr, "cross-layer hardlink must be rejected by per-layer tar build; out=%s", string(out))
	})

	t.Run("WhiteoutThroughLowerSymlink", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		l0, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.Dir("real", 0o755),
			tc.File("real/keep", []byte("safe"), 0o644),
			tc.Symlink("real", "sym"),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1, err := io.ReadAll(tartest.TarFromWriterTo(tc.File("sym/.wh.keep", nil, 0o644)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)
		mnt := filepath.Join(work, "mnt")
		mount.EROFS(t, mnt, merged, []string{b0, b1})
		// real/keep must NOT be deleted through the symlink.
		got, rerr := os.ReadFile(filepath.Join(mnt, "real/keep"))
		assert.NoError(t, rerr)
		assert.Equal(t, "safe", string(got))
	})

	t.Run("SameLayerFileThenWhiteout", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		l0, err := io.ReadAll(tartest.TarFromWriterTo(tc.File("bar", []byte("lower"), 0o644)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.File("bar", []byte("upper"), 0o644),
			tc.File(".wh.bar", nil, 0o644),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)
		mnt := filepath.Join(work, "mnt")
		mount.EROFS(t, mnt, merged, []string{b0, b1})
		// Whiteout marker is stripped and does not leak as a file; upper "bar" survives.
		_, werr := os.Lstat(filepath.Join(mnt, ".wh.bar"))
		assert.ErrorIs(t, werr, os.ErrNotExist)
		got, rerr := os.ReadFile(filepath.Join(mnt, "bar"))
		assert.NoError(t, rerr)
		assert.Equal(t, "upper", string(got))
	})
}
