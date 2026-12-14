package tar

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive/tartest"
	contfstest "github.com/containerd/continuity/fs/fstest"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

func TestMultiLayerTarMerge(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)
	layout := fixture.MustLayout(t, mergeTarLayout)

	mtime := time.Unix(1700000000, 0)
	tc := tartest.TarContext{}.WithUIDGID(0, 0).WithModTime(mtime)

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

	reg := func(name, body string, mode int64) tarEntry {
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

	repeatedOpaqueEntries := []tarEntry{dir("dir/", 0o755)}
	for i := range 200 {
		repeatedOpaqueEntries = append(repeatedOpaqueEntries,
			reg(fmt.Sprintf("dir/file%03d", i), fmt.Sprintf("v%d", i), 0o644),
			reg("dir/.wh..wh..opq", "", 0o644),
		)
	}

	lowerBigDir := []tarEntry{dir("bigdir/", 0o755)}
	upperBigDir := []tarEntry{dir("bigdir/", 0o755)}
	for i := range 200 {
		lowerBigDir = append(lowerBigDir, reg(fmt.Sprintf("bigdir/a-%03d-%s", i, strings.Repeat("x", 40)), "lo", 0o644))
	}
	for i := range 50 {
		upperBigDir = append(upperBigDir, reg(fmt.Sprintf("bigdir/.wh.a-%03d-%s", i, strings.Repeat("x", 40)), "", 0o644))
	}
	for i := range 200 {
		upperBigDir = append(upperBigDir, reg(fmt.Sprintf("bigdir/b-%03d-%s", i, strings.Repeat("y", 40)), "hi", 0o644))
	}

	lowerWideDir := []tarEntry{dir("widedir/", 0o755)}
	upperWideDir := []tarEntry{dir("widedir/", 0o755)}
	for i := range 1500 {
		lowerWideDir = append(lowerWideDir, reg(fmt.Sprintf("widedir/lo-%04d-%s", i, strings.Repeat("a", 48)), "lo", 0o644))
	}
	lowerWideDir = append(lowerWideDir,
		reg("widedir/"+strings.Repeat("z", 255), "maxname-lo", 0o644),
		tarEntry{hdr: tar.Header{Name: "widedir/caf\xe9-lo", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("lo")},
	)
	for i := range 400 {
		upperWideDir = append(upperWideDir, reg(fmt.Sprintf("widedir/.wh.lo-%04d-%s", i*3, strings.Repeat("a", 48)), "", 0o644))
	}
	for i := range 1000 {
		upperWideDir = append(upperWideDir, reg(fmt.Sprintf("widedir/hi-%04d-%s", i, strings.Repeat("b", 48)), "hi", 0o644))
	}
	upperWideDir = append(upperWideDir,
		reg("widedir/"+strings.Repeat("q", 255), "maxname-hi", 0o644),
		tarEntry{hdr: tar.Header{Name: "widedir/caf\xe9-hi", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("hi")},
	)

	sandwichLayerA := tarEntries(t,
		dir("s/", 0o755),
		reg("s/frag", strings.Repeat("F", 5000), 0o644),
		lnk("s/frag_link", "s/frag"),
		reg("s/big", strings.Repeat("B", 75000), 0o644),
	)
	sandwichWh := tarEntries(t,
		reg("s/.wh.frag", "", 0o644),
		reg("s/.wh.big", "", 0o644),
	)

	aclAccess := string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 6, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLUser, Perm: 4, ID: 1000},
		{Tag: fstest.ACLGroupObj, Perm: 4, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLMask, Perm: 4, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: 4, ID: fstest.ACLUndefined},
	}))
	capNetBind := string(fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0))

	tests := []struct {
		name         string
		layers       [][]byte
		expectReject bool
		checkXattrs  bool
		checkNlink   bool
	}{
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
				make([]byte, 2*512),
				tarEntries(t, dir("d/", 0o755), reg("d/.wh.a", "", 0o644)),
				make([]byte, 2*512),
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
		{
			name: "ImplicitParentPreservesLowerMeta",
			layers: [][]byte{
				tarEntries(t,
					withXattr(tarEntry{hdr: tar.Header{Name: "d1/", Typeflag: tar.TypeDir, Mode: 0o700, Uid: 1000, Gid: 1001, ModTime: mtime}}, "user.dir", "lower"),
					reg("d1/lower.txt", "lo", 0o644),
				),
				tarEntries(t, reg("d1/upper.txt", "hi", 0o644)),
			},
			checkXattrs: true,
		},
		{
			// OverlayFS keeps the read-only lower layer's st_nlink when an upper
			// layer deletes or replaces one link of a lower hardlink group,
			// whereas nydus merge flattens to the exact surviving link count.
			// CompareTree still verifies hardlink inode identity (Link), and
			// TestMultiLayerTarMergeBoundaries/HardlinkSurvivingNlink checks
			// exact st_nlink values directly.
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
		},
		{
			name: "XattrACLSpecialBitsNonUTF8AndBigDir",
			layers: [][]byte{
				tarEntries(t, append([]tarEntry{
					withXattr(dir("xdir/", 0o755), "user.a", "1", "user.b", "2"),
					withXattr(reg("capfile", "bin", 0o4755), "security.capability", capNetBind),
					withXattr(reg("selinuxfile", "se", 0o2644), "security.selinux", "unconfined_u:object_r:default_t:s0\x00"),
					withXattr(reg("aclfile", "acl", 0o644), "system.posix_acl_access", aclAccess),
					{hdr: tar.Header{Name: "caf\xe9-lo", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("lo")},
				}, lowerBigDir...)...),
				tarEntries(t, append([]tarEntry{
					withXattr(dir("xdir/", 0o1755), "user.a", "updated", "user.b", "2"),
					{hdr: tar.Header{Name: "caf\xe9-hi", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("hi")},
				}, upperBigDir...)...),
			},
			checkXattrs: true,
		},
		{
			name:       "SandwichDuplicateLayersWithWhiteoutAndHardlinks",
			layers:     [][]byte{sandwichLayerA, sandwichWh, sandwichLayerA},
			checkNlink: true,
		},
		{
			name:   "MergedWideDir2000Entries",
			layers: [][]byte{tarEntries(t, lowerWideDir...), tarEntries(t, upperWideDir...)},
		},
		{
			name: "ExtendedOwnersAndTimestamps",
			layers: [][]byte{
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "t/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 100000, Gid: 65536, ModTime: time.Unix(5000000000, 0)}},
					tarEntry{hdr: tar.Header{Name: "t/epoch", Typeflag: tar.TypeReg, Mode: 0o644, Uid: 65535, Gid: 65535, Size: 1, ModTime: time.Unix(0, 0)}, body: []byte("e")},
					tarEntry{hdr: tar.Header{Name: "t/nsec", Typeflag: tar.TypeReg, Mode: 0o644, Uid: 4294967294, Size: 1, ModTime: time.Unix(1700000000, 123456789), Format: tar.FormatPAX}, body: []byte("n")},
					tarEntry{hdr: tar.Header{Name: "t/y2100", Typeflag: tar.TypeSymlink, Linkname: "nsec", Mode: 0o777, Uid: 70000, Gid: 70001, ModTime: time.Unix(4102444800, 0)}},
					tarEntry{hdr: tar.Header{Name: "t/pre1970", Typeflag: tar.TypeFifo, Mode: 0o600, Uid: 1, Gid: 2, ModTime: time.Unix(-86400, 0), Format: tar.FormatPAX}},
				),
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "t/", Typeflag: tar.TypeDir, Mode: 0o711, Uid: 200000, Gid: 0, ModTime: time.Unix(1700000123, 987654321), Format: tar.FormatPAX}},
					tarEntry{hdr: tar.Header{Name: "t/upper", Typeflag: tar.TypeReg, Mode: 0o640, Uid: 65536, Gid: 4294967294, Size: 1, ModTime: time.Unix(5000000001, 1), Format: tar.FormatPAX}, body: []byte("u")},
				),
			},
			checkXattrs: true,
			checkNlink:  true,
		},
		{
			// Directory mtimes set by a header (and untouched since) must
			// match exactly; only those Apply leaves at its run time are
			// skipped.
			name: "DirMtimeFromTopHeader",
			layers: [][]byte{
				tarEntries(t,
					dir("d/", 0o755), reg("d/f", "f", 0o644),
					tarEntry{hdr: tar.Header{Name: "e/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1600000000, 5)}, body: nil},
					tarEntry{hdr: tar.Header{Name: "e/sub/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1600000001, 0)}},
					tarEntry{hdr: tar.Header{Name: "recent/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Now().Add(-5 * time.Minute).Truncate(time.Second)}},
				),
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000999, 42), Format: tar.FormatPAX}},
					reg("d/g", "g", 0o644),
				),
			},
			checkXattrs: true,
		},
		{
			// Same-layer late setgid parent header: d/sub created before d/ header
			// arrives inherits L0's gid 1000 while d/ ends up with gid 2000.
			name: "SetgidLateParentDirHeader",
			layers: [][]byte{
				tarEntries(t, tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 1000, ModTime: mtime}}),
				tarEntries(t,
					reg("d/sub/file", "late", 0o644),
					tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 2000, ModTime: mtime}},
				),
			},
			checkXattrs: true,
		},
		{
			// Reversed order: d/ header arrives before d/sub/file, so both d and
			// d/sub inherit gid 2000.
			name: "SetgidEarlyParentDirHeader",
			layers: [][]byte{
				tarEntries(t, tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 1000, ModTime: mtime}}),
				tarEntries(t,
					tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 2000, ModTime: mtime}},
					reg("d/sub/file", "early", 0o644),
				),
			},
			checkXattrs: true,
		},
	}

	for _, tc := range tests {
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
				layerDir := filepath.Join(work, fmt.Sprintf("l%d-blobs", i))
				if !assert.NoError(t, os.MkdirAll(layerDir, 0o755)) {
					t.FailNow()
				}
				boot := filepath.Join(work, fmt.Sprintf("l%d.boot", i))
				var blob string
				blob, buildErr = tryBuildTarLayer(t, layerDir, boot, layer, layout)
				if buildErr != nil {
					break
				}
				if blob != "" {
					dst := filepath.Join(blobDir, filepath.Base(blob))
					if _, err := os.Stat(dst); os.IsNotExist(err) {
						if !assert.NoError(t, os.Link(blob, dst)) {
							t.FailNow()
						}
					}
					blobs = append(blobs, dst)
				}
			}

			if tc.expectReject {
				assert.Error(t, buildErr)
				return
			}
			if !assert.NoError(t, buildErr) {
				t.FailNow()
			}

			mergedBoot := filepath.Join(work, "merged.boot")
			env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", mergedBoot}, blobs...)...)

			ref, exempt, err := overlayOracle(t, work, tc.layers)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			img := fixture.Image{
				Layout:    layout,
				Bootstrap: mergedBoot,
				BlobDir:   blobDir,
				Blobs:     blobs,
				Merged:    true,
			}
			verifyMergedTree(t, img, ref, exempt, tc.checkXattrs, tc.checkNlink)
		})
	}
}

func TestDeepLayerStackMerge(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)
	layout := fixture.MustLayout(t, mergeTarLayout)

	const numLayers = 12
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}

	mtime := time.Unix(1700000000, 0)
	var blobs []string
	layers := make([][]byte, 0, numLayers)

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
		layers = append(layers, data)

		boot := filepath.Join(work, fmt.Sprintf("l%02d.boot", i))
		blob, _ := fixture.BuildTar(t, blobDir, boot, bytes.NewReader(data), layout)
		blobs = append(blobs, blob)
	}

	ref, exempt, err := overlayOracle(t, work, layers)
	if !assert.NoError(t, err) {
		t.FailNow()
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
	verifyMergedTree(t, img, ref, exempt, false, false)
}

func TestLargeFileMerged(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, mergeTarLayout)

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

	img := fixture.Image{
		Layout:    layout,
		Bootstrap: mergedBoot,
		BlobDir:   blobDir,
		Blobs:     []string{blob1, blob2},
		Merged:    true,
	}
	forEachMergedMount(t, img, func(t *testing.T, mnt string) {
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
	})
}

func TestMultiLayerTarMergeBoundaries(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, mergeTarLayout)

	tc := tartest.TarContext{}.WithUIDGID(0, 0).WithModTime(time.Unix(1700000000, 0))

	t.Run("CrossLayerHardlinkRejected", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}

		upperTar, err := io.ReadAll(tartest.TarFromWriterTo(tc.Link("etc/passwd", "etc/link")))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		_, err = tryBuildTarLayer(t, blobDir, filepath.Join(work, "l1.boot"), upperTar, layout)
		assert.Error(t, err)
	})

	t.Run("WhiteoutThroughLowerSymlink", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		l0, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.Dir("real", 0o755),
			tc.File("real/keep", []byte("safe"), 0o644),
			tc.File("real/stay", []byte("untouched"), 0o644),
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

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			gotKeep, rerr := os.ReadFile(filepath.Join(mnt, "real/keep"))
			assert.NoError(t, rerr)
			assert.Equal(t, "safe", string(gotKeep))

			gotStay, rerr := os.ReadFile(filepath.Join(mnt, "real/stay"))
			assert.NoError(t, rerr)
			assert.Equal(t, "untouched", string(gotStay))

			fi, serr := os.Lstat(filepath.Join(mnt, "sym"))
			if assert.NoError(t, serr) {
				assert.True(t, fi.IsDir(), "upper implicit dir sym/ shadows lower symlink under overlayfs semantics")
			}
			_, werr := os.Lstat(filepath.Join(mnt, "sym/.wh.keep"))
			assert.ErrorIs(t, werr, os.ErrNotExist)
		})
	})

	t.Run("OrphanWhiteoutsMaterializeParents", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		mtime := time.Unix(1700000000, 0)
		l0, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "sg/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 1000, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin", Mode: 0o777, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "keep/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "keep/x", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, ModTime: mtime}, body: []byte("x")},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "orphan/sub/.wh.z", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "sg/child/.wh.z", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "bin/.wh.z", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "keep/.wh.nothing", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			for _, tc := range []struct {
				path string
				gid  uint32
			}{
				{path: "orphan", gid: 0},
				{path: "orphan/sub", gid: 0},
				{path: "sg/child", gid: 1000},
				{path: "bin", gid: 0},
			} {
				var st unix.Stat_t
				if assert.NoError(t, unix.Lstat(filepath.Join(mnt, tc.path), &st), tc.path) {
					assert.Equal(t, uint32(unix.S_IFDIR), st.Mode&unix.S_IFMT, tc.path)
					assert.Equal(t, uint32(0o755), st.Mode&0o7777, tc.path)
					assert.Equal(t, tc.gid, st.Gid, tc.path)
				}
			}
			_, err := os.Lstat(filepath.Join(mnt, "usr"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			got, err := os.ReadFile(filepath.Join(mnt, "keep/x"))
			assert.NoError(t, err)
			assert.Equal(t, "x", string(got))
		})
	})

	t.Run("EmptyAndDuplicateZLayersDeviceTableDedup", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		l0, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.Dir("app", 0o755),
			tc.File("app/a", bytes.Repeat([]byte("a"), 5000), 0o644),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		lEmpty := make([]byte, 2*512)
		l2, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.Dir("app", 0o755),
			tc.File("app/b", bytes.Repeat([]byte("b"), 70000), 0o644),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		bEmpty, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "lempty.boot"), bytes.NewReader(lEmpty), layout)
		b2, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l2.boot"), bytes.NewReader(l2), layout)

		merged := filepath.Join(work, "merged.boot")
		// Pass empty layer twice and duplicate b0: merged device table should hold only 2 slots.
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, bEmpty, b0, bEmpty, b2)

		tags, err := erofs.DeviceTags(merged)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		assert.Len(t, tags, 2, "empty layers should be skipped and duplicate z_erofs blobs deduplicated")

		ref, exempt, err := overlayOracle(t, work, [][]byte{l0, lEmpty, l0, lEmpty, l2})
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b2},
			Merged:    true,
		}
		verifyMergedTree(t, img, ref, exempt, false, false)
	})

	t.Run("AllEmptyZLayersMountAndOverlay", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}

		l0 := []byte{}
		l1 := make([]byte, 2*512)
		l2, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.Dir("emptydir", 0o755),
			tc.File("emptydir/zero", nil, 0o644),
			tc.Symlink("zero", "emptydir/link"),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		layers := [][]byte{l0, l1, l2}
		blobs := make([]string, 0, len(layers))
		for i, layer := range layers {
			layerDir := filepath.Join(work, fmt.Sprintf("empty-%d", i))
			if !assert.NoError(t, os.MkdirAll(layerDir, 0o755)) {
				t.FailNow()
			}
			b, _ := fixture.BuildTar(t, layerDir, filepath.Join(work, fmt.Sprintf("e%d.boot", i)), bytes.NewReader(layer), layout)
			dst := filepath.Join(blobDir, filepath.Base(b))
			if _, serr := os.Stat(dst); os.IsNotExist(serr) {
				if !assert.NoError(t, os.Link(b, dst)) {
					t.FailNow()
				}
			}
			blobs = append(blobs, dst)
		}

		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, blobs...)...)

		tags, err := erofs.DeviceTags(merged)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		assert.Empty(t, tags, "all-empty z_erofs merge should emit zero extra devices")

		ref, exempt, err := overlayOracle(t, work, layers)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     nil,
			Merged:    true,
		}
		verifyMergedTree(t, img, ref, exempt, false, false)

		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			ov := mount.Overlay(t, mnt)
			assert.NoError(t, os.WriteFile(filepath.Join(ov, "emptydir/written"), []byte("upper"), 0o644))
			got, rerr := os.ReadFile(filepath.Join(ov, "emptydir/written"))
			assert.NoError(t, rerr)
			assert.Equal(t, "upper", string(got))
		})
	})

	t.Run("Deep210LayerStackFsopenMount", func(t *testing.T) {
		t.Parallel()
		// 225 distinct data layers + 10 empty layers + 5 duplicate layers = 240 layers.
		// 225 distinct `/dev/loopN` device= options unconditionally exceed mount(2)'s
		// 4095-byte page limit even starting at /dev/loop0, exercising fsopen/fsconfig
		// and empty/dup dedup.
		const (
			distinctData = 225
			emptyCount   = 10
			dupCount     = 5
		)
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}

		mtime := time.Unix(1700000000, 0)
		dataBlobs := make([]string, distinctData)
		sem := make(chan struct{}, max(2, runtime.NumCPU()))
		var wg sync.WaitGroup
		var buildFailed sync.Once
		var firstErr error

		for i := range distinctData {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				layerBytes, err := writeGoTar(
					tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}},
					tarEntry{
						hdr:  tar.Header{Name: fmt.Sprintf("d/f%03d", idx), Typeflag: tar.TypeReg, Mode: 0o644, Size: 16, ModTime: mtime},
						body: []byte(fmt.Sprintf("layer-data-%05d", idx)),
					},
				)
				if err != nil {
					buildFailed.Do(func() { firstErr = err })
					return
				}
				layerDir := filepath.Join(work, fmt.Sprintf("deep-%03d", idx))
				if err := os.MkdirAll(layerDir, 0o755); err != nil {
					buildFailed.Do(func() { firstErr = err })
					return
				}
				boot := filepath.Join(work, fmt.Sprintf("deep-%03d.boot", idx))
				cmd := env.Command(t, env.Nydus(t), append(append([]string{"build", "--blob-dir", layerDir, "--bootstrap", boot}, layout.Args...), "--source-type", "tar", "/dev/stdin")...)
				cmd.Stdin = bytes.NewReader(layerBytes)
				if out, err := cmd.CombinedOutput(); err != nil {
					buildFailed.Do(func() { firstErr = fmt.Errorf("build layer %d: %w: %s", idx, err, out) })
					return
				}
				entries, err := os.ReadDir(layerDir)
				if err != nil || len(entries) != 1 {
					buildFailed.Do(func() { firstErr = fmt.Errorf("unexpected blob dir for layer %d: %v %v", idx, entries, err) })
					return
				}
				src := filepath.Join(layerDir, entries[0].Name())
				dst := filepath.Join(blobDir, entries[0].Name())
				if err := os.Link(src, dst); err != nil && !os.IsExist(err) {
					buildFailed.Do(func() { firstErr = err })
					return
				}
				dataBlobs[idx] = dst
			}(i)
		}
		wg.Wait()
		if !assert.NoError(t, firstErr) {
			t.FailNow()
		}

		emptyDir := filepath.Join(work, "deep-empty")
		if !assert.NoError(t, os.MkdirAll(emptyDir, 0o755)) {
			t.FailNow()
		}
		emptyBlob, _ := fixture.BuildTar(t, emptyDir, filepath.Join(work, "deep-empty.boot"), bytes.NewReader(make([]byte, 2*512)), layout)

		var sources []string
		for i, b := range dataBlobs {
			sources = append(sources, b)
			if i < emptyCount {
				sources = append(sources, emptyBlob)
			}
			if i < dupCount {
				sources = append(sources, dataBlobs[i])
			}
		}
		assert.Len(t, sources, distinctData+emptyCount+dupCount)

		merged := filepath.Join(work, "merged210.boot")
		env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, sources...)...)

		tags, err := erofs.DeviceTags(merged)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		wantTags := make([]string, distinctData)
		for i, b := range dataBlobs {
			wantTags[i] = filepath.Base(b)
		}
		assert.Equal(t, wantTags, tags, "empty layers skipped and duplicates deduplicated in exact layer order")

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     dataBlobs,
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			for idx := range distinctData {
				got, rerr := os.ReadFile(filepath.Join(mnt, fmt.Sprintf("d/f%03d", idx)))
				assert.NoError(t, rerr)
				assert.Equal(t, fmt.Sprintf("layer-data-%05d", idx), string(got))
			}
		})
	})

	t.Run("WhiteoutRootOpaque", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		mtime := time.Unix(1700000000, 0)
		l0, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "a/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "a/1", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, ModTime: mtime}, body: []byte("x")},
			tarEntry{hdr: tar.Header{Name: "top", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, ModTime: mtime}, body: []byte("y")},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: ".wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "fresh", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, ModTime: mtime}, body: []byte("z")},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			// OverlayFS ignores trusted.overlay.opaque on a layer root directory:
			// lower root entries survive while the `.wh..wh..opq` marker itself is hidden.
			_, serr := os.Lstat(filepath.Join(mnt, ".wh..wh..opq"))
			assert.ErrorIs(t, serr, os.ErrNotExist, ".wh..wh..opq")
			for path, want := range map[string]string{
				"a/1":   "x",
				"top":   "y",
				"fresh": "z",
			} {
				got, rerr := os.ReadFile(filepath.Join(mnt, path))
				assert.NoError(t, rerr, path)
				assert.Equal(t, want, string(got), path)
			}
		})
	})

	t.Run("ZstdCompressedLayerRejectedCleanly", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}
		// Valid zstd frame magic (0xFD2FB528 LE) with minimal skippable/empty
		// frame body: nydus tar reader only sniffs gzip/plain tar and must
		// return a clean error rather than panicking or silently producing an
		// empty image.
		zstdFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00}
		_, err := tryBuildTarLayer(t, blobDir, filepath.Join(work, "zstd.boot"), zstdFrame, layout)
		assert.Error(t, err, "zstd-compressed layer stream must be rejected cleanly")
	})

	t.Run("HardlinkSurvivingNlink", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		mtime := time.Unix(1700000000, 0)
		l0, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "h1", Typeflag: tar.TypeReg, Mode: 0o644, Size: 6, ModTime: mtime}, body: []byte("shared")},
			tarEntry{hdr: tar.Header{Name: "h2", Typeflag: tar.TypeLink, Linkname: "h1", Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "h3", Typeflag: tar.TypeLink, Linkname: "h1", Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "p1", Typeflag: tar.TypeFifo, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "p2", Typeflag: tar.TypeLink, Linkname: "p1", Mode: 0o644, ModTime: mtime}},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: ".wh.h2", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "h3", Typeflag: tar.TypeReg, Mode: 0o600, Size: 8, ModTime: mtime}, body: []byte("replaced")},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			var h1, h3, p1, p2 unix.Stat_t
			if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "h1"), &h1)) {
				assert.Equal(t, uint64(1), h1.Nlink)
			}
			if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "h3"), &h3)) {
				assert.Equal(t, uint64(1), h3.Nlink)
			}
			if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "p1"), &p1)) &&
				assert.NoError(t, unix.Lstat(filepath.Join(mnt, "p2"), &p2)) {
				assert.Equal(t, p1.Ino, p2.Ino)
				assert.Equal(t, uint64(2), p1.Nlink)
			}
		})
	})

	t.Run("SameLayerFileThenWhiteout", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		l0, err := io.ReadAll(tartest.TarFromWriterTo(tc.File("bar", []byte("lower"), 0o644)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		// On layer > 0, `bar` arriving before `.wh.bar` is handled permissively:
		// the later whiteout removes the earlier same-layer entry and hides the
		// lower entry without blocking the build. Placing `.wh.bar` before `bar`
		// exposes the upper file.
		l1Permissive, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.File("bar", []byte("upper"), 0o644),
			tc.File(".wh.bar", nil, 0o644),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1Valid, err := io.ReadAll(tartest.TarFromWriterTo(tartest.TarAll(
			tc.File(".wh.bar", nil, 0o644),
			tc.File("bar", []byte("upper"), 0o644),
		)))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		b1Permissive, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1-permissive.boot"), bytes.NewReader(l1Permissive), layout)
		b1Valid, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1-valid.boot"), bytes.NewReader(l1Valid), layout)

		mergedHidden := filepath.Join(work, "hidden.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", mergedHidden, b0, b1Permissive)
		imgHidden := fixture.Image{
			Layout:    layout,
			Bootstrap: mergedHidden,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1Permissive},
			Merged:    true,
		}
		forEachMergedMount(t, imgHidden, func(t *testing.T, mnt string) {
			_, werr := os.Lstat(filepath.Join(mnt, ".wh.bar"))
			assert.ErrorIs(t, werr, os.ErrNotExist)
			_, berr := os.Lstat(filepath.Join(mnt, "bar"))
			assert.ErrorIs(t, berr, os.ErrNotExist)
		})

		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1Valid)

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1Valid},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			_, werr := os.Lstat(filepath.Join(mnt, ".wh.bar"))
			assert.ErrorIs(t, werr, os.ErrNotExist)

			got, rerr := os.ReadFile(filepath.Join(mnt, "bar"))
			assert.NoError(t, rerr)
			assert.Equal(t, "upper", string(got))
		})
	})

	t.Run("SparseFilesAcrossLayers", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}
		mtime := time.Unix(1700000000, 0)

		// L0: sparse kept, sparse->dense, sparse hardlink pair, dense->sparse.
		var l0 bytes.Buffer
		l0.Write(paxSparse10Member("sp_keep", 131072, [][2]int64{{0, 6}, {65536, 6}}, [][]byte{[]byte("HEAD00"), []byte("MID000")}))
		l0.Write(paxSparse10Member("sp_to_dense", 65536, [][2]int64{{4096, 5}}, [][]byte{[]byte("OLD00")}))
		l0.Write(paxSparse10Member("sp_hl", 65536, [][2]int64{{8192, 6}}, [][]byte{[]byte("HLSP00")}))
		hlTail, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "sp_hl_alias", Typeflag: tar.TypeLink, Linkname: "sp_hl", Mode: 0o644, ModTime: mtime}},
			tarEntry{hdr: tar.Header{Name: "dense_to_sp", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5, ModTime: mtime}, body: []byte("DENSE")},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l0.Write(hlTail)

		// L1: replace sparse with dense, replace dense with sparse, whiteout sp_hl.
		var l1 bytes.Buffer
		l1.Write(paxSparse10Member("dense_to_sp", 131072, [][2]int64{{0, 4}, {131068, 4}}, [][]byte{[]byte("NEW0"), []byte("END0")}))
		l1Tail, err := writeGoTar(
			tarEntry{hdr: tar.Header{Name: "sp_to_dense", Typeflag: tar.TypeReg, Mode: 0o644, Size: 8, ModTime: mtime}, body: []byte("NOWDENSE")},
			tarEntry{hdr: tar.Header{Name: ".wh.sp_hl", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}},
		)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		l1.Write(l1Tail)

		layers := [][]byte{l0.Bytes(), l1.Bytes()}
		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(layers[0]), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(layers[1]), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)

		ref, exempt, err := overlayOracle(t, work, layers)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		verifyMergedTree(t, img, ref, exempt, false, false)
	})

	t.Run("LargeSparseFileMerged", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
			t.FailNow()
		}
		const realSize = int64(4<<30 + 16384)
		marks := [][2]int64{
			{0, 8},
			{1<<32 - 8, 8},
			{1 << 32, 8},
			{realSize - 8, 8},
		}
		payloads := [][]byte{
			[]byte("SP_HEAD!"),
			[]byte("SP_4G_M!"),
			[]byte("SP_4G_P!"),
			[]byte("SP_TAIL!"),
		}
		var l0 bytes.Buffer
		l0.Write(paxSparse10Member("big.sparse", realSize, marks, payloads))
		l0.Write(make([]byte, 1024))

		l1, err := writeGoTar(tarEntry{
			hdr:  tar.Header{Name: "upper.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5, ModTime: time.Unix(1700000000, 0)},
			body: []byte("upper"),
		})
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0.Bytes()), layout)
		b1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), bytes.NewReader(l1), layout)
		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, b1)

		img := fixture.Image{
			Layout:    layout,
			Bootstrap: merged,
			BlobDir:   blobDir,
			Blobs:     []string{b0, b1},
			Merged:    true,
		}
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			gotUpper, rerr := os.ReadFile(filepath.Join(mnt, "upper.txt"))
			assert.NoError(t, rerr)
			assert.Equal(t, "upper", string(gotUpper))

			f, oerr := os.Open(filepath.Join(mnt, "big.sparse"))
			if !assert.NoError(t, oerr) {
				t.FailNow()
			}
			defer func() { _ = f.Close() }()

			var st unix.Stat_t
			if !assert.NoError(t, unix.Fstat(int(f.Fd()), &st)) {
				t.FailNow()
			}
			assert.Equal(t, realSize, st.Size)

			buf := make([]byte, 8)
			for i, seg := range marks {
				n, err := f.ReadAt(buf, seg[0])
				assert.NoError(t, err)
				assert.Equal(t, 8, n)
				assert.Equal(t, payloads[i], buf)
			}
			// Verify hole regions read back as zeros.
			hole := make([]byte, 4096)
			for _, off := range []int64{4096, 1<<31 + 4096, 1<<32 + 4096} {
				n, err := f.ReadAt(hole, off)
				assert.NoError(t, err)
				assert.Equal(t, len(hole), n)
				assert.True(t, bytes.Equal(hole, make([]byte, len(hole))), "hole at offset %d must be zero", off)
			}
		})
	})
}

// paxSparse10Member encodes a single PAX 1.0 GNU sparse tar member without
// trailing EOF blocks so callers can concatenate additional tar members.
func paxSparse10Member(name string, realSize int64, segments [][2]int64, payloads [][]byte) []byte {
	var sparseMap strings.Builder
	fmt.Fprintf(&sparseMap, "%d\n", len(segments))
	for _, seg := range segments {
		fmt.Fprintf(&sparseMap, "%d\n%d\n", seg[0], seg[1])
	}
	mapBytes := []byte(sparseMap.String())
	mapBytes = append(mapBytes, make([]byte, -len(mapBytes)&511)...)

	var body bytes.Buffer
	body.Write(mapBytes)
	for _, p := range payloads {
		body.Write(p)
	}

	pax := paxRecords(map[string]string{
		"GNU.sparse.major":    "1",
		"GNU.sparse.minor":    "0",
		"GNU.sparse.name":     name,
		"GNU.sparse.realsize": fmt.Sprintf("%d", realSize),
	})
	var out bytes.Buffer
	out.Write(rawTarHeader("PaxHeaders/"+name, tar.TypeXHeader, int64(len(pax)), false, nil))
	out.Write(pax)
	out.Write(make([]byte, -len(pax)&511))
	out.Write(rawTarHeader("GNUSparseFile.0/"+name, tar.TypeReg, int64(body.Len()), false, nil))
	out.Write(body.Bytes())
	out.Write(make([]byte, -body.Len()&511))
	return out.Bytes()
}

var mergedMountBackends = []struct {
	name    string
	adapter mount.Adapter
}{
	{name: "EROFS", adapter: mount.Kernel{}},
	{name: "FUSE", adapter: mount.FUSE{}},
}

func mountMerged(t *testing.T, adapter mount.Adapter, img fixture.Image) string {
	t.Helper()
	if mount.TraitsOf(adapter).Daemonless {
		if !img.Layout.Native {
			t.Skipf("layout %s is not kernel-native EROFS", img.Layout.Name)
		}
		mount.MustHaveEROFS(t, img.Layout)
	} else {
		adapter.Require(t)
	}

	return mount.Mount(t, adapter, img, mount.Options{}).Root
}

func forEachMergedMount(t *testing.T, img fixture.Image, verify func(t *testing.T, mnt string)) {
	t.Helper()
	for _, backend := range mergedMountBackends {
		t.Run(backend.name, func(t *testing.T) {
			verify(t, mountMerged(t, backend.adapter, img))
		})
	}
}

func verifyMergedTree(t *testing.T, img fixture.Image, ref string, exemptMtimes map[fstest.Bytes]bool, checkXattrs, checkNlink bool) {
	t.Helper()
	wantTree := fstest.ScanSource(t, ref)
	wantTree = zeroDirMtimesIn(wantTree, exemptMtimes)

	for _, backend := range mergedMountBackends {
		t.Run(backend.name, func(t *testing.T) {
			mnt := mountMerged(t, backend.adapter, img)
			_, isFUSE := backend.adapter.(mount.FUSE)
			if !isFUSE {
				assert.NoError(t, contfstest.CheckDirectoryEqual(ref, mnt))
			}
			fstest.CompareTree(t, wantTree, zeroDirMtimesIn(fstest.ScanTree(t, mnt), exemptMtimes), fstest.CompareOptions{Nlink: checkNlink})
			for _, entry := range wantTree {
				if entry.Type == fstest.TypeReg && entry.SHA256 == "" {
					fstest.VerifyExtents(t, filepath.Join(mnt, string(entry.Path)), entry.Size, entry.Extents)
				}
			}
		})
	}
}

func tryBuildTarLayer(t *testing.T, blobDir, boot string, layer []byte, layout fixture.Layout) (string, error) {
	t.Helper()
	args := append([]string{"build", "--blob-dir", blobDir, "--bootstrap", boot}, layout.Args...)
	args = append(args, "--source-type", "tar", "/dev/stdin")
	before := fixture.ListDir(t, blobDir)

	cmd := env.Command(t, env.Nydus(t), args...)
	cmd.Stdin = bytes.NewReader(layer)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("build tar layer: %w: %s", err, out)
	}

	for name := range fixture.ListDir(t, blobDir) {
		if !before[name] && !strings.HasSuffix(name, ".blob.meta") {
			return filepath.Join(blobDir, name), nil
		}
	}

	return "", nil
}
