package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	repeatedOpaqueEntries := []tarEntry{tarDir("dir/", 0o755)}
	for i := range 200 {
		repeatedOpaqueEntries = append(repeatedOpaqueEntries,
			tarReg(fmt.Sprintf("dir/file%03d", i), fmt.Sprintf("v%d", i)),
			tarReg("dir/.wh..wh..opq", ""),
		)
	}

	lowerBigDir := []tarEntry{tarDir("bigdir/", 0o755)}
	upperBigDir := []tarEntry{tarDir("bigdir/", 0o755)}
	for i := range 200 {
		lowerBigDir = append(lowerBigDir, tarReg(fmt.Sprintf("bigdir/a-%03d-%s", i, strings.Repeat("x", 40)), "lo"))
	}
	for i := range 50 {
		upperBigDir = append(upperBigDir, tarReg(fmt.Sprintf("bigdir/.wh.a-%03d-%s", i, strings.Repeat("x", 40)), ""))
	}
	for i := range 200 {
		upperBigDir = append(upperBigDir, tarReg(fmt.Sprintf("bigdir/b-%03d-%s", i, strings.Repeat("y", 40)), "hi"))
	}

	lowerWideDir := []tarEntry{tarDir("widedir/", 0o755)}
	upperWideDir := []tarEntry{tarDir("widedir/", 0o755)}
	for i := range 1500 {
		lowerWideDir = append(lowerWideDir, tarReg(fmt.Sprintf("widedir/lo-%04d-%s", i, strings.Repeat("a", 48)), "lo"))
	}
	lowerWideDir = append(lowerWideDir,
		tarReg("widedir/"+strings.Repeat("z", 255), "maxname-lo"),
		tarReg("widedir/caf\xe9-lo", "lo").withFormat(tar.FormatGNU),
	)
	for i := range 400 {
		upperWideDir = append(upperWideDir, tarReg(fmt.Sprintf("widedir/.wh.lo-%04d-%s", i*3, strings.Repeat("a", 48)), ""))
	}
	for i := range 1000 {
		upperWideDir = append(upperWideDir, tarReg(fmt.Sprintf("widedir/hi-%04d-%s", i, strings.Repeat("b", 48)), "hi"))
	}
	upperWideDir = append(upperWideDir,
		tarReg("widedir/"+strings.Repeat("q", 255), "maxname-hi"),
		tarReg("widedir/caf\xe9-hi", "hi").withFormat(tar.FormatGNU),
	)

	sandwichLayerA := tarLayer(t,
		tarDir("s/", 0o755),
		tarReg("s/frag", strings.Repeat("F", 5000)),
		tarLink("s/frag_link", "s/frag"),
		tarReg("s/big", strings.Repeat("B", 75000)),
	)
	sandwichWh := tarLayer(t, tarReg("s/.wh.frag", ""), tarReg("s/.wh.big", ""))

	aclAccess := namedUserACL(1000, 6, 4, 4, 4, 4)
	capNetBind := string(fstest.EncodeFileCaps(1<<unix.CAP_NET_BIND_SERVICE, 0))

	tests := []struct {
		name         string
		layers       [][]byte
		expectReject bool
		checkNlink   bool
	}{
		{
			name: "WhiteoutSymlink",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarSymlink("localetc", "/etc")),
				tarLayer(t, tarReg(".wh.localetc", "")),
			},
		},
		{
			name: "WhiteoutDirectoryName",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside")),
				tarLayer(t, tarReg(".wh.etc/somefile", "keep")),
			},
		},
		{
			name: "WhiteoutRelativePath",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside")),
				tarLayer(t, tarReg("dne/../.wh.etc", "")),
			},
		},
		{
			name: "WhiteoutOpaque",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "old"), tarReg("etc/shadow", "secret").withMode(0o600)),
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/.wh..wh..opq", ""), tarReg("etc/group", "new")),
			},
		},
		{
			name: "WhiteoutOpaqueOutOfOrder",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "old"), tarReg("etc/shadow", "secret").withMode(0o600)),
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/group", "new"), tarReg("etc/.wh..wh..opq", "")),
			},
		},
		{
			name: "RepeatedOpaqueWhiteout",
			layers: [][]byte{
				tarLayer(t, tarDir("dir/", 0o755), tarReg("dir/oldfile", "stale")),
				tarLayer(t, repeatedOpaqueEntries...),
			},
		},
		{
			name: "WhiteoutPrefixCollision",
			layers: [][]byte{
				tarLayer(t, tarDir("dir1/", 0o755), tarReg("dir1/f", "gone"), tarDir("dir1-before/", 0o755), tarReg("dir1-before/f", "stay")),
				tarLayer(t, tarReg(".wh.dir1", "")),
			},
		},
		{
			name: "WhiteoutThenRecreateSameLayer",
			layers: [][]byte{
				tarLayer(t, tarDir("foo/", 0o755), tarReg("foo/old", "old1")),
				tarLayer(t, tarReg(".wh.foo", ""), tarReg("foo", "new1").withMode(0o600)),
			},
		},
		{
			name: "WhiteoutOnlyAndEmptyLayers",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o755), tarReg("d/a", "a"), tarReg("d/b", "b")),
				emptyTar,
				tarLayer(t, tarDir("d/", 0o755), tarReg("d/.wh.a", "")),
				emptyTar,
			},
		},
		{
			name:         "InvalidWhiteoutRootDot",
			layers:       [][]byte{tarLayer(t, tarReg("keep", "1")), tarLayer(t, tarReg(".wh..", ""))},
			expectReject: true,
		},
		{
			name:         "InvalidWhiteoutRootParent",
			layers:       [][]byte{tarLayer(t, tarReg("keep", "1")), tarLayer(t, tarReg(".wh...", ""))},
			expectReject: true,
		},
		{
			name:         "InvalidWhiteoutSubdirParent",
			layers:       [][]byte{tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "1")), tarLayer(t, tarReg("etc/.wh...", ""))},
			expectReject: true,
		},
		{
			name: "SymlinkOverrideDirectoryCrossLayerHardlinkRejected",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarDir("/localetc/", 0o755)),
				tarLayer(t, tarSymlink("localetc", "/etc"), tarLink("/localetc/localpasswd", "/etc/passwd")),
			},
			expectReject: true,
		},
		{
			name: "SymlinkOverrideDirectoryRelativeCrossLayerHardlinkRejected",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarDir("/localetc/", 0o755)),
				tarLayer(t, tarSymlink("localetc", "../../etc"), tarLink("/localetc/localpasswd", "/etc/passwd")),
			},
			expectReject: true,
		},
		{
			name: "SymlinkOverrideDirectory",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarDir("/localetc/", 0o755)),
				tarLayer(t, tarSymlink("localetc", "/etc")),
			},
		},
		{
			name: "DirectoryOverrideSymlink",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarSymlink("localetc", "/etc")),
				tarLayer(t, tarDir("/localetc/", 0o755), tarReg("/localetc/localpasswd", "newdir")),
			},
		},
		{
			name: "DirectoryOverrideSymlinkAndHardlink",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("/etc/passwd", "inside"), tarSymlink("localetc", "etc"), tarLink("/localetc/localpasswd", "/etc/passwd")),
				tarLayer(t, tarDir("/localetc/", 0o755), tarReg("/localetc/localpasswd", "different")),
			},
		},
		{
			name: "SymlinkToDirCase5",
			layers: [][]byte{
				tarLayer(t, tarDir("bin/", 0o755), tarReg("bin/actualbinary", "bin").withMode(0o755), tarSymlink("bin/myapp", "actualbinary")),
				tarLayer(t, tarDir("bin/", 0o755), tarReg("bin/.wh.myapp", ""), tarDir("bin/myapp/", 0o755), tarReg("bin/myapp/sub", "ok")),
			},
		},
		{
			name: "TypeFlipFlop3Layers",
			layers: [][]byte{
				tarLayer(t, tarDir("a/", 0o755), tarReg("a/child", "1"), tarReg("b", "file1"), tarSymlink("c", "b")),
				tarLayer(t, tarReg("a", "nowfile"), tarDir("b/", 0o750), tarReg("b/sub", "2"), tarDir("c/", 0o755), tarReg("c/x", "3")),
				tarLayer(t, tarDir("a/", 0o700), tarReg("a/new", "4"), tarReg("b", "file2").withMode(0o600), tarSymlink("c", "a/new")),
			},
		},
		{
			name: "SpecialFileReplacements",
			layers: [][]byte{
				tarLayer(t, tarChar("node1", 1, 3).withMode(0o600), tarBlock("node2", 1, 0), tarFifo("pipe1")),
				tarLayer(t, tarBlock("node1", 8, 1), tarDir("node2/", 0o755), tarReg("node2/f", "dirnow"), tarChar("pipe1", 1, 5).withMode(0o666)),
			},
		},
		{
			name: "ImplicitParentPreservesLowerMeta",
			layers: [][]byte{
				tarLayer(t, tarDir("d1/", 0o700).withOwner(1000, 1001).withXattrs("user.dir", "lower"), tarReg("d1/lower.txt", "lo")),
				tarLayer(t, tarReg("d1/upper.txt", "hi")),
			},
		},
		{
			// OverlayFS keeps the read-only lower layer's st_nlink when an upper
			// layer deletes or replaces one link of a lower hardlink group,
			// whereas nydus merge flattens to the exact surviving link count.
			name: "HardlinksAcrossLayers",
			layers: [][]byte{
				tarLayer(t,
					tarReg("h1", "shared"), tarLink("h2", "h1"), tarLink("h3", "h1"),
					tarSymlink("s1", "target"), tarLink("s2", "s1"),
					tarFifo("p1"), tarLink("p2", "p1"),
				),
				tarLayer(t, tarReg(".wh.h2", ""), tarReg("h3", "replaced").withMode(0o600), tarReg(".wh.s2", "")),
			},
		},
		{
			name: "XattrACLSpecialBitsNonUTF8AndBigDir",
			layers: [][]byte{
				tarLayer(t, append([]tarEntry{
					tarDir("xdir/", 0o755).withXattrs("user.a", "1", "user.b", "2"),
					tarReg("capfile", "bin").withMode(0o4755).withXattrs("security.capability", capNetBind),
					tarReg("selinuxfile", "se").withMode(0o2644).withXattrs("security.selinux", "unconfined_u:object_r:default_t:s0\x00"),
					tarReg("aclfile", "acl").withXattrs("system.posix_acl_access", aclAccess),
					tarReg("caf\xe9-lo", "lo").withFormat(tar.FormatGNU),
				}, lowerBigDir...)...),
				tarLayer(t, append([]tarEntry{
					tarDir("xdir/", 0o1755).withXattrs("user.a", "updated", "user.b", "2"),
					tarReg("caf\xe9-hi", "hi").withFormat(tar.FormatGNU),
				}, upperBigDir...)...),
			},
		},
		{
			name:       "SandwichDuplicateLayersWithWhiteoutAndHardlinks",
			layers:     [][]byte{sandwichLayerA, sandwichWh, sandwichLayerA},
			checkNlink: true,
		},
		{
			name:   "MergedWideDir2000Entries",
			layers: [][]byte{tarLayer(t, lowerWideDir...), tarLayer(t, upperWideDir...)},
		},
		{
			name: "ExtendedOwnersAndTimestamps",
			layers: [][]byte{
				tarLayer(t,
					tarDir("t/", 0o755).withOwner(100000, 65536).withMtime(time.Unix(5000000000, 0)),
					tarReg("t/epoch", "e").withOwner(65535, 65535).withMtime(time.Unix(0, 0)),
					tarReg("t/nsec", "n").withOwner(4294967294, 0).withMtime(time.Unix(1700000000, 123456789)).withFormat(tar.FormatPAX),
					tarSymlink("t/y2100", "nsec").withOwner(70000, 70001).withMtime(time.Unix(4102444800, 0)),
					tarFifo("t/pre1970").withMode(0o600).withOwner(1, 2).withMtime(time.Unix(-86400, 0)).withFormat(tar.FormatPAX),
				),
				tarLayer(t,
					tarDir("t/", 0o711).withOwner(200000, 0).withMtime(time.Unix(1700000123, 987654321)).withFormat(tar.FormatPAX),
					tarReg("t/upper", "u").withMode(0o640).withOwner(65536, 4294967294).withMtime(time.Unix(5000000001, 1)).withFormat(tar.FormatPAX),
				),
			},
			checkNlink: true,
		},
		{
			name: "DirMtimeFromTopHeader",
			layers: [][]byte{
				tarLayer(t,
					tarDir("d/", 0o755), tarReg("d/f", "f"),
					tarDir("e/", 0o755).withMtime(time.Unix(1600000000, 5)),
					tarDir("e/sub/", 0o755).withMtime(time.Unix(1600000001, 0)),
					tarDir("recent/", 0o755).withMtime(time.Now().Add(-5*time.Minute).Truncate(time.Second)),
				),
				tarLayer(t,
					tarDir("d/", 0o755).withMtime(time.Unix(1700000999, 42)).withFormat(tar.FormatPAX),
					tarReg("d/g", "g"),
				),
			},
		},
		{
			name: "SetgidLateParentDirHeader",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o2755).withOwner(0, 1000)),
				tarLayer(t, tarReg("d/sub/file", "late"), tarDir("d/", 0o2755).withOwner(0, 2000)),
			},
		},
		{
			name: "SetgidEarlyParentDirHeader",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o2755).withOwner(0, 1000)),
				tarLayer(t, tarDir("d/", 0o2755).withOwner(0, 2000), tarReg("d/sub/file", "early")),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			blobDir, blobs, err := tryBuildLayerBlobs(t, work, layout, tc.layers)
			if tc.expectReject {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)

			mergedBoot := filepath.Join(work, "merged.boot")
			env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", mergedBoot}, blobs...)...)

			ref, exempt, err := overlayOracle(t, work, tc.layers)
			require.NoError(t, err)

			img := fixture.Image{Layout: layout, Bootstrap: mergedBoot, BlobDir: blobDir, Blobs: blobs, Merged: true}
			verifyMergedTree(t, img, ref, exempt, tc.checkNlink)
		})
	}
}

func TestDeepLayerStackMerge(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)
	layout := fixture.MustLayout(t, mergeTarLayout)

	const numLayers = 12
	layers := make([][]byte, 0, numLayers)
	for i := range numLayers {
		entries := []tarEntry{
			tarDir("layers/", 0o755),
			tarReg(fmt.Sprintf("layers/l%02d.txt", i), strings.Repeat(string(byte('a'+i)), 4096+i*17)),
			tarReg("layers/shared.txt", fmt.Sprintf("from-layer-%02d!!!", i)),
		}
		if i > 0 && i%3 == 0 {
			entries = append(entries, tarReg(fmt.Sprintf("layers/.wh.l%02d.txt", i-1), ""))
		}
		layers = append(layers, tarLayer(t, entries...))
	}

	work := env.WorkDir(t)
	ref, exempt, err := overlayOracle(t, work, layers)
	require.NoError(t, err)

	img := buildMergedImage(t, work, layout, layers)
	verifyMergedTree(t, img, ref, exempt, false)
}

func TestLargeFileMerged(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, mergeTarLayout)

	const bigSize = int64(4<<30 + 4097)
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	require.NoError(t, os.MkdirAll(blobDir, 0o755))

	content, pr := streamMarkedZeroTar("big.bin", bigSize, tar.FormatPAX, []int64{0, 1<<32 - 8, 1 << 32, bigSize - 8})
	defer func() { _ = pr.Close() }()

	blob1, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l1.boot"), pr, layout)
	upperTar := tarLayer(t, tarReg("upper.txt", "hello"))
	blob2, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l2.boot"), bytes.NewReader(upperTar), layout)

	mergedBoot := filepath.Join(work, "merged.boot")
	env.Run(t, env.Nydus(t), "merge", "--bootstrap", mergedBoot, blob1, blob2)

	img := fixture.Image{Layout: layout, Bootstrap: mergedBoot, BlobDir: blobDir, Blobs: []string{blob1, blob2}, Merged: true}
	forEachMergedMount(t, img, func(t *testing.T, mnt string) {
		gotUpper, err := os.ReadFile(filepath.Join(mnt, "upper.txt"))
		assert.NoError(t, err)
		assert.Equal(t, "hello", string(gotUpper))
		verifyMarkedZeroFile(t, filepath.Join(mnt, "big.bin"), bigSize, content)
	})
}

// TestDeepLayerStackFsopenMount exercises 225 distinct data layers + 10 empty +
// 5 duplicate layers (exceeding mount(2)'s 4095-byte options-page limit) to
// verify fsopen/fsconfig mounting and empty/duplicate deduplication.
func TestDeepLayerStackFsopenMount(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, mergeTarLayout)

	const (
		distinctData = 225
		emptyCount   = 10
		dupCount     = 5
	)
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	require.NoError(t, os.MkdirAll(blobDir, 0o755))

	dataBlobs := make([]string, distinctData)
	sem := make(chan struct{}, max(2, runtime.NumCPU()))
	var (
		wg          sync.WaitGroup
		buildFailed sync.Once
		firstErr    error
	)
	for idx := range distinctData {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			layerBytes, err := writeGoTar(
				tarDir("d/", 0o755),
				tarReg(fmt.Sprintf("d/f%03d", idx), fmt.Sprintf("layer-data-%05d", idx)),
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
			blob, err := tryBuildTarLayer(t, layerDir, filepath.Join(work, fmt.Sprintf("deep-%03d.boot", idx)), layerBytes, layout)
			if err != nil {
				buildFailed.Do(func() { firstErr = err })
				return
			}
			dst := filepath.Join(blobDir, filepath.Base(blob))
			if err := os.Link(blob, dst); err != nil && !os.IsExist(err) {
				buildFailed.Do(func() { firstErr = err })
				return
			}
			dataBlobs[idx] = dst
		})
	}
	wg.Wait()
	require.NoError(t, firstErr)

	emptyDir := filepath.Join(work, "deep-empty")
	require.NoError(t, os.MkdirAll(emptyDir, 0o755))
	emptyBlob, _ := fixture.BuildTar(t, emptyDir, filepath.Join(work, "deep-empty.boot"), bytes.NewReader(emptyTar), layout)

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

	merged := filepath.Join(work, "merged-deep.boot")
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, sources...)...)

	tags, err := erofs.DeviceTags(merged)
	require.NoError(t, err)
	wantTags := make([]string, distinctData)
	for i, b := range dataBlobs {
		wantTags[i] = filepath.Base(b)
	}
	assert.Equal(t, wantTags, tags)

	img := fixture.Image{Layout: layout, Bootstrap: merged, BlobDir: blobDir, Blobs: dataBlobs, Merged: true}
	forEachMergedMount(t, img, func(t *testing.T, mnt string) {
		for idx := range distinctData {
			got, err := os.ReadFile(filepath.Join(mnt, fmt.Sprintf("d/f%03d", idx)))
			assert.NoError(t, err)
			assert.Equal(t, fmt.Sprintf("layer-data-%05d", idx), string(got))
		}
	})
}

// TestImplicitDirMergePerformance guards against O(dirs * layers * depth^2 * entries)
// regressions in mkparent_copy_up when an upper layer creates many implicit
// directory chains above a deep multi-layer stack. Runs serially so parallel
// tests do not skew the wall-clock bound.
func TestImplicitDirMergePerformance(t *testing.T) {
	const (
		numLayers     = 64
		filesPerLayer = 200
		newChains     = 3000
	)
	work := env.WorkDir(t)

	layers := make([][]byte, 0, numLayers)
	for i := range numLayers {
		entries := make([]tarEntry, 0, filesPerLayer+newChains)
		for j := range filesPerLayer {
			entries = append(entries, tarReg(fmt.Sprintf("usr/lib/a/b/c/pkg%02d_%03d", i, j), "x"))
		}
		if i == numLayers-1 {
			for k := range newChains {
				entries = append(entries, tarReg(fmt.Sprintf("usr/lib/a/b/c/new%04d/d/e/f", k), "y"))
			}
		}
		layers = append(layers, tarLayer(t, entries...))
	}
	_, blobs, err := tryBuildLayerBlobs(t, work, layoutTarZstd, layers)
	require.NoError(t, err)

	merged := filepath.Join(work, "merged.boot")
	start := time.Now()
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, blobs...)...)
	elapsed := time.Since(start)
	assert.Less(t, elapsed, 10*time.Second, "merging %d layers with %d implicit dir chains took too long: %v", numLayers, newChains, elapsed)
}

func TestMultiLayerTarMergeBoundaries(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, mergeTarLayout)

	t.Run("CrossLayerHardlinkRejected", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		require.NoError(t, os.MkdirAll(blobDir, 0o755))

		upperTar := tarLayer(t, tarLink("etc/link", "etc/passwd"))
		_, err := tryBuildTarLayer(t, blobDir, filepath.Join(work, "l1.boot"), upperTar, layout)
		assert.Error(t, err)
	})

	t.Run("WhiteoutThroughLowerSymlink", func(t *testing.T) {
		t.Parallel()
		l0 := tarLayer(t, tarDir("real/", 0o755), tarReg("real/keep", "safe"), tarReg("real/stay", "untouched"), tarSymlink("sym", "real"))
		l1 := tarLayer(t, tarReg("sym/.wh.keep", ""))

		img := buildMergedImage(t, env.WorkDir(t), layout, [][]byte{l0, l1})
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			for rel, want := range map[string]string{"real/keep": "safe", "real/stay": "untouched"} {
				got, err := os.ReadFile(filepath.Join(mnt, rel))
				assert.NoError(t, err, rel)
				assert.Equal(t, want, string(got), rel)
			}
			fi, err := os.Lstat(filepath.Join(mnt, "sym"))
			if assert.NoError(t, err) {
				assert.True(t, fi.IsDir())
			}
			_, err = os.Lstat(filepath.Join(mnt, "sym/.wh.keep"))
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	})

	t.Run("OrphanWhiteoutsMaterializeParents", func(t *testing.T) {
		t.Parallel()
		l0 := tarLayer(t,
			tarDir("sg/", 0o2755).withOwner(0, 1000),
			tarSymlink("bin", "usr/bin"),
			tarDir("keep/", 0o755),
			tarReg("keep/x", "x"),
		)
		l1 := tarLayer(t,
			tarReg("orphan/sub/.wh.z", ""),
			tarReg("sg/child/.wh.z", ""),
			tarReg("bin/.wh.z", ""),
			tarReg("keep/.wh.nothing", ""),
		)

		img := buildMergedImage(t, env.WorkDir(t), layout, [][]byte{l0, l1})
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
				st := lstat(t, filepath.Join(mnt, tc.path))
				assert.Equal(t, uint32(unix.S_IFDIR), st.Mode&unix.S_IFMT, tc.path)
				assert.Equal(t, uint32(0o755), st.Mode&0o7777, tc.path)
				assert.Equal(t, tc.gid, st.Gid, tc.path)
			}
			_, err := os.Lstat(filepath.Join(mnt, "usr"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			got, err := os.ReadFile(filepath.Join(mnt, "keep/x"))
			assert.NoError(t, err)
			assert.Equal(t, "x", string(got))
		})
	})

	t.Run("EmptyAndDuplicateNativeLayersDeviceTableDedup", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")

		l0 := tarLayer(t, tarDir("app/", 0o755), tarReg("app/a", strings.Repeat("a", 5000)))
		l2 := tarLayer(t, tarDir("app/", 0o755), tarReg("app/b", strings.Repeat("b", 70000)))

		b0, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l0.boot"), bytes.NewReader(l0), layout)
		bEmpty, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "lempty.boot"), bytes.NewReader(emptyTar), layout)
		b2, _ := fixture.BuildTar(t, blobDir, filepath.Join(work, "l2.boot"), bytes.NewReader(l2), layout)

		merged := filepath.Join(work, "merged.boot")
		env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, b0, bEmpty, b0, bEmpty, b2)

		tags, err := erofs.DeviceTags(merged)
		require.NoError(t, err)
		assert.Len(t, tags, 2)

		ref, exempt, err := overlayOracle(t, work, [][]byte{l0, emptyTar, l0, emptyTar, l2})
		require.NoError(t, err)

		img := fixture.Image{Layout: layout, Bootstrap: merged, BlobDir: blobDir, Blobs: []string{b0, b2}, Merged: true}
		verifyMergedTree(t, img, ref, exempt, false)
	})

	t.Run("AllEmptyNativeLayersMountAndOverlay", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)

		layers := [][]byte{
			{},
			emptyTar,
			tarLayer(t, tarDir("emptydir/", 0o755), tarReg("emptydir/zero", ""), tarSymlink("emptydir/link", "zero")),
		}
		img := buildMergedImage(t, work, layout, layers)
		img.Blobs = nil

		tags, err := erofs.DeviceTags(img.Bootstrap)
		require.NoError(t, err)
		assert.Empty(t, tags)

		ref, exempt, err := overlayOracle(t, work, layers)
		require.NoError(t, err)

		verifyMergedTree(t, img, ref, exempt, false, func(t *testing.T, mnt string) {
			ov := mount.Overlay(t, mnt)
			assert.NoError(t, os.WriteFile(filepath.Join(ov, "emptydir/written"), []byte("upper"), 0o644))
			got, err := os.ReadFile(filepath.Join(ov, "emptydir/written"))
			assert.NoError(t, err)
			assert.Equal(t, "upper", string(got))
		})
	})

	t.Run("WhiteoutRootOpaque", func(t *testing.T) {
		t.Parallel()
		l0 := tarLayer(t, tarDir("a/", 0o755), tarReg("a/1", "x"), tarReg("top", "y"))
		l1 := tarLayer(t, tarReg(".wh..wh..opq", ""), tarReg("fresh", "z"))

		img := buildMergedImage(t, env.WorkDir(t), layout, [][]byte{l0, l1})
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			_, err := os.Lstat(filepath.Join(mnt, ".wh..wh..opq"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			for rel, want := range map[string]string{"a/1": "x", "top": "y", "fresh": "z"} {
				got, err := os.ReadFile(filepath.Join(mnt, rel))
				assert.NoError(t, err, rel)
				assert.Equal(t, want, string(got), rel)
			}
		})
	})

	t.Run("ZstdCompressedLayerRejectedCleanly", func(t *testing.T) {
		t.Parallel()
		work := env.WorkDir(t)
		blobDir := filepath.Join(work, "blobs")
		require.NoError(t, os.MkdirAll(blobDir, 0o755))

		zstdFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00}
		_, err := tryBuildTarLayer(t, blobDir, filepath.Join(work, "zstd.boot"), zstdFrame, layout)
		assert.Error(t, err)
	})

	t.Run("HardlinkSurvivingNlink", func(t *testing.T) {
		t.Parallel()
		l0 := tarLayer(t,
			tarReg("h1", "shared"), tarLink("h2", "h1"), tarLink("h3", "h1"),
			tarFifo("p1"), tarLink("p2", "p1"),
		)
		l1 := tarLayer(t, tarReg(".wh.h2", ""), tarReg("h3", "replaced").withMode(0o600))

		img := buildMergedImage(t, env.WorkDir(t), layout, [][]byte{l0, l1})
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			assert.EqualValues(t, 1, lstat(t, filepath.Join(mnt, "h1")).Nlink)
			assert.EqualValues(t, 1, lstat(t, filepath.Join(mnt, "h3")).Nlink)
			p1 := lstat(t, filepath.Join(mnt, "p1"))
			p2 := lstat(t, filepath.Join(mnt, "p2"))
			assert.Equal(t, p1.Ino, p2.Ino)
			assert.EqualValues(t, 2, p1.Nlink)
		})
	})

	t.Run("SameLayerFileThenWhiteout", func(t *testing.T) {
		t.Parallel()
		l0 := tarLayer(t, tarReg("bar", "lower"))
		l1Hidden := tarLayer(t, tarReg("bar", "upper"), tarReg(".wh.bar", ""))
		l1Visible := tarLayer(t, tarReg(".wh.bar", ""), tarReg("bar", "upper"))

		imgHidden := buildMergedImage(t, filepath.Join(env.WorkDir(t), "hidden"), layout, [][]byte{l0, l1Hidden})
		forEachMergedMount(t, imgHidden, func(t *testing.T, mnt string) {
			for _, absent := range []string{".wh.bar", "bar"} {
				_, err := os.Lstat(filepath.Join(mnt, absent))
				assert.ErrorIs(t, err, os.ErrNotExist, absent)
			}
		})

		imgVisible := buildMergedImage(t, filepath.Join(env.WorkDir(t), "visible"), layout, [][]byte{l0, l1Visible})
		forEachMergedMount(t, imgVisible, func(t *testing.T, mnt string) {
			_, err := os.Lstat(filepath.Join(mnt, ".wh.bar"))
			assert.ErrorIs(t, err, os.ErrNotExist)
			got, err := os.ReadFile(filepath.Join(mnt, "bar"))
			assert.NoError(t, err)
			assert.Equal(t, "upper", string(got))
		})
	})

	t.Run("SparseFilesAcrossLayers", func(t *testing.T) {
		t.Parallel()
		env.MustHaveRoot(t)
		work := env.WorkDir(t)

		var l0 bytes.Buffer
		l0.Write(paxSparse10Member("sp_keep", 131072, [][2]int64{{0, 6}, {65536, 6}}, [][]byte{[]byte("HEAD00"), []byte("MID000")}))
		l0.Write(paxSparse10Member("sp_to_dense", 65536, [][2]int64{{4096, 5}}, [][]byte{[]byte("OLD00")}))
		l0.Write(paxSparse10Member("sp_hl", 65536, [][2]int64{{8192, 6}}, [][]byte{[]byte("HLSP00")}))
		l0.Write(tarLayer(t, tarLink("sp_hl_alias", "sp_hl"), tarReg("dense_to_sp", "DENSE")))

		var l1 bytes.Buffer
		l1.Write(paxSparse10Member("dense_to_sp", 131072, [][2]int64{{0, 4}, {131068, 4}}, [][]byte{[]byte("NEW0"), []byte("END0")}))
		l1.Write(tarLayer(t, tarReg("sp_to_dense", "NOWDENSE"), tarReg(".wh.sp_hl", "")))

		layers := [][]byte{l0.Bytes(), l1.Bytes()}
		img := buildMergedImage(t, work, layout, layers)
		ref, exempt, err := overlayOracle(t, work, layers)
		require.NoError(t, err)
		verifyMergedTree(t, img, ref, exempt, false)
	})

	t.Run("LargeSparseFileMerged", func(t *testing.T) {
		t.Parallel()
		const realSize = int64(4<<30 + 16384)
		marks := [][2]int64{{0, 8}, {1<<32 - 8, 8}, {1 << 32, 8}, {realSize - 8, 8}}
		payloads := [][]byte{[]byte("SP_HEAD!"), []byte("SP_4G_M!"), []byte("SP_4G_P!"), []byte("SP_TAIL!")}

		var l0 bytes.Buffer
		l0.Write(paxSparse10Member("big.sparse", realSize, marks, payloads))
		l0.Write(emptyTar)
		l1 := tarLayer(t, tarReg("upper.txt", "upper"))

		img := buildMergedImage(t, env.WorkDir(t), layout, [][]byte{l0.Bytes(), l1})
		forEachMergedMount(t, img, func(t *testing.T, mnt string) {
			gotUpper, err := os.ReadFile(filepath.Join(mnt, "upper.txt"))
			assert.NoError(t, err)
			assert.Equal(t, "upper", string(gotUpper))

			f, err := os.Open(filepath.Join(mnt, "big.sparse"))
			require.NoError(t, err)
			defer func() { _ = f.Close() }()

			var st unix.Stat_t
			require.NoError(t, unix.Fstat(int(f.Fd()), &st))
			assert.Equal(t, realSize, st.Size)

			buf := make([]byte, 8)
			for i, seg := range marks {
				n, err := f.ReadAt(buf, seg[0])
				assert.NoError(t, err)
				assert.Equal(t, 8, n)
				assert.Equal(t, payloads[i], buf)
			}
			hole := make([]byte, 4096)
			zero := make([]byte, 4096)
			for _, off := range []int64{4096, 1<<31 + 4096, 1<<32 + 4096} {
				n, err := f.ReadAt(hole, off)
				assert.NoError(t, err)
				assert.Equal(t, len(hole), n)
				assert.True(t, bytes.Equal(hole, zero), "hole at offset %d must be zero", off)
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
