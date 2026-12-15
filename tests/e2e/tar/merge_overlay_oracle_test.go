package tar

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

// TestMergeMatchesOverlaySnapshotter compares merged images built with
// tar-erofs-lz4-ebs against containerd's overlayfs snapshotter oracle.
func TestMergeMatchesOverlaySnapshotter(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	acl := namedUserACL(1000, 7, 7, 5, 7, 5)
	aclMask7 := namedUserACL(1000, 7, 7, 5, 7, 0)
	aclMinimal := minimalACL(7, 5, 0)

	layerA := tarLayer(t, tarDir("a/", 0o755), tarReg("a/one", "1"), tarReg("a/two", "2"))
	layerB := tarLayer(t, tarReg("a/.wh.one", ""), tarReg("b", "b"))

	symlinkChainL0 := []tarEntry{
		tarDir("real/", 0o700).withXattrs("user.tag", "old"),
		tarSymlink("dotdot_alias", "not-present/../real"),
		tarSymlink("hop_0", "real"),
	}
	for i := 1; i <= 40; i++ {
		symlinkChainL0 = append(symlinkChainL0, tarSymlink(fmt.Sprintf("hop_%d", i), fmt.Sprintf("hop_%d", i-1)))
	}

	cases := []struct {
		name               string
		layers             [][]byte
		requireZeroByteACL bool
	}{
		{
			name: "ExplicitDirHeaderReplacesXattrs",
			layers: [][]byte{
				tarLayer(t,
					tarDir("x/", 0o750).withXattrs("user.a", "1", "user.b", "1", "security.selinux", "unconfined_u:object_r:default_t:s0\x00"),
					tarDir("x_acl/", 0o750).withXattrs("system.posix_acl_default", acl),
					tarDir("y/", 0o755).withXattrs("user.keep", "1"),
					tarDir("z/", 0o755).withXattrs("user.z", "1"),
					tarReg("z/old", "o"),
				),
				tarLayer(t,
					tarDir("x/", 0o755).withXattrs("user.b", "2", "user.c", "3"),
					tarDir("x_acl/", 0o755).withXattrs("user.upper_only", "added"),
					tarDir("y/", 0o700),
					tarReg("z/new", "n"),
				),
			},
		},
		{
			name: "DirACLThenChmodHeader",
			layers: [][]byte{
				tarLayer(t, tarDir("acl/", 0o775).withXattrs("system.posix_acl_access", acl), tarDir("keep/", 0o775).withXattrs("system.posix_acl_access", acl)),
				tarLayer(t, tarDir("acl/", 0o700), tarReg("keep/f", "f")),
			},
		},
		{
			name: "OpaqueImplicitDirKeepsLowerXattrs",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o750).withXattrs("user.k", "v"), tarReg("d/old", "old")),
				tarLayer(t, tarReg("d/.wh..wh..opq", ""), tarReg("d/new", "new")),
			},
		},
		{
			name: "OpaqueExplicitDirReplacesXattrs",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o750).withXattrs("user.k", "v"), tarReg("d/old", "old")),
				tarLayer(t, tarDir("d/", 0o755).withXattrs("user.n", "w"), tarReg("d/.wh..wh..opq", ""), tarReg("d/new", "new")),
			},
		},
		{
			name: "WhiteoutThenRecreateDirWithXattrs",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o750).withXattrs("user.old", "1"), tarReg("d/f", "f")),
				tarLayer(t, tarReg(".wh.d", "")),
				tarLayer(t, tarDir("d/", 0o755).withXattrs("user.new", "2")),
			},
		},
		{
			name: "DirTypedWhiteouts",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "p"), tarDir("var/", 0o755), tarReg("var/old", "o"), tarReg("gone", "g")),
				tarLayer(t, tarDir(".wh.etc/", 0o755), tarDir("var/", 0o755), tarDir("var/.wh..wh..opq/", 0o755), tarReg("var/new", "n"), tarSymlink(".wh.gone", "x")),
			},
		},
		{
			name: "ImplicitDirReplacesLowerFile",
			layers: [][]byte{
				tarLayer(t, tarReg("a", "file")),
				tarLayer(t, tarReg("a/f", "f")),
			},
		},
		{
			name: "SetgidImplicitSubdirs",
			layers: [][]byte{
				tarLayer(t, tarDir("sg/", 0o2755).withOwner(0, 1000)),
				tarLayer(t, tarReg("sg/sub/deeper/f", "f")),
			},
		},
		{
			name: "CrossLayerSetgidDirGidMinusOneVsExplicitZero",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o2755).withOwner(0, 1234), tarDir("plain/", 0o755).withOwner(0, 1234)),
				tarLayer(t,
					tarReg("d/gid_minus_one", "m1").withOwner(0, -1),
					tarReg("d/gid_zero", "z0"),
					tarDir("d/sub/", 0o2755).withOwner(0, -1),
					tarReg("d/sub/child", "ch").withOwner(0, -1),
					tarReg("d/orig", "hl").withOwner(0, -1),
					tarLink("plain/lnk", "d/orig").withOwner(0, -1),
					tarReg("plain/gid_minus_one", "pl").withOwner(0, -1),
				),
			},
		},
		{
			name: "LateVsEarlyDirHeaderUidMinusOneAndExplicitZero",
			layers: [][]byte{
				tarLayer(t,
					tarDir("late_keep/", 0o755).withOwner(1234, 2345),
					tarDir("early_minus_one/", 0o755).withOwner(1234, 2345),
					tarDir("late_zero/", 0o755).withOwner(1234, 2345),
					tarDir("sg_parent/", 0o755),
					tarDir("sg_parent/lower_sub/", 0o755).withOwner(1234, 2345),
				),
				tarLayer(t,
					tarReg("late_keep/file", "lk"),
					tarDir("late_keep/", 0o750).withOwner(-1, -1),
					tarDir("early_minus_one/", 0o750).withOwner(-1, -1),
					tarReg("early_minus_one/file", "em"),
					tarReg("late_zero/file", "lz"),
					tarDir("late_zero/", 0o750),
					tarDir("sg_parent/", 0o2755).withOwner(0, 999),
					tarReg("sg_parent/lower_sub/file", "sl"),
					tarDir("sg_parent/lower_sub/", 0o750).withOwner(-1, -1),
					tarReg("sg_parent/fresh_sub/file", "sf"),
					tarDir("sg_parent/fresh_sub/", 0o750).withOwner(-1, -1),
				),
			},
		},
		{
			name:   "EmptyAndDuplicateLayers",
			layers: [][]byte{layerA, emptyTar, layerB, layerA, emptyTar},
		},
		{
			name: "ImplicitDirShadowsLowerSymlink",
			layers: [][]byte{
				tarLayer(t, tarDir("usr/", 0o755), tarDir("usr/bin/", 0o700).withXattrs("user.tag", "old"), tarReg("usr/bin/sh", "old-sh"), tarSymlink("bin", "usr/bin")),
				tarLayer(t, tarReg("bin/tool", "upper-tool")),
			},
		},
		{
			name: "OpaqueThenImplicitRecreateDir",
			layers: [][]byte{
				tarLayer(t, tarDir("p/", 0o755), tarDir("p/sub/", 0o700).withXattrs("user.tag", "old"), tarReg("p/sub/old", "old")),
				tarLayer(t, tarReg("p/.wh..wh..opq", "")),
				tarLayer(t, tarReg("p/sub/new", "new")),
			},
		},
		{
			name: "DirectWhiteoutBlocksMkparentCopyUp",
			layers: [][]byte{
				tarLayer(t, tarDir("q/", 0o755), tarDir("q/sub/", 0o700).withXattrs("user.tag", "old"), tarReg("q/sub/old", "old")),
				tarLayer(t, tarReg("q/.wh.sub", "")),
				tarLayer(t, tarReg("q/sub/new", "new")),
			},
		},
		{
			name: "SingleLayerWithWhiteout",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o755), tarReg("d/file", "ok"), tarReg(".wh.missing", ""), tarReg("d/.wh.absent", "")),
			},
		},
		{
			name: "ImplicitDirSymlinkRelativeDotDotAnd41Hops",
			layers: [][]byte{
				tarLayer(t, symlinkChainL0...),
				tarLayer(t, tarReg("dotdot_alias/new", "dd"), tarReg("hop_39/new", "40"), tarReg("hop_40/new", "41")),
			},
		},
		{
			name: "LateExplicitDirHeaderACLChmodMask",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o755), tarDir("e/", 0o755)),
				tarLayer(t,
					tarReg("d/new", "v"),
					tarDir("d/", 0o740).withXattrs("system.posix_acl_access", aclMask7),
					tarDir("e/", 0o740).withXattrs("system.posix_acl_access", aclMask7),
				),
			},
		},
		{
			name: "MinimalAccessACLFoldsToModeOnAllPaths",
			layers: [][]byte{
				tarLayer(t,
					tarDir("m_late/", 0o750).withXattrs("system.posix_acl_access", aclMask7),
					tarDir("p_parent/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
				),
				tarLayer(t,
					tarReg("m_late/new", "m"),
					tarDir("m_late/", 0o740).withXattrs("system.posix_acl_access", aclMinimal),
					tarDir("m_norm/", 0o740).withXattrs("system.posix_acl_access", aclMinimal),
					tarReg("m_file", "f").withMode(0o640).withXattrs("system.posix_acl_access", aclMinimal),
					tarReg("p_parent/min_file", "f").withMode(0o640).withXattrs("system.posix_acl_access", aclMinimal),
					tarDir("m_def/", 0o750).withXattrs("system.posix_acl_default", aclMinimal),
				),
			},
		},
		{
			name: "UpperParentDefaultACLDoesNotOverrideLowerImplicitSubdirACL",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o755), tarDir("d/sub/", 0o750).withXattrs("system.posix_acl_default", namedUserACL(2000, 7, 5, 5, 7, 0))),
				tarLayer(t, tarDir("d/", 0o750).withXattrs("system.posix_acl_default", aclMask7), tarReg("d/sub/f", "hi")),
			},
		},
		{
			name: "DefaultACLImplicitSubdirInheritance",
			layers: [][]byte{
				tarLayer(t,
					tarDir("acl/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
					tarDir("minacl/", 0o750).withXattrs("system.posix_acl_default", aclMinimal),
				),
				tarLayer(t, tarReg("acl/sub/file", "hi"), tarSymlink("acl/sub/sym", "file"), tarReg("minacl/sub/file", "mi")),
			},
		},
		{
			name: "CrossDirHardlinkAndLaterParentACLClear",
			layers: [][]byte{
				tarLayer(t,
					tarDir("z/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
					tarDir("z2/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
				),
				tarLayer(t,
					tarReg("z/orig", "orig"), tarLink("a_alias", "z/orig"),
					tarReg("a_first", "root"), tarLink("z/z_link", "a_first"),
					tarReg("z/sub/old", "old"), tarReg("z2/sub/old", "old2"),
				),
				tarLayer(t,
					tarDir("z/sub/", 0o755), tarReg("z/sub/new", "new"),
					tarDir("z2/", 0o755), tarDir("z2/sub/", 0o755), tarReg("z2/sub/new", "new2"),
				),
			},
		},
		{
			name: "SameLayerWhiteoutThenExplicitDirRecreateVsOpaqueAndCrossLayer",
			layers: [][]byte{
				tarLayer(t,
					tarDir("demo/", 0o700).withXattrs("user.tag", "old"), tarReg("demo/old", "keep-old"),
					tarDir("demo_opq/", 0o755), tarReg("demo_opq/old", "hide-opq"),
					tarDir("demo_cross/", 0o755), tarReg("demo_cross/old", "hide-cross"),
				),
				tarLayer(t,
					tarReg(".wh.demo", ""), tarDir("demo/", 0o750).withXattrs("user.new", "yes"), tarReg("demo/new", "new-plain"),
					tarReg(".wh.demo_opq", ""), tarDir("demo_opq/", 0o755), tarReg("demo_opq/.wh..wh..opq", ""), tarReg("demo_opq/new", "new-opq"),
					tarReg(".wh.demo_cross", ""),
				),
				tarLayer(t, tarDir("demo_cross/", 0o755), tarReg("demo_cross/new", "new-cross")),
			},
		},
		{
			name: "SingletonHardlinkUnderPromotedDirKeepsCreationOrder",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o2755).withOwner(0, 100).withXattrs("system.posix_acl_default", aclMask7)),
				tarLayer(t,
					tarReg("d/a", "orig").withOwner(0, -1),
					tarDir("d/", 0o2755).withOwner(0, 200).withXattrs("system.posix_acl_default", namedUserACL(2000, 7, 7, 5, 7, 0)),
					tarLink("d/b", "d/a").withOwner(0, -1),
					tarReg("d/a", "overwritten").withOwner(0, -1),
				),
			},
		},
		{
			name: "OverwrittenPromotedDirSubtreeResetsOrder",
			layers: [][]byte{
				tarLayer(t, tarDir("d/", 0o755)),
				tarLayer(t,
					tarReg("d/sub/old", "old"),
					tarDir("d/", 0o755),
					tarDir("d/sub/", 0o755),
					tarReg("d", "now-a-file"),
					tarDir("d/", 0o2755).withOwner(0, 777).withXattrs("system.posix_acl_default", aclMask7),
					tarReg("d/sub/new", "new"),
					tarDir("d/sub/", 0o755).withOwner(0, -1),
				),
			},
		},
	}

	aclClearBase := tarLayer(t,
		tarDir("d_acc/", 0o750).withXattrs("system.posix_acl_access", aclMask7),
		tarDir("d_def/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
		tarDir("p_parent/", 0o750).withXattrs("system.posix_acl_default", aclMask7),
	)
	for _, clearCase := range []struct {
		name               string
		emptyVal           string
		requireZeroByteACL bool
	}{
		{name: "ExplicitEmptyACLHeaderV2ClearsAccessAndDefault", emptyVal: "\x02\x00\x00\x00"},
		{name: "ExplicitEmptyACLZeroBytesClearsAccessAndDefault", emptyVal: "", requireZeroByteACL: true},
	} {
		cases = append(cases, struct {
			name               string
			layers             [][]byte
			requireZeroByteACL bool
		}{
			name: clearCase.name,
			layers: [][]byte{
				aclClearBase,
				tarLayer(t,
					tarReg("d_acc/new", "a"),
					tarDir("d_acc/", 0o740).withXattrs("system.posix_acl_access", clearCase.emptyVal),
					tarReg("d_def/new", "before"),
					tarDir("d_def/", 0o740).withXattrs("system.posix_acl_default", clearCase.emptyVal),
					tarReg("d_def/sub", "after"),
					tarDir("p_parent/cleared/", 0o740).withXattrs("system.posix_acl_access", clearCase.emptyVal, "system.posix_acl_default", clearCase.emptyVal),
					tarReg("p_parent/cleared/child", "no-acl"),
					tarReg("p_parent/cleared_file", "no-acl").withMode(0o640).withXattrs("system.posix_acl_access", clearCase.emptyVal),
				),
			},
			requireZeroByteACL: clearCase.requireZeroByteACL,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			if tc.requireZeroByteACL {
				probe := filepath.Join(work, "probe-zero-acl")
				require.NoError(t, os.Mkdir(probe, 0o755))
				if err := unix.Lsetxattr(probe, "system.posix_acl_access", []byte(""), 0); err != nil {
					t.Skipf("host kernel does not support 0-byte POSIX ACL lsetxattr: %v", err)
				}
			}
			ref, exempt, err := overlayOracle(t, work, tc.layers)
			require.NoError(t, err)

			img := buildMergedImage(t, filepath.Join(work, "nydus"), layoutTarEROFSEBS, tc.layers)
			verifyMergedTree(t, img, ref, exempt, true)
		})
	}
}

func assertCharZeroTree(t *testing.T, root string, zeroVisible, checkReaddir bool) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(root, "dev/zero"))
	if zeroVisible {
		assert.NoError(t, err, "dev/zero must be visible in %s", root)
		assert.Equal(t, []byte("keep"), fstest.Xattr(t, filepath.Join(root, "raw_\xfe/file_\xff"), "user.bad\xff"))
	} else {
		assert.ErrorIs(t, err, os.ErrNotExist, "dev/zero must be hidden in %s", root)
		if checkReaddir {
			entries, rerr := os.ReadDir(filepath.Join(root, "dev"))
			if assert.NoError(t, rerr) {
				for _, e := range entries {
					assert.NotEqual(t, "zero", e.Name(), "dev/zero must not appear in readdir of %s", root)
				}
			}
		}
	}
	st := lstat(t, filepath.Join(root, "dev/null"))
	assert.Equal(t, uint32(1), unix.Major(st.Rdev))
	assert.Equal(t, uint32(3), unix.Minor(st.Rdev))
}

// TestCharZeroWhiteoutByLayerRole verifies plain 0:0 character devices vs 1:3
// character devices across single-layer bind mounts (visible) and multi-layer
// OverlayFS stacks (hidden as OverlayFS whiteout).
func TestCharZeroWhiteoutByLayerRole(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	lDev := tarLayer(t,
		tarChar("dev/zero", 0, 0),
		tarChar("dev/null", 1, 3),
		tarBlock("dev/blk0", 0, 0).withMode(0o666),
		tarReg("raw_\xfe/file_\xff", "bind").withXattrs("user.bad\xff", "keep", "user.ok", "yes"),
		tarSymlink("sym_100", strings.Repeat("./", 47)+"x//end"),
		tarSymlink("sym_101", strings.Repeat("./", 48)+"//end"),
		tarSymlink("sym_raw", strings.Repeat("./", 52)+"raw_\xff/"),
	)
	lDevBase := tarLayer(t, tarReg("dev/zero", "lower-file"), tarReg("dev/keep", "still-here"))

	cases := []struct {
		name        string
		layers      [][]byte
		zeroVisible bool
		fullScan    bool
		layouts     []fixture.Layout
	}{
		{name: "SingleBind_Visible", layers: [][]byte{lDev}, zeroVisible: true, fullScan: true, layouts: allMergeLayouts},
		// With an empty upper layer, `dev/` is unmerged in OverlayFS so kernel
		// readdir still lists `zero` while lstat returns ENOENT.
		{name: "WithEmptyUpper_HiddenByOverlayFS", layers: [][]byte{lDev, emptyTar}, zeroVisible: false, fullScan: false, layouts: []fixture.Layout{layoutTarEROFSEBS}},
		{name: "UpperLayer_HidesLower", layers: [][]byte{lDevBase, lDev}, zeroVisible: false, fullScan: true, layouts: []fixture.Layout{layoutTarEROFSEBS}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, layout := range tc.layouts {
				t.Run(layout.Name, func(t *testing.T) {
					work := env.WorkDir(t)
					ref, exempt, err := overlayOracle(t, work, tc.layers)
					require.NoError(t, err)
					assertCharZeroTree(t, ref, tc.zeroVisible, tc.fullScan)

					img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
					if tc.fullScan {
						verifyMergedTree(t, img, ref, exempt, true, func(t *testing.T, mnt string) {
							assertCharZeroTree(t, mnt, tc.zeroVisible, true)
						})
					} else {
						forEachMergedMount(t, img, func(t *testing.T, mnt string) {
							assertCharZeroTree(t, mnt, tc.zeroVisible, true)
						})
					}
				})
			}
		})
	}
}

// TestWhiteoutEdgeCasesAndContainerdSequences covers non-regular whiteout
// entries, root opaque & root `./` headers, and containerd snapshotter /
// DiffTar multi-layer sequences against the overlay oracle.
func TestWhiteoutEdgeCasesAndContainerdSequences(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	capNetRaw := string(fstest.EncodeFileCaps(1<<unix.CAP_NET_RAW, 0))

	cases := []struct {
		name   string
		layers [][]byte
	}{
		{
			name: "SymlinkWhiteoutDoesNotRedirectSingleLayer",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "root:x:0:0\n"), tarSymlink(".wh.x", "/etc"), tarReg(".wh.x/passwd", "EVIL\n").withMode(0o600)),
			},
		},
		{
			name: "SymlinkWhiteoutDoesNotRedirectMultiLayer",
			layers: [][]byte{
				tarLayer(t, tarDir("etc/", 0o755), tarReg("etc/passwd", "root:x:0:0\n")),
				tarLayer(t, tarSymlink(".wh.x", "/etc"), tarReg(".wh.x/passwd", "EVIL\n").withMode(0o600)),
			},
		},
		{
			name: "HardlinkWhiteoutDoesNotMutateTarget",
			layers: [][]byte{
				tarLayer(t,
					tarReg("bin/ping", "ping").withMode(0o4755).withXattrs("security.capability", capNetRaw),
					tarLink("bin/.wh.old", "bin/ping"),
					tarReg("g", "hello"),
					tarLink("d/.wh..wh..opq", "g").withMode(0o700),
				),
			},
		},
		{
			name: "WhiteoutOrderReplaceAndMalformedFields",
			layers: [][]byte{
				tarLayer(t,
					tarReg(".wh.x/child", "c"), tarReg("x", "x"), tarReg(".wh.x", ""),
					tarReg(".wh.y", ""), tarReg(".wh.y/child", "y"),
					tarLink(".wh.dangling", "does/not/exist"),
					tarSymlink(".wh.emptysym", ""),
					tarReg(".wh.badacl", "").withXattrs("system.posix_acl_access", "bogus"),
					tarReg("keep", "ok"),
				),
			},
		},
		{
			name: "NonEmptyWhiteoutAndOpaqueDirs",
			layers: [][]byte{
				tarLayer(t, tarReg("foo", "f"), tarReg("keep", "k"), tarDir("d/", 0o755), tarReg("d/a", "a")),
				tarLayer(t, tarDir(".wh.foo/", 0o700), tarReg(".wh.foo/x", "x"), tarDir("d/.wh..wh..opq/", 0o700), tarReg("d/.wh..wh..opq/y", "y"), tarReg("d/b", "b")),
			},
		},
		{
			name: "RootOpaqueIgnoredLikeOverlayfs",
			layers: [][]byte{
				tarLayer(t, tarReg("a", "a"), tarDir("d/", 0o755), tarReg("d/x", "x")),
				tarLayer(t, tarReg(".wh..wh..opq", ""), tarReg("c", "c")),
			},
		},
		{
			name: "RootDotSlashHeaderIgnored",
			layers: [][]byte{
				tarLayer(t, tarDir("./", 0o700).withOwner(1000, 1000).withXattrs("user.r", "1"), tarReg("f", "f")),
				tarLayer(t, tarDir("./", 0o750).withOwner(2000, 2000), tarReg("g", "g")),
			},
		},
		{
			name: "ContainerdSnapshotRemoveLowerDir",
			layers: [][]byte{
				tarLayer(t, tarDir("dir/", 0o755), tarReg("dir/a", "a"), tarDir("dir/sub/", 0o755), tarReg("dir/sub/b", "b"), tarReg("keep", "k")),
				tarLayer(t, tarReg(".wh.dir", "")),
				tarLayer(t, tarDir("dir/", 0o750), tarReg("dir/new", "n")),
			},
		},
		{
			name: "ContainerdSnapshotChownAndRename",
			layers: [][]byte{
				tarLayer(t, tarDir("old/", 0o755), tarReg("old/f", "body")),
				tarLayer(t, tarReg("old/.wh.f", ""), tarDir("new/", 0o755), tarReg("new/f", "body").withMode(0o600).withOwner(1000, 2000)),
			},
		},
		{
			name: "ContainerdSnapshotMoveFileFromLowerLayer",
			layers: [][]byte{
				tarLayer(t, tarDir("src/", 0o755), tarReg("src/item", "moved-data").withMode(0o750).withOwner(100, 200), tarDir("dst/", 0o755)),
				tarLayer(t, tarReg("src/.wh.item", ""), tarReg("dst/item", "moved-data").withMode(0o750).withOwner(100, 200)),
			},
		},
		{
			name: "ContainerdSnapshotDirPermissionOnCommit",
			layers: [][]byte{
				tarLayer(t, tarDir("p/", 0o700), tarReg("p/f", "f")),
				tarLayer(t, tarDir("p/", 0o755), tarReg("p/g", "g")),
				tarLayer(t, tarDir("p/", 0o750), tarReg("p/h", "h")),
			},
		},
		{
			name: "ContainerdDiffTarHardlinkUpdatedParent",
			layers: [][]byte{
				tarLayer(t, tarDir("a/", 0o755), tarReg("a/f1", "v1"), tarLink("a/f2", "a/f1")),
				tarLayer(t, tarDir("a/", 0o750), tarReg("a/f1", "v2"), tarLink("a/f3", "a/f1")),
			},
		},
		{
			name: "ContainerdDiffTarWhiteoutParentRemoval",
			layers: [][]byte{
				tarLayer(t, tarDir("top/", 0o755), tarDir("top/sub/", 0o755), tarReg("top/sub/leaf", "gone"), tarReg("top/stay", "stay")),
				tarLayer(t, tarReg("top/.wh.sub", ""), tarReg("top/sibling", "sib")),
			},
		},
	}

	layouts := []fixture.Layout{layoutTarEROFSEBS, layoutTarZstd}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			ref, exempt, err := overlayOracle(t, work, tc.layers)
			require.NoError(t, err)

			for _, layout := range layouts {
				t.Run(layout.Name, func(t *testing.T) {
					img := buildMergedImage(t, filepath.Join(work, layout.Name), layout, tc.layers)
					verifyMergedTree(t, img, ref, exempt, false)
				})
			}
		})
	}
}
