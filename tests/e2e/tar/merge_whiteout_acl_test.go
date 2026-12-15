package tar

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

// TestLayer0WhiteoutOrder verifies same-layer whiteout event-sequence semantics
// against containerd's privileged overlayfs snapshotter across all four layouts.
func TestLayer0WhiteoutOrder(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	mtimeDirPart := time.Unix(1700000123, 0)
	aclNamed := namedUserACL(1000, 7, 7, 5, 7, 5)

	l0Del := tarLayer(t,
		tarReg("d/item", "del-me"), tarReg("d/.wh.item", ""),
		tarReg("d/sub/old", "sub-old"), tarReg("d/.wh.sub", ""),
		tarDir("dir_part/", 0o750).withXattrs("user.old", "1").withMtime(mtimeDirPart),
		tarReg("dir_part/old", "gone-old"), tarReg(".wh.dir_part", ""), tarReg("dir_part/new", "fresh-new"),
		tarDir("dir_exp/", 0o750).withXattrs("user.old", "1"),
		tarReg("dir_exp/old", "gone-exp"), tarReg(".wh.dir_exp", ""),
		tarDir("dir_exp/", 0o700).withXattrs("user.new", "2"), tarReg("dir_exp/new", "fresh-exp"),
		tarReg("a_src/src", "src-before-alias"), tarLink("z_alias", "a_src/src"), tarReg("a_src/.wh.src", ""),
		tarReg("z_src/src", "alias-before-src"), tarLink("a_alias", "z_src/src"), tarReg("z_src/.wh.src", ""),
		tarDir("a_acl/", 0o2755).withOwner(0, 1234).withXattrs("system.posix_acl_default", aclNamed),
		tarReg("a_acl/src", "acl-pair-1").withOwner(0, -1),
		tarLink("m_hl/a1", "a_acl/src").withOwner(0, -1),
		tarLink("z_hl/a2", "a_acl/src").withOwner(0, -1),
		tarReg("a_acl/.wh.src", ""),
		tarDir("z_acl/", 0o2755).withOwner(0, 1234).withXattrs("system.posix_acl_default", aclNamed),
		tarReg("z_acl/src", "acl-pair-2").withOwner(0, -1),
		tarLink("b_hl/a1", "z_acl/src").withOwner(0, -1),
		tarLink("a_hl/a2", "z_acl/src").withOwner(0, -1),
		tarReg("z_acl/.wh.src", ""),
		tarDir("hl_dir/", 0o750).withXattrs("user.old", "1"),
		tarReg("hl_dir/src", "from-deleted-dir"), tarLink("keep_hl", "hl_dir/src"),
		tarReg(".wh.hl_dir", ""), tarReg("hl_dir/new", "reborn-child"),
		tarReg("a_keep/src", "keep-a"), tarLink("z_del/alias", "a_keep/src"), tarReg("z_del/.wh.alias", ""),
		tarReg("z_keep/src", "keep-z"), tarLink("a_del/alias", "z_keep/src"), tarReg("a_del/.wh.alias", ""),
		tarReg("p/item", "p-del"), tarReg("p/.wh.item", ""), tarDir("p/", 0o750),
		tarReg("rec_src/src", "content").withMode(0o640).withOwner(1234, 4321),
		tarLink("rec_d/sub/early", "rec_src/src").withMode(0o640).withOwner(1234, 4321),
		tarReg("rec_d/old", "gone"), tarReg(".wh.rec_d", ""),
		tarLink("rec_d/sub/late", "rec_src/src").withMode(0o640).withOwner(1234, 4321),
		tarLink("rec_d/sub/later", "rec_src/src").withMode(0o640).withOwner(1234, 4321),
	)

	l0Keep := tarLayer(t,
		tarReg("d/.wh.item", ""), tarReg("d/item", "keep-me"),
		tarReg("d/.wh.sub", ""), tarReg("d/sub/old", "sub-old"),
		tarReg(".wh.dir_part", ""), tarDir("dir_part/", 0o750).withXattrs("user.old", "1"),
		tarReg("dir_part/old", "kept-old"), tarReg("dir_part/new", "fresh-new"),
		tarReg(".wh.dir_exp", ""), tarDir("dir_exp/", 0o750).withXattrs("user.old", "1"),
		tarReg("dir_exp/old", "kept-exp"),
		tarDir("dir_exp/", 0o700).withXattrs("user.new", "2"), tarReg("dir_exp/new", "fresh-exp"),
		tarReg("a_src/.wh.src", ""), tarReg("a_src/src", "src-before-alias"), tarLink("z_alias", "a_src/src"),
		tarReg("z_src/.wh.src", ""), tarReg("z_src/src", "alias-before-src"), tarLink("a_alias", "z_src/src"),
		tarDir("a_acl/", 0o2755).withOwner(0, 1234).withXattrs("system.posix_acl_default", aclNamed),
		tarReg("a_acl/.wh.src", ""),
		tarReg("a_acl/src", "acl-pair-1").withOwner(0, -1),
		tarLink("m_hl/a1", "a_acl/src").withOwner(0, -1),
		tarLink("z_hl/a2", "a_acl/src").withOwner(0, -1),
		tarDir("z_acl/", 0o2755).withOwner(0, 1234).withXattrs("system.posix_acl_default", aclNamed),
		tarReg("z_acl/.wh.src", ""),
		tarReg("z_acl/src", "acl-pair-2").withOwner(0, -1),
		tarLink("b_hl/a1", "z_acl/src").withOwner(0, -1),
		tarLink("a_hl/a2", "z_acl/src").withOwner(0, -1),
		tarReg(".wh.hl_dir", ""), tarDir("hl_dir/", 0o750).withXattrs("user.old", "1"),
		tarReg("hl_dir/src", "from-deleted-dir"), tarLink("keep_hl", "hl_dir/src"), tarReg("hl_dir/new", "reborn-child"),
		tarReg("a_keep/src", "keep-a"), tarReg("z_del/.wh.alias", ""), tarLink("z_del/alias", "a_keep/src"),
		tarReg("z_keep/src", "keep-z"), tarReg("a_del/.wh.alias", ""), tarLink("a_del/alias", "z_keep/src"),
		tarReg("p/.wh.item", ""), tarReg("p/item", "p-keep"), tarDir("p/", 0o750),
	)

	l0Base := tarLayer(t,
		tarDir("dir_part/", 0o750).withXattrs("user.lower", "1"), tarReg("dir_part/lower", "from-l0"),
		tarDir("a_src/", 0o755), tarReg("a_src/src", "old-src"),
	)
	l1Overlay := tarLayer(t,
		tarReg(".wh.dir_part", ""), tarDir("dir_part/", 0o700).withXattrs("user.upper", "2"), tarReg("dir_part/new", "from-l1"),
		tarReg("a_src/.wh.src", ""), tarReg("a_src/src", "new-src"), tarLink("z_alias", "a_src/src"),
	)
	l1Implicit := tarLayer(t, tarReg("d/sub/new", "sub-new"))

	stacks := []struct {
		name      string
		layers    [][]byte
		kind      string
		trackName string
	}{
		{name: "SingleBind_ItemThenWh", layers: [][]byte{l0Del}, kind: "del", trackName: "del"},
		{name: "SingleBind_WhThenItem", layers: [][]byte{l0Keep}, kind: "keep", trackName: "keep"},
		{name: "WithEmptyUpper_ItemThenWh", layers: [][]byte{l0Del, emptyTar}, kind: "del"},
		{name: "WithEmptyUpper_WhThenItem", layers: [][]byte{l0Keep, emptyTar}, kind: "keep"},
		{name: "WithUpperRecreate_ItemThenWh", layers: [][]byte{l0Del, l1Implicit}, kind: "del"},
		{name: "SubsequentOverlay_WhBeforeRecreate", layers: [][]byte{l0Base, l1Overlay}},
	}

	for _, layout := range allMergeLayouts {
		t.Run(layout.Name, func(t *testing.T) {
			t.Parallel()
			digests := map[string]string{}
			for _, tc := range stacks {
				t.Run(tc.name, func(t *testing.T) {
					work := env.WorkDir(t)
					ref, exempt, err := overlayOracle(t, work, tc.layers)
					require.NoError(t, err)

					img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
					if tc.trackName != "" {
						digests[tc.trackName] = filepath.Base(img.Blobs[0])
					}

					var extra []func(t *testing.T, mnt string)
					if tc.kind == "del" {
						extra = append(extra, func(t *testing.T, mnt string) {
							st := lstat(t, filepath.Join(mnt, "dir_part"))
							assert.Equal(t, uint32(0o755), st.Mode&0o7777)
							assert.Equal(t, int64(1700000123), st.Mtim.Sec)
						})
					}
					verifyMergedTree(t, img, ref, exempt, true, extra...)

					switch tc.kind {
					case "del":
						for _, gone := range []string{
							"d/item", "dir_part/old", "dir_exp/old",
							"a_src/src", "z_src/src", "a_acl/src", "z_acl/src",
							"hl_dir/src", "z_del/alias", "a_del/alias", "p/item",
							"rec_d/old", "rec_d/sub/early", ".wh.rec_d",
						} {
							_, err := os.Lstat(filepath.Join(ref, gone))
							assert.ErrorIs(t, err, os.ErrNotExist, gone)
						}
						recSrc := lstat(t, filepath.Join(ref, "rec_src/src"))
						assert.EqualValues(t, 3, recSrc.Nlink)
						assert.Equal(t, uint32(1234), recSrc.Uid)
						assert.Equal(t, uint32(4321), recSrc.Gid)
						assert.Equal(t, uint32(0o640), recSrc.Mode&0o777)
						assert.Equal(t, recSrc.Ino, lstat(t, filepath.Join(ref, "rec_d/sub/late")).Ino)
						assert.Equal(t, recSrc.Ino, lstat(t, filepath.Join(ref, "rec_d/sub/later")).Ino)

						dirPart := lstat(t, filepath.Join(ref, "dir_part"))
						assert.Equal(t, uint32(0o755), dirPart.Mode&0o7777)
						assert.Equal(t, int64(1700000123), dirPart.Mtim.Sec)
						assert.Equal(t, uint32(0o700), lstat(t, filepath.Join(ref, "dir_exp")).Mode&0o7777)
						assert.Equal(t, uint32(0o755), lstat(t, filepath.Join(ref, "hl_dir")).Mode&0o7777)

						st1 := lstat(t, filepath.Join(ref, "b_hl/a1"))
						assert.Equal(t, st1.Ino, lstat(t, filepath.Join(ref, "a_hl/a2")).Ino)
						assert.EqualValues(t, 2, st1.Nlink)
						assert.Equal(t, uint32(1234), st1.Gid)
					case "keep":
						_, err := os.Lstat(filepath.Join(ref, "d/item"))
						assert.NoError(t, err)
						assert.Equal(t, uint32(0o750), lstat(t, filepath.Join(ref, "dir_part")).Mode&0o7777)
						_, err = os.Lstat(filepath.Join(ref, "dir_part/old"))
						assert.NoError(t, err)
					}
				})
			}
			assert.NotEmpty(t, digests["del"])
			assert.NotEmpty(t, digests["keep"])
			assert.NotEqual(t, digests["del"], digests["keep"])
		})
	}
}

func assertHardlinkOriginL0(t *testing.T, root string, _ bool) {
	t.Helper()
	wantACL2000 := []byte(namedUserACL(2000, 6, 7, 5, 4, 4))
	wantACL3000 := []byte(namedUserACL(3000, 6, 7, 5, 4, 4))

	checks := []struct {
		paths []string
		gid   uint32
		acl   []byte
	}{
		{
			paths: []string{
				"a_acl1/from_plain_1", "a_acl1/from_plain_2a", "b_acl1/from_plain_2b", "z_plain/s3",
				"z_del/after", "wiped_acl/new",
			},
			gid: 0,
		},
		{
			paths: []string{
				"a_plain/from_acl_1", "a_plain/from_acl_2a", "b_plain/from_acl_2b",
				"a_acl1/from_acl2_1", "a_acl1/from_acl2_2a", "b_acl1/from_acl2_2b",
				"a_acl1/from_zdel", "a_acl1/from_zrecreate",
			},
			gid: 2222,
			acl: wantACL2000,
		},
		{
			paths: []string{"z_recreate/after"},
			gid:   3333,
			acl:   wantACL3000,
		},
	}

	for _, c := range checks {
		for _, rel := range c.paths {
			full := filepath.Join(root, rel)
			if c.acl == nil {
				_, err := unix.Lgetxattr(full, "system.posix_acl_access", nil)
				assert.ErrorIs(t, err, unix.ENODATA, rel)
			} else {
				assert.Equal(t, c.acl, fstest.Xattr(t, full, "system.posix_acl_access"), rel)
			}
			assert.Equal(t, c.gid, lstat(t, full).Gid, rel)
		}
	}

	p2a := lstat(t, filepath.Join(root, "a_acl1/from_plain_2a"))
	assert.Equal(t, p2a.Ino, lstat(t, filepath.Join(root, "b_acl1/from_plain_2b")).Ino)
	assert.EqualValues(t, 2, p2a.Nlink)
}

func assertHardlinkOriginMultiLayer(t *testing.T, root string, isOverlayRef bool) {
	t.Helper()
	wantACL2000 := []byte(namedUserACL(2000, 6, 7, 5, 4, 4))

	plainPath := filepath.Join(root, "a_acl1/l1_from_plain")
	_, err := unix.Lgetxattr(plainPath, "system.posix_acl_access", nil)
	assert.ErrorIs(t, err, unix.ENODATA)
	assert.Zero(t, lstat(t, plainPath).Gid)

	for _, rel := range []string{"a_plain/l1_from_acl2", "a_acl1/l1_pair_a", "b_acl1/l1_pair_b"} {
		full := filepath.Join(root, rel)
		assert.Equal(t, wantACL2000, fstest.Xattr(t, full, "system.posix_acl_access"), rel)
		assert.Equal(t, uint32(2222), lstat(t, full).Gid, rel)
	}

	pa := lstat(t, filepath.Join(root, "a_acl1/l1_pair_a"))
	assert.Equal(t, pa.Ino, lstat(t, filepath.Join(root, "b_acl1/l1_pair_b")).Ino)
	if isOverlayRef {
		assert.EqualValues(t, 3, pa.Nlink)
	} else {
		assert.EqualValues(t, 2, pa.Nlink)
	}
}

// TestHardlinkOriginACLInheritance verifies inode creation-origin POSIX ACL
// and setgid GID inheritance across hardlinks in both single-layer and
// multi-layer stacks against containerd's overlayfs oracle.
func TestHardlinkOriginACLInheritance(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	acl1000 := namedUserACL(1000, 7, 7, 5, 7, 5)
	acl2000 := namedUserACL(2000, 7, 7, 5, 7, 5)
	acl3000 := namedUserACL(3000, 7, 7, 5, 7, 5)

	l0Matrix := tarLayer(t,
		tarDir("a_acl1/", 0o2755).withOwner(0, 1111).withXattrs("system.posix_acl_default", acl1000),
		tarDir("b_acl1/", 0o2755).withOwner(0, 1111).withXattrs("system.posix_acl_default", acl1000),
		tarDir("z_plain/", 0o755),
		tarDir("z_acl2/", 0o2755).withOwner(0, 2222).withXattrs("system.posix_acl_default", acl2000),
		tarDir("a_plain/", 0o755),
		tarDir("b_plain/", 0o755),

		tarReg("z_plain/s1", "no-to-yes-1").withOwner(0, -1),
		tarLink("a_acl1/from_plain_1", "z_plain/s1").withOwner(0, -1),
		tarReg("z_plain/.wh.s1", ""),

		tarReg("z_plain/s2", "no-to-yes-2").withOwner(0, -1),
		tarLink("a_acl1/from_plain_2a", "z_plain/s2").withOwner(0, -1),
		tarLink("b_acl1/from_plain_2b", "z_plain/s2").withOwner(0, -1),
		tarReg("z_plain/.wh.s2", ""),

		tarReg("z_plain/s3", "no-to-yes-keep-src").withOwner(0, -1),
		tarLink("a_acl1/del_alias", "z_plain/s3").withOwner(0, -1),
		tarReg("a_acl1/.wh.del_alias", ""),

		tarReg("z_acl2/s1", "yes-to-no-1").withOwner(0, -1),
		tarLink("a_plain/from_acl_1", "z_acl2/s1").withOwner(0, -1),
		tarReg("z_acl2/.wh.s1", ""),

		tarReg("z_acl2/s2", "yes-to-no-2").withOwner(0, -1),
		tarLink("a_plain/from_acl_2a", "z_acl2/s2").withOwner(0, -1),
		tarLink("b_plain/from_acl_2b", "z_acl2/s2").withOwner(0, -1),
		tarReg("z_acl2/.wh.s2", ""),

		tarReg("z_acl2/s3", "b-to-a-1").withOwner(0, -1),
		tarLink("a_acl1/from_acl2_1", "z_acl2/s3").withOwner(0, -1),
		tarReg("z_acl2/.wh.s3", ""),

		tarReg("z_acl2/s4", "b-to-a-2").withOwner(0, -1),
		tarLink("a_acl1/from_acl2_2a", "z_acl2/s4").withOwner(0, -1),
		tarLink("b_acl1/from_acl2_2b", "z_acl2/s4").withOwner(0, -1),
		tarReg("z_acl2/.wh.s4", ""),

		tarDir("z_del/", 0o2755).withOwner(0, 2222).withXattrs("system.posix_acl_default", acl2000),
		tarReg("z_del/src", "whole-origin-deleted").withOwner(0, -1),
		tarLink("a_acl1/from_zdel", "z_del/src").withOwner(0, -1),
		tarReg(".wh.z_del", ""),
		tarReg("z_del/after", "implicit-reborn").withOwner(0, -1),

		tarDir("z_recreate/", 0o2755).withOwner(0, 2222).withXattrs("system.posix_acl_default", acl2000),
		tarReg("z_recreate/src", "origin-recreated").withOwner(0, -1),
		tarLink("a_acl1/from_zrecreate", "z_recreate/src").withOwner(0, -1),
		tarReg(".wh.z_recreate", ""),
		tarDir("z_recreate/", 0o2755).withOwner(0, 3333).withXattrs("system.posix_acl_default", acl3000),
		tarReg("z_recreate/after", "post-recreate").withOwner(0, -1),

		tarDir("wiped_acl/", 0o2755).withOwner(0, 1111).withXattrs("system.posix_acl_default", acl1000),
		tarReg("wiped_acl/old", "old").withOwner(0, -1),
		tarReg(".wh.wiped_acl", ""),
		tarReg("wiped_acl/new", "fresh").withOwner(0, -1),
	)

	l0Dirs := tarLayer(t,
		tarDir("a_acl1/", 0o2755).withOwner(0, 1111).withXattrs("system.posix_acl_default", acl1000),
		tarDir("b_acl1/", 0o2755).withOwner(0, 1111).withXattrs("system.posix_acl_default", acl1000),
		tarDir("z_plain/", 0o755),
		tarDir("z_acl2/", 0o2755).withOwner(0, 2222).withXattrs("system.posix_acl_default", acl2000),
		tarDir("a_plain/", 0o755),
	)
	l1Links := tarLayer(t,
		tarReg("z_plain/s1", "lower-no-to-yes").withOwner(0, -1),
		tarLink("a_acl1/l1_from_plain", "z_plain/s1").withOwner(0, -1),
		tarReg("z_acl2/s1", "lower-yes-to-no").withOwner(0, -1),
		tarLink("a_plain/l1_from_acl2", "z_acl2/s1").withOwner(0, -1),
		tarReg("z_acl2/s2", "lower-b-to-a-pair").withOwner(0, -1),
		tarLink("a_acl1/l1_pair_a", "z_acl2/s2").withOwner(0, -1),
		tarLink("b_acl1/l1_pair_b", "z_acl2/s2").withOwner(0, -1),
	)
	l2Deletes := tarLayer(t, tarReg("z_plain/.wh.s1", ""), tarReg(".wh.z_acl2", ""))

	stacks := []struct {
		name       string
		layers     [][]byte
		checkNlink bool
		check      func(t *testing.T, root string, isOverlayRef bool)
	}{
		{name: "Layer0_SingleBind", layers: [][]byte{l0Matrix}, checkNlink: true, check: assertHardlinkOriginL0},
		{name: "Layer0_WithEmptyUpper", layers: [][]byte{l0Matrix, emptyTar}, checkNlink: true, check: assertHardlinkOriginL0},
		{name: "MultiLayer_LowerDirACLAndUpperWhiteout", layers: [][]byte{l0Dirs, l1Links, l2Deletes}, checkNlink: false, check: assertHardlinkOriginMultiLayer},
	}

	for _, layout := range allMergeLayouts {
		t.Run(layout.Name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range stacks {
				t.Run(tc.name, func(t *testing.T) {
					work := env.WorkDir(t)
					ref, exempt, err := overlayOracle(t, work, tc.layers)
					require.NoError(t, err)
					tc.check(t, ref, true)

					img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
					verifyMergedTree(t, img, ref, exempt, tc.checkNlink, func(t *testing.T, mnt string) {
						tc.check(t, mnt, false)
					})
				})
			}
		})
	}
}
