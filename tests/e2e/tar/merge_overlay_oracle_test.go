package tar

import (
	"archive/tar"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

var oracleMtime = time.Unix(1700000000, 0)

func oracleDir(name string, mode int64, kv ...string) tarEntry {
	e := tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode, ModTime: oracleMtime}}
	if len(kv) > 0 {
		e.hdr.Format = tar.FormatPAX
		e.hdr.PAXRecords = map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			e.hdr.PAXRecords["SCHILY.xattr."+kv[i]] = kv[i+1]
		}
	}
	return e
}

func oracleReg(name, body string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: oracleMtime}, body: []byte(body)}
}

func oracleRegXattr(name, body string, mode int64, kv ...string) tarEntry {
	e := tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body)), ModTime: oracleMtime}, body: []byte(body)}
	if len(kv) > 0 {
		e.hdr.Format = tar.FormatPAX
		e.hdr.PAXRecords = map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			e.hdr.PAXRecords["SCHILY.xattr."+kv[i]] = kv[i+1]
		}
	}
	return e
}

func oracleRegGidM1(name, body string) tarEntry {
	return tarEntry{
		hdr:  tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Gid: -1, Size: int64(len(body)), ModTime: oracleMtime, Format: tar.FormatGNU},
		body: []byte(body),
	}
}

func oracleLink(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644, ModTime: oracleMtime}}
}

func oracleLinkGidM1(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644, Gid: -1, ModTime: oracleMtime, Format: tar.FormatGNU}}
}

func oracleSetgidACLDir(name string, gid int, acl string) tarEntry {
	return tarEntry{hdr: tar.Header{
		Name: name, Typeflag: tar.TypeDir, Mode: 0o2755, Gid: gid, ModTime: oracleMtime,
		Format: tar.FormatPAX, PAXRecords: map[string]string{"SCHILY.xattr.system.posix_acl_default": acl},
	}}
}

func oracleNamedACL(uid uint32, otherPerm uint16) string {
	return string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLUser, Perm: 7, ID: uid},
		{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLMask, Perm: 7, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: otherPerm, ID: fstest.ACLUndefined},
	}))
}

func oracleLayer(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	b, err := writeGoTar(entries...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMergeMatchesOverlaySnapshotter compares merged images, built with the
// layout containerd-vci-ebs-nydus converts layers with, against the tree
// containerd's default overlayfs snapshotter presents for the same layers:
// each layer unpacked with OverlayConvertWhiteout into its own upper
// directory (lower layers as parents) and mounted as one overlay.
//
// Orphaned whiteouts in single-layer directories are tested separately in
// TestMultiLayerTarMergeBoundaries because Linux overlayfs lists the c 0 0
// whiteout device in readdir of a non-merged directory even though lookup
// fails.
func TestMergeMatchesOverlaySnapshotter(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)
	layout := randomMergeLayouts[1] // tar-erofs-lz4-ebs

	mtime := oracleMtime
	dir := oracleDir
	reg := oracleReg
	regXattr := oracleRegXattr
	layer := oracleLayer
	acl := oracleNamedACL(1000, 5)
	layerA := layer(t, dir("a/", 0o755), reg("a/one", "1"), reg("a/two", "2"))
	layerB := layer(t, reg("a/.wh.one", ""), reg("b", "b"))

	symlinkChainL0 := []tarEntry{
		dir("real/", 0o700, "user.tag", "old"),
		{hdr: tar.Header{Name: "dotdot_alias", Typeflag: tar.TypeSymlink, Linkname: "not-present/../real", Mode: 0o777, ModTime: mtime}},
		{hdr: tar.Header{Name: "hop_0", Typeflag: tar.TypeSymlink, Linkname: "real", Mode: 0o777, ModTime: mtime}},
	}
	for i := 1; i <= 40; i++ {
		symlinkChainL0 = append(symlinkChainL0, tarEntry{
			hdr: tar.Header{
				Name:     fmt.Sprintf("hop_%d", i),
				Typeflag: tar.TypeSymlink,
				Linkname: fmt.Sprintf("hop_%d", i-1),
				Mode:     0o777,
				ModTime:  mtime,
			},
		})
	}
	aclMask7 := oracleNamedACL(1000, 0)
	aclMinimal := string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: 0, ID: fstest.ACLUndefined},
	}))
	aclEmptyV2 := "\x02\x00\x00\x00"
	aclClearLayers := func(emptyVal string) [][]byte {
		return [][]byte{
			layer(t,
				dir("d_acc/", 0o750, "system.posix_acl_access", aclMask7),
				dir("d_def/", 0o750, "system.posix_acl_default", aclMask7),
				dir("p_parent/", 0o750, "system.posix_acl_default", aclMask7),
			),
			layer(t,
				reg("d_acc/new", "a"),
				dir("d_acc/", 0o740, "system.posix_acl_access", emptyVal),
				reg("d_def/new", "before"),
				dir("d_def/", 0o740, "system.posix_acl_default", emptyVal),
				reg("d_def/sub", "after"),
				dir("p_parent/cleared/", 0o740, "system.posix_acl_access", emptyVal, "system.posix_acl_default", emptyVal),
				reg("p_parent/cleared/child", "no-acl"),
				regXattr("p_parent/cleared_file", "no-acl", 0o640, "system.posix_acl_access", emptyVal),
			),
		}
	}

	cases := []struct {
		name               string
		layers             [][]byte
		requireZeroByteACL bool
	}{
		{
			name: "ExplicitDirHeaderReplacesXattrs",
			layers: [][]byte{
				layer(t,
					dir("x/", 0o750, "user.a", "1", "user.b", "1", "security.selinux", "unconfined_u:object_r:default_t:s0\x00"),
					dir("x_acl/", 0o750, "system.posix_acl_default", acl),
					dir("y/", 0o755, "user.keep", "1"),
					dir("z/", 0o755, "user.z", "1"),
					reg("z/old", "o"),
				),
				layer(t,
					dir("x/", 0o755, "user.b", "2", "user.c", "3"),
					dir("x_acl/", 0o755, "user.upper_only", "added"),
					dir("y/", 0o700),
					reg("z/new", "n"),
				),
			},
		},
		{
			name: "DirACLThenChmodHeader",
			layers: [][]byte{
				layer(t, dir("acl/", 0o775, "system.posix_acl_access", acl), dir("keep/", 0o775, "system.posix_acl_access", acl)),
				layer(t, dir("acl/", 0o700), reg("keep/f", "f")),
			},
		},
		{
			name: "OpaqueImplicitDirKeepsLowerXattrs",
			layers: [][]byte{
				layer(t, dir("d/", 0o750, "user.k", "v"), reg("d/old", "old")),
				layer(t, reg("d/.wh..wh..opq", ""), reg("d/new", "new")),
			},
		},
		{
			name: "OpaqueExplicitDirReplacesXattrs",
			layers: [][]byte{
				layer(t, dir("d/", 0o750, "user.k", "v"), reg("d/old", "old")),
				layer(t, dir("d/", 0o755, "user.n", "w"), reg("d/.wh..wh..opq", ""), reg("d/new", "new")),
			},
		},
		{
			name: "WhiteoutThenRecreateDirWithXattrs",
			layers: [][]byte{
				layer(t, dir("d/", 0o750, "user.old", "1"), reg("d/f", "f")),
				layer(t, reg(".wh.d", "")),
				layer(t, dir("d/", 0o755, "user.new", "2")),
			},
		},
		{
			name: "DirTypedWhiteouts",
			layers: [][]byte{
				layer(t, dir("etc/", 0o755), reg("etc/passwd", "p"), dir("var/", 0o755), reg("var/old", "o"), reg("gone", "g")),
				layer(t, dir(".wh.etc/", 0o755), dir("var/", 0o755), dir("var/.wh..wh..opq/", 0o755), reg("var/new", "n"),
					tarEntry{hdr: tar.Header{Name: ".wh.gone", Typeflag: tar.TypeSymlink, Linkname: "x", Mode: 0o777, ModTime: mtime}}),
			},
		},
		{
			// The overlayfs snapshotter lets an implicit upper directory
			// replace a lower file (the naive Apply fails with ENOTDIR).
			name: "ImplicitDirReplacesLowerFile",
			layers: [][]byte{
				layer(t, reg("a", "file")),
				layer(t, reg("a/f", "f")),
			},
		},
		{
			name: "SetgidImplicitSubdirs",
			layers: [][]byte{
				layer(t, tarEntry{hdr: tar.Header{Name: "sg/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 1000, ModTime: mtime}}),
				layer(t, reg("sg/sub/deeper/f", "f")),
			},
		},
		{
			// Under a cross-layer setgid directory, GNU tar GID -1 means
			// lchown keeps the creation group (1234), whereas explicit GID 0
			// must remain 0.
			name: "CrossLayerSetgidDirGidMinusOneVsExplicitZero",
			layers: [][]byte{
				layer(t,
					tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 1234, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "plain/", Typeflag: tar.TypeDir, Mode: 0o755, Gid: 1234, ModTime: mtime}},
				),
				layer(t,
					tarEntry{hdr: tar.Header{Name: "d/gid_minus_one", Typeflag: tar.TypeReg, Mode: 0o644, Gid: -1, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("m1")},
					tarEntry{hdr: tar.Header{Name: "d/gid_zero", Typeflag: tar.TypeReg, Mode: 0o644, Gid: 0, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("z0")},
					tarEntry{hdr: tar.Header{Name: "d/sub/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
					tarEntry{hdr: tar.Header{Name: "d/sub/child", Typeflag: tar.TypeReg, Mode: 0o644, Gid: -1, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("ch")},
					tarEntry{hdr: tar.Header{Name: "d/orig", Typeflag: tar.TypeReg, Mode: 0o644, Gid: -1, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("hl")},
					tarEntry{hdr: tar.Header{Name: "plain/lnk", Typeflag: tar.TypeLink, Linkname: "d/orig", Mode: 0o644, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
					tarEntry{hdr: tar.Header{Name: "plain/gid_minus_one", Typeflag: tar.TypeReg, Mode: 0o644, Gid: -1, Size: 2, ModTime: mtime, Format: tar.FormatGNU}, body: []byte("pl")},
				),
			},
		},
		{
			// Late-arriving GNU tar dir header with UID/GID -1 keeps the
			// owner/group copied up by mkparent (1234:2345), whereas an early
			// dir header with UID/GID -1 creates a fresh 0:0 upperdir inode and
			// an explicit UID/GID 0 resets the copied-up owner/group to 0:0.
			name: "LateVsEarlyDirHeaderUidMinusOneAndExplicitZero",
			layers: [][]byte{
				layer(t,
					tarEntry{hdr: tar.Header{Name: "late_keep/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 1234, Gid: 2345, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "early_minus_one/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 1234, Gid: 2345, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "late_zero/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 1234, Gid: 2345, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "sg_parent/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mtime}},
					tarEntry{hdr: tar.Header{Name: "sg_parent/lower_sub/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 1234, Gid: 2345, ModTime: mtime}},
				),
				layer(t,
					reg("late_keep/file", "lk"),
					tarEntry{hdr: tar.Header{Name: "late_keep/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: -1, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
					tarEntry{hdr: tar.Header{Name: "early_minus_one/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: -1, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
					reg("early_minus_one/file", "em"),
					reg("late_zero/file", "lz"),
					tarEntry{hdr: tar.Header{Name: "late_zero/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: 0, Gid: 0, ModTime: mtime, Format: tar.FormatGNU}},
					tarEntry{hdr: tar.Header{Name: "sg_parent/", Typeflag: tar.TypeDir, Mode: 0o2755, Gid: 999, ModTime: mtime}},
					reg("sg_parent/lower_sub/file", "sl"),
					tarEntry{hdr: tar.Header{Name: "sg_parent/lower_sub/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: -1, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
					reg("sg_parent/fresh_sub/file", "sf"),
					tarEntry{hdr: tar.Header{Name: "sg_parent/fresh_sub/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: -1, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
				),
			},
		},
		{
			name:   "EmptyAndDuplicateLayers",
			layers: [][]byte{layerA, make([]byte, 1024), layerB, layerA, make([]byte, 1024)},
		},
		{
			// Matching containerd's overlayfs snapshotter, an implicit upper
			// directory shadows a lower symlink instead of traversing it,
			// while mkparent still copies the lower symlink target's 0700
			// mode and user xattrs onto the new upper directory.
			name: "ImplicitDirShadowsLowerSymlink",
			layers: [][]byte{
				layer(t, dir("usr/", 0o755), dir("usr/bin/", 0o700, "user.tag", "old"), reg("usr/bin/sh", "old-sh"),
					tarEntry{hdr: tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin", Mode: 0o777, ModTime: mtime}}),
				layer(t, reg("bin/tool", "upper-tool")),
			},
		},
		{
			// After L1 marks p/ opaque (hiding p/sub/old), L2's implicit
			// recreation of p/sub/new keeps old hidden while mkparent copies
			// physical lower L0 p/sub/'s 0700 mode and user xattr.
			name: "OpaqueThenImplicitRecreateDir",
			layers: [][]byte{
				layer(t, dir("p/", 0o755), dir("p/sub/", 0o700, "user.tag", "old"), reg("p/sub/old", "old")),
				layer(t, reg("p/.wh..wh..opq", "")),
				layer(t, reg("p/sub/new", "new")),
			},
		},
		{
			// Unlike an opaque parent, a direct whiteout q/.wh.sub creates a
			// c 0 0 device in L1 that stops mkparent from copying L0 q/sub/'s
			// attributes onto L2's implicit q/sub/.
			name: "DirectWhiteoutBlocksMkparentCopyUp",
			layers: [][]byte{
				layer(t, dir("q/", 0o755), dir("q/sub/", 0o700, "user.tag", "old"), reg("q/sub/old", "old")),
				layer(t, reg("q/.wh.sub", "")),
				layer(t, reg("q/sub/new", "new")),
			},
		},
		{
			// Single-layer image containing whiteout markers: layer 0 uses
			// bind mount (no OverlayConvertWhiteout), so no c 0 0 devices
			// leak into the reference tree.
			name: "SingleLayerWithWhiteout",
			layers: [][]byte{
				layer(t, dir("d/", 0o755), reg("d/file", "ok"), reg(".wh.missing", ""), reg("d/.wh.absent", "")),
			},
		},
		{
			// mkparent uses continuity/fs.RootPath: relative `not-present/../real`
			// cleans lexically and symlink chains up to 255 hops (including 40 and
			// 41 hops) resolve to real/, copying 0700 and user.tag=old.
			name: "ImplicitDirSymlinkRelativeDotDotAnd41Hops",
			layers: [][]byte{
				layer(t, symlinkChainL0...),
				layer(t, reg("dotdot_alias/new", "dd"), reg("hop_39/new", "40"), reg("hop_40/new", "41")),
			},
		},
		{
			// containerd calls lsetxattr before lchmod(mode), so a late promoted
			// (or normal explicit) directory header with mode 0740 and an access
			// ACL carrying mask 7 ends up with mask 4 while keeping u:1000=7.
			name: "LateExplicitDirHeaderACLChmodMask",
			layers: [][]byte{
				layer(t, dir("d/", 0o755), dir("e/", 0o755)),
				layer(t,
					reg("d/new", "v"),
					dir("d/", 0o740, "system.posix_acl_access", aclMask7),
					dir("e/", 0o740, "system.posix_acl_access", aclMask7),
				),
			},
		},
		{
			// Explicit empty ACL (4-byte 0-entry v2 header, supported across
			// Linux 5.x and 6.x) on a late promoted dir removes copied-up
			// access/default ACLs; for default ACL, children created before the
			// dir header inherit while children created after do not.
			name:   "ExplicitEmptyACLHeaderV2ClearsAccessAndDefault",
			layers: aclClearLayers(aclEmptyV2),
		},
		{
			// Same test with a 0-byte empty ACL value (accepted by Linux 6.2+).
			name:               "ExplicitEmptyACLZeroBytesClearsAccessAndDefault",
			layers:             aclClearLayers(""),
			requireZeroByteACL: true,
		},
		{
			// Minimal 3-entry access ACL folds into mode bits (no xattr stored)
			// on late promoted dir, normal explicit dir, and regular file,
			// while a minimal 3-entry default ACL remains stored on directories.
			name: "MinimalAccessACLFoldsToModeOnAllPaths",
			layers: [][]byte{
				layer(t,
					dir("m_late/", 0o750, "system.posix_acl_access", aclMask7),
					dir("p_parent/", 0o750, "system.posix_acl_default", aclMask7),
				),
				layer(t,
					reg("m_late/new", "m"),
					dir("m_late/", 0o740, "system.posix_acl_access", aclMinimal),
					dir("m_norm/", 0o740, "system.posix_acl_access", aclMinimal),
					regXattr("m_file", "f", 0o640, "system.posix_acl_access", aclMinimal),
					regXattr("p_parent/min_file", "f", 0o640, "system.posix_acl_access", aclMinimal),
					dir("m_def/", 0o750, "system.posix_acl_default", aclMinimal),
				),
			},
		},
		{
			// Single-layer tar build pre-inherits default ACLs for standalone
			// mounts, but marks them with trusted.nydus.acl.inherited so merge
			// strips them and preserves L0 d/sub/'s copied-up default ACL when
			// L1 sets a different default ACL on d/ and touches d/sub/f.
			name: "UpperParentDefaultACLDoesNotOverrideLowerImplicitSubdirACL",
			layers: [][]byte{
				layer(t,
					dir("d/", 0o755),
					dir("d/sub/", 0o750, "system.posix_acl_default", string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
						{Tag: fstest.ACLUserObj, Perm: 7, ID: fstest.ACLUndefined},
						{Tag: fstest.ACLUser, Perm: 5, ID: 2000},
						{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
						{Tag: fstest.ACLMask, Perm: 7, ID: fstest.ACLUndefined},
						{Tag: fstest.ACLOther, Perm: 0, ID: fstest.ACLUndefined},
					}))),
				),
				layer(t,
					dir("d/", 0o750, "system.posix_acl_default", aclMask7),
					reg("d/sub/f", "hi"),
				),
			},
		},
		{
			name: "DefaultACLImplicitSubdirInheritance",
			layers: [][]byte{
				layer(t,
					dir("acl/", 0o750, "system.posix_acl_default", aclMask7),
					dir("minacl/", 0o750, "system.posix_acl_default", aclMinimal),
				),
				layer(t,
					reg("acl/sub/file", "hi"),
					tarEntry{hdr: tar.Header{Name: "acl/sub/sym", Typeflag: tar.TypeSymlink, Linkname: "file", Mode: 0o777, ModTime: mtime}},
					reg("minacl/sub/file", "mi"),
				),
			},
		},
		{
			name: "CrossDirHardlinkAndLaterParentACLClear",
			layers: [][]byte{
				layer(t,
					dir("z/", 0o750, "system.posix_acl_default", aclMask7),
					dir("z2/", 0o750, "system.posix_acl_default", aclMask7),
				),
				layer(t,
					reg("z/orig", "orig"),
					oracleLink("a_alias", "z/orig"),
					reg("a_first", "root"),
					oracleLink("z/z_link", "a_first"),
					reg("z/sub/old", "old"),
					reg("z2/sub/old", "old2"),
				),
				layer(t,
					dir("z/sub/", 0o755),
					reg("z/sub/new", "new"),
					dir("z2/", 0o755),
					dir("z2/sub/", 0o755),
					reg("z2/sub/new", "new2"),
				),
			},
		},
		{
			// Lock down all three whiteout-then-recreate-dir boundaries against
			// real containerd privileged OverlayFS Apply:
			// 1. Same-layer .wh.demo + explicit demo/ (no opaque): lower demo/old
			//    remains visible alongside demo/new, while demo/'s own metadata
			//    comes from L1's explicit header.
			// 2. Same-layer .wh.demo_opq + explicit demo_opq/ + .wh..wh..opq:
			//    lower demo_opq/old is hidden.
			// 3. Cross-layer L1 .wh.demo_cross then L2 demo_cross/: lower
			//    demo_cross/old is hidden.
			name: "SameLayerWhiteoutThenExplicitDirRecreateVsOpaqueAndCrossLayer",
			layers: [][]byte{
				layer(t,
					dir("demo/", 0o700, "user.tag", "old"),
					reg("demo/old", "keep-old"),
					dir("demo_opq/", 0o755),
					reg("demo_opq/old", "hide-opq"),
					dir("demo_cross/", 0o755),
					reg("demo_cross/old", "hide-cross"),
				),
				layer(t,
					reg(".wh.demo", ""),
					dir("demo/", 0o750, "user.new", "yes"),
					reg("demo/new", "new-plain"),
					reg(".wh.demo_opq", ""),
					dir("demo_opq/", 0o755),
					reg("demo_opq/.wh..wh..opq", ""),
					reg("demo_opq/new", "new-opq"),
					reg(".wh.demo_cross", ""),
				),
				layer(t,
					dir("demo_cross/", 0o755),
					reg("demo_cross/new", "new-cross"),
				),
			},
		},
		{
			// Sole surviving hardlink alias after source overwrite under a
			// promoted dir keeps the inode's creation order (pre-promotion
			// L0 setgid/ACL) rather than the LINK member's later arrival order.
			name: "SingletonHardlinkUnderPromotedDirKeepsCreationOrder",
			layers: [][]byte{
				layer(t, oracleSetgidACLDir("d/", 100, aclMask7)),
				layer(t,
					oracleRegGidM1("d/a", "orig"),
					oracleSetgidACLDir("d/", 200, oracleNamedACL(2000, 0)),
					oracleLinkGidM1("d/b", "d/a"),
					oracleRegGidM1("d/a", "overwritten"),
				),
			},
		},
		{
			// Replacing a promoted directory with a non-directory prunes stale
			// promoted_dirs state so a recreated directory + implicit subdir
			// inherits the recreated parent's setgid/ACL rather than L0's.
			name: "OverwrittenPromotedDirSubtreeResetsOrder",
			layers: [][]byte{
				layer(t, dir("d/", 0o755)),
				layer(t,
					reg("d/sub/old", "old"),
					dir("d/", 0o755),
					dir("d/sub/", 0o755),
					reg("d", "now-a-file"),
					oracleSetgidACLDir("d/", 777, aclMask7),
					reg("d/sub/new", "new"),
					tarEntry{hdr: tar.Header{Name: "d/sub/", Typeflag: tar.TypeDir, Mode: 0o755, Gid: -1, ModTime: mtime, Format: tar.FormatGNU}},
				),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			if tc.requireZeroByteACL {
				probe := filepath.Join(work, "probe-zero-acl")
				if !assert.NoError(t, os.Mkdir(probe, 0o755)) {
					t.FailNow()
				}
				if err := unix.Lsetxattr(probe, "system.posix_acl_access", []byte(""), 0); err != nil {
					t.Skipf("host kernel does not support 0-byte POSIX ACL lsetxattr: %v", err)
				}
			}
			ovl, exempt, err := overlayOracle(t, work, tc.layers)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
			verifyMergedTree(t, img, ovl, exempt, true)
		})
	}
}

// TestLayer0WhiteoutOrderMatchesContainerd verifies same-layer whiteout
// event-sequence semantics against containerd's privileged overlayfs
// snapshotter across:
//   - plain file delete vs keep
//   - directory delete + partial implicit recreate (0750 -> 0755, old dropped)
//     and explicit recreate (0750 -> 0700, xattr replaced)
//   - hardlink source deleted (single surviving alias & two cross-dir surviving
//     aliases under setgid + default ACL) in both lexicographic orders
//   - hardlink inside deleted directory subtree + partial recreate
//   - hardlink alias deleted (source survives) in both lexicographic orders
//   - promoted directory + late whiteout
//   - single-layer bind, layer-0 + empty upper OverlayFS, layer-0 + upper
//     recreate, and subsequent OverlayFS layer whiteout-before-recreate
//
// Across all four layouts, checks distinct blob digests and forward FUSE/EROFS
// mounts (mode, xattr, nlink, and hardlink inode identity).
func TestLayer0WhiteoutOrderMatchesContainerd(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	mtimeDirPart := time.Unix(1700000123, 0)
	reg := oracleReg
	regGidMinusOne := oracleRegGidM1
	dir := oracleDir
	setgidACLDir := oracleSetgidACLDir
	link := oracleLink
	linkGidMinusOne := oracleLinkGidM1
	layer := oracleLayer
	aclNamed := oracleNamedACL(1000, 5)

	// Layer 0 with deletions AFTER earlier files, dirs, and hardlink sources/aliases.
	l0Del := layer(t,
		// 1. Plain file deleted by later whiteout.
		reg("d/item", "del-me"),
		reg("d/.wh.item", ""),
		// 2. Implicit directory deleted by later whiteout (no recreate).
		reg("d/sub/old", "sub-old"),
		reg("d/.wh.sub", ""),
		// 3. Explicit dir (0750, user.old=1, deterministic mtime 1700000123) + old -> .wh.dir_part -> implicit new (0755).
		func() tarEntry {
			e := dir("dir_part/", 0o750, "user.old", "1")
			e.hdr.ModTime = mtimeDirPart
			return e
		}(),
		reg("dir_part/old", "gone-old"),
		reg(".wh.dir_part", ""),
		reg("dir_part/new", "fresh-new"),
		// 4. Explicit dir (0750, user.old=1) + old -> .wh.dir_exp -> explicit 0700 + new.
		dir("dir_exp/", 0o750, "user.old", "1"),
		reg("dir_exp/old", "gone-exp"),
		reg(".wh.dir_exp", ""),
		dir("dir_exp/", 0o700, "user.new", "2"),
		reg("dir_exp/new", "fresh-exp"),
		// 5. Hardlink source deleted, single alias survives (both lexicographic orders).
		reg("a_src/src", "src-before-alias"),
		link("z_alias", "a_src/src"),
		reg("a_src/.wh.src", ""),
		reg("z_src/src", "alias-before-src"),
		link("a_alias", "z_src/src"),
		reg("z_src/.wh.src", ""),
		// 6. Hardlink source under setgid + default ACL deleted, two cross-dir
		//    aliases survive (both lexicographic orders): keep gid=1234, ACL, nlink=2.
		setgidACLDir("a_acl/", 1234, aclNamed),
		regGidMinusOne("a_acl/src", "acl-pair-1"),
		linkGidMinusOne("m_hl/a1", "a_acl/src"),
		linkGidMinusOne("z_hl/a2", "a_acl/src"),
		reg("a_acl/.wh.src", ""),
		setgidACLDir("z_acl/", 1234, aclNamed),
		regGidMinusOne("z_acl/src", "acl-pair-2"),
		linkGidMinusOne("b_hl/a1", "z_acl/src"),
		linkGidMinusOne("a_hl/a2", "z_acl/src"),
		reg("z_acl/.wh.src", ""),
		// 7. Hardlink inside deleted directory subtree + partial recreate.
		dir("hl_dir/", 0o750, "user.old", "1"),
		reg("hl_dir/src", "from-deleted-dir"),
		link("keep_hl", "hl_dir/src"),
		reg(".wh.hl_dir", ""),
		reg("hl_dir/new", "reborn-child"),
		// 8. Hardlink alias deleted, source survives (both lexicographic orders).
		reg("a_keep/src", "keep-a"),
		link("z_del/alias", "a_keep/src"),
		reg("z_del/.wh.alias", ""),
		reg("z_keep/src", "keep-z"),
		link("a_del/alias", "z_keep/src"),
		reg("a_del/.wh.alias", ""),
		// 9. Promoted directory + late whiteout.
		reg("p/item", "p-del"),
		reg("p/.wh.item", ""),
		dir("p/", 0o750),
		// 10. Recreated directory hardlinks: pre-whiteout alias dropped while
		//     post-whiteout aliases survive sharing origin's uid/gid/mode.
		tarEntry{hdr: tar.Header{Name: "rec_src/src", Typeflag: tar.TypeReg, Mode: 0o640, Uid: 1234, Gid: 4321, Size: 7, ModTime: oracleMtime}, body: []byte("content")},
		tarEntry{hdr: tar.Header{Name: "rec_d/sub/early", Typeflag: tar.TypeLink, Linkname: "rec_src/src", Mode: 0o640, Uid: 1234, Gid: 4321, ModTime: oracleMtime}},
		reg("rec_d/old", "gone"),
		reg(".wh.rec_d", ""),
		tarEntry{hdr: tar.Header{Name: "rec_d/sub/late", Typeflag: tar.TypeLink, Linkname: "rec_src/src", Mode: 0o640, Uid: 1234, Gid: 4321, ModTime: oracleMtime}},
		tarEntry{hdr: tar.Header{Name: "rec_d/sub/later", Typeflag: tar.TypeLink, Linkname: "rec_src/src", Mode: 0o640, Uid: 1234, Gid: 4321, ModTime: oracleMtime}},
	)

	// Same entries with every whiteout placed BEFORE its target (all targets survive).
	l0Keep := layer(t,
		reg("d/.wh.item", ""),
		reg("d/item", "keep-me"),
		reg("d/.wh.sub", ""),
		reg("d/sub/old", "sub-old"),
		reg(".wh.dir_part", ""),
		dir("dir_part/", 0o750, "user.old", "1"),
		reg("dir_part/old", "kept-old"),
		reg("dir_part/new", "fresh-new"),
		reg(".wh.dir_exp", ""),
		dir("dir_exp/", 0o750, "user.old", "1"),
		reg("dir_exp/old", "kept-exp"),
		dir("dir_exp/", 0o700, "user.new", "2"),
		reg("dir_exp/new", "fresh-exp"),
		reg("a_src/.wh.src", ""),
		reg("a_src/src", "src-before-alias"),
		link("z_alias", "a_src/src"),
		reg("z_src/.wh.src", ""),
		reg("z_src/src", "alias-before-src"),
		link("a_alias", "z_src/src"),
		setgidACLDir("a_acl/", 1234, aclNamed),
		reg("a_acl/.wh.src", ""),
		regGidMinusOne("a_acl/src", "acl-pair-1"),
		linkGidMinusOne("m_hl/a1", "a_acl/src"),
		linkGidMinusOne("z_hl/a2", "a_acl/src"),
		setgidACLDir("z_acl/", 1234, aclNamed),
		reg("z_acl/.wh.src", ""),
		regGidMinusOne("z_acl/src", "acl-pair-2"),
		linkGidMinusOne("b_hl/a1", "z_acl/src"),
		linkGidMinusOne("a_hl/a2", "z_acl/src"),
		reg(".wh.hl_dir", ""),
		dir("hl_dir/", 0o750, "user.old", "1"),
		reg("hl_dir/src", "from-deleted-dir"),
		link("keep_hl", "hl_dir/src"),
		reg("hl_dir/new", "reborn-child"),
		reg("a_keep/src", "keep-a"),
		reg("z_del/.wh.alias", ""),
		link("z_del/alias", "a_keep/src"),
		reg("z_keep/src", "keep-z"),
		reg("a_del/.wh.alias", ""),
		link("a_del/alias", "z_keep/src"),
		reg("p/.wh.item", ""),
		reg("p/item", "p-keep"),
		dir("p/", 0o750),
	)

	// Subsequent OverlayFS layer: whiteouts precede recreated entries (valid under
	// OverlayConvertWhiteout on layer > 0).
	l0Base := layer(t,
		dir("dir_part/", 0o750, "user.lower", "1"),
		reg("dir_part/lower", "from-l0"),
		dir("a_src/", 0o755),
		reg("a_src/src", "old-src"),
	)
	l1Overlay := layer(t,
		reg(".wh.dir_part", ""),
		dir("dir_part/", 0o700, "user.upper", "2"),
		reg("dir_part/new", "from-l1"),
		reg("a_src/.wh.src", ""),
		reg("a_src/src", "new-src"),
		link("z_alias", "a_src/src"),
	)

	lEmpty := layer(t)
	l1Implicit := layer(t, reg("d/sub/new", "sub-new"))

	stacks := []struct {
		name           string
		layers         [][]byte
		checkMatrixDel bool
	}{
		{name: "SingleBind_ItemThenWh", layers: [][]byte{l0Del}, checkMatrixDel: true},
		{name: "SingleBind_WhThenItem", layers: [][]byte{l0Keep}},
		{name: "WithEmptyUpper_ItemThenWh", layers: [][]byte{l0Del, lEmpty}, checkMatrixDel: true},
		{name: "WithEmptyUpper_WhThenItem", layers: [][]byte{l0Keep, lEmpty}},
		{name: "WithUpperRecreate_ItemThenWh", layers: [][]byte{l0Del, l1Implicit}, checkMatrixDel: true},
		{name: "SubsequentOverlay_WhBeforeRecreate", layers: [][]byte{l0Base, l1Overlay}},
	}

	for _, layout := range randomMergeLayouts {
		t.Run(layout.Name, func(t *testing.T) {
			t.Parallel()
			var delDigest, keepDigest string
			for _, tc := range stacks {
				t.Run(tc.name, func(t *testing.T) {
					work := env.WorkDir(t)
					origWork := env.WorkDir(t)

					origRoot, origExempt, err := overlayOracle(t, origWork, tc.layers)
					if !assert.NoError(t, err) {
						t.FailNow()
					}

					img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
					switch tc.name {
					case "SingleBind_ItemThenWh":
						delDigest = filepath.Base(img.Blobs[0])
					case "SingleBind_WhThenItem":
						keepDigest = filepath.Base(img.Blobs[0])
					}
					verifyMergedTree(t, img, origRoot, origExempt, true)

					if tc.checkMatrixDel {
						// Verify deterministic mtime 1700000123 on dir_part in
						// forward FUSE/EROFS mounts as well as containerd reference.
						for _, backend := range mergedMountBackends {
							t.Run("Mtime_"+backend.name, func(t *testing.T) {
								mnt := mountMerged(t, backend.adapter, img)
								var st unix.Stat_t
								if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "dir_part"), &st)) {
									assert.Equal(t, uint32(0o755), st.Mode&0o7777)
									assert.Equal(t, int64(1700000123), st.Mtim.Sec, "dir_part deterministic mtime in %s", backend.name)
								}
							})
						}
						for _, gone := range []string{
							"d/item", "dir_part/old", "dir_exp/old",
							"a_src/src", "z_src/src", "a_acl/src", "z_acl/src",
							"hl_dir/src", "z_del/alias", "a_del/alias", "p/item",
							"rec_d/old", "rec_d/sub/early", ".wh.rec_d",
						} {
							_, lerr := os.Lstat(filepath.Join(origRoot, gone))
							assert.True(t, os.IsNotExist(lerr), "%s should be deleted in %s", gone, origRoot)
						}
						var recSrc, recLate, recLater unix.Stat_t
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "rec_src/src"), &recSrc)) &&
							assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "rec_d/sub/late"), &recLate)) &&
							assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "rec_d/sub/later"), &recLater)) {
							assert.Equal(t, uint64(3), uint64(recSrc.Nlink)) //nolint:unconvert // Nlink is uint32 on arm64, uint64 on amd64.
							assert.Equal(t, uint32(1234), recSrc.Uid)
							assert.Equal(t, uint32(4321), recSrc.Gid)
							assert.Equal(t, uint32(0o640), recSrc.Mode&0o777)
							assert.Equal(t, recSrc.Ino, recLate.Ino)
							assert.Equal(t, recSrc.Ino, recLater.Ino)
						}
						var st unix.Stat_t
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "dir_part"), &st)) {
							assert.Equal(t, uint32(0o755), st.Mode&0o7777)
							assert.Equal(t, int64(1700000123), st.Mtim.Sec, "dir_part deterministic mtime in %s", origRoot)
						}
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "dir_exp"), &st)) {
							assert.Equal(t, uint32(0o700), st.Mode&0o7777)
						}
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "hl_dir"), &st)) {
							assert.Equal(t, uint32(0o755), st.Mode&0o7777)
						}
						// Surviving cross-dir aliases share one inode and keep setgid+ACL.
						var st1, st2 unix.Stat_t
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "b_hl/a1"), &st1)) &&
							assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "a_hl/a2"), &st2)) {
							assert.Equal(t, st1.Ino, st2.Ino)
							assert.Equal(t, uint64(2), uint64(st1.Nlink)) //nolint:unconvert // Nlink is uint32 on arm64, uint64 on amd64.
							assert.Equal(t, uint32(1234), st1.Gid)
						}
					} else if tc.name == "SingleBind_WhThenItem" || tc.name == "WithEmptyUpper_WhThenItem" {
						_, lerr := os.Lstat(filepath.Join(origRoot, "d/item"))
						assert.NoError(t, lerr, "d/item should exist in %s", origRoot)
						var st unix.Stat_t
						if assert.NoError(t, unix.Lstat(filepath.Join(origRoot, "dir_part"), &st)) {
							assert.Equal(t, uint32(0o750), st.Mode&0o7777)
						}
						_, lerr = os.Lstat(filepath.Join(origRoot, "dir_part/old"))
						assert.NoError(t, lerr)
					}
				})
			}
			assert.NotEmpty(t, delDigest)
			assert.NotEmpty(t, keepDigest)
			assert.NotEqual(t, delDigest, keepDigest, "reversed layer-0 whiteout order must produce distinct layer blob digests")
		})
	}
}

// TestHardlinkOriginACLInheritanceMatchesContainerd verifies forward build +
// merge (containerd reference vs Nydus FUSE vs kernel EROFS) for inode
// creation-origin POSIX ACL and setgid GID inheritance across hardlinks:
//   - NoACL -> HasACL (1 & 2 surviving aliases, delete source vs delete alias)
//   - HasACL -> NoACL (1 & 2 surviving aliases, delete source vs delete alias)
//   - ACL_A -> ACL_B (different ACL & setgid on source vs alias dirs)
//   - Whole origin dir deleted (.wh.<dir>) and deleted + recreated with ACL_C
//   - Wiped ACL+setgid dir + implicit recreate drops stale ACL & setgid
//   - Multi-layer: creating directory's default ACL & setgid inherited from lower L0
//
// Directly asserts exact `system.posix_acl_access` bytes or ENODATA, GID,
// nlink, and shared inode identity on all three trees.
func TestHardlinkOriginACLInheritanceMatchesContainerd(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	makeExpectedFileACL := func(uid uint32) []byte {
		// 0644 file created under default ACL (u::rwx, u:<uid>:rwx, g::r-x, m::rwx, o::r-x)
		// followed by chmod(0644) -> u::rw-, u:<uid>:rwx, g::r-x, m::r--, o::r--
		return fstest.EncodePOSIXACL([]fstest.ACLEntry{
			{Tag: fstest.ACLUserObj, Perm: 6, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLUser, Perm: 7, ID: uid},
			{Tag: fstest.ACLGroupObj, Perm: 5, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLMask, Perm: 4, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLOther, Perm: 4, ID: fstest.ACLUndefined},
		})
	}
	acl1000 := oracleNamedACL(1000, 5)
	acl2000 := oracleNamedACL(2000, 5)
	acl3000 := oracleNamedACL(3000, 5)
	wantFileACL2000 := makeExpectedFileACL(2000)

	plainDir := func(name string) tarEntry { return oracleDir(name, 0o755) }
	aclDir := oracleSetgidACLDir
	reg := oracleReg
	regGidM1 := oracleRegGidM1
	linkGidM1 := oracleLinkGidM1
	layer := oracleLayer

	assertNoAccessACL := func(t *testing.T, path string) {
		t.Helper()
		_, err := unix.Lgetxattr(path, "system.posix_acl_access", nil)
		assert.Equal(t, unix.ENODATA, err, "%s must not have system.posix_acl_access", path)
	}
	assertAccessACL := func(t *testing.T, path string, want []byte) {
		t.Helper()
		assert.Equal(t, want, fstest.Xattr(t, path, "system.posix_acl_access"), "%s system.posix_acl_access mismatch", path)
	}

	// Single-layer (Layer 0) full ACL/setgid inheritance matrix.
	l0Matrix := layer(t,
		aclDir("a_acl1/", 1111, acl1000),
		aclDir("b_acl1/", 1111, acl1000),
		plainDir("z_plain/"),
		aclDir("z_acl2/", 2222, acl2000),
		plainDir("a_plain/"),
		plainDir("b_plain/"),

		// 1. NoACL -> HasACL (1 surviving alias, source deleted).
		regGidM1("z_plain/s1", "no-to-yes-1"),
		linkGidM1("a_acl1/from_plain_1", "z_plain/s1"),
		reg("z_plain/.wh.s1", ""),
		// 2. NoACL -> HasACL (2 surviving aliases, source deleted).
		regGidM1("z_plain/s2", "no-to-yes-2"),
		linkGidM1("a_acl1/from_plain_2a", "z_plain/s2"),
		linkGidM1("b_acl1/from_plain_2b", "z_plain/s2"),
		reg("z_plain/.wh.s2", ""),
		// 3. NoACL -> HasACL (alias deleted, source survives).
		regGidM1("z_plain/s3", "no-to-yes-keep-src"),
		linkGidM1("a_acl1/del_alias", "z_plain/s3"),
		reg("a_acl1/.wh.del_alias", ""),

		// 4. HasACL -> NoACL (1 & 2 surviving aliases, source deleted).
		regGidM1("z_acl2/s1", "yes-to-no-1"),
		linkGidM1("a_plain/from_acl_1", "z_acl2/s1"),
		reg("z_acl2/.wh.s1", ""),
		regGidM1("z_acl2/s2", "yes-to-no-2"),
		linkGidM1("a_plain/from_acl_2a", "z_acl2/s2"),
		linkGidM1("b_plain/from_acl_2b", "z_acl2/s2"),
		reg("z_acl2/.wh.s2", ""),

		// 5. ACL_B (2000/2222) -> ACL_A (1000/1111) (1 & 2 surviving aliases, source deleted).
		regGidM1("z_acl2/s3", "b-to-a-1"),
		linkGidM1("a_acl1/from_acl2_1", "z_acl2/s3"),
		reg("z_acl2/.wh.s3", ""),
		regGidM1("z_acl2/s4", "b-to-a-2"),
		linkGidM1("a_acl1/from_acl2_2a", "z_acl2/s4"),
		linkGidM1("b_acl1/from_acl2_2b", "z_acl2/s4"),
		reg("z_acl2/.wh.s4", ""),

		// 6. Origin directory wiped (.wh.z_del + implicit recreate) AND wiped +
		//    explicitly recreated with ACL_3000 (.wh.z_recreate + z_recreate/):
		//    surviving aliases must keep original ACL_2000 & GID 2222.
		aclDir("z_del/", 2222, acl2000),
		regGidM1("z_del/src", "whole-origin-deleted"),
		linkGidM1("a_acl1/from_zdel", "z_del/src"),
		reg(".wh.z_del", ""),
		regGidM1("z_del/after", "implicit-reborn"),

		aclDir("z_recreate/", 2222, acl2000),
		regGidM1("z_recreate/src", "origin-recreated"),
		linkGidM1("a_acl1/from_zrecreate", "z_recreate/src"),
		reg(".wh.z_recreate", ""),
		aclDir("z_recreate/", 3333, acl3000),
		regGidM1("z_recreate/after", "post-recreate"),

		// 7. Wiped ACL+setgid directory + implicit recreate: child gets NO ACL and GID 0.
		aclDir("wiped_acl/", 1111, acl1000),
		regGidM1("wiped_acl/old", "old"),
		reg(".wh.wiped_acl", ""),
		regGidM1("wiped_acl/new", "fresh"),
	)

	// Multi-layer stack: creating directories' default ACL & setgid come from lower L0.
	l0Dirs := layer(t,
		aclDir("a_acl1/", 1111, acl1000),
		aclDir("b_acl1/", 1111, acl1000),
		plainDir("z_plain/"),
		aclDir("z_acl2/", 2222, acl2000),
		plainDir("a_plain/"),
	)
	l1Links := layer(t,
		regGidM1("z_plain/s1", "lower-no-to-yes"),
		linkGidM1("a_acl1/l1_from_plain", "z_plain/s1"),
		regGidM1("z_acl2/s1", "lower-yes-to-no"),
		linkGidM1("a_plain/l1_from_acl2", "z_acl2/s1"),
		regGidM1("z_acl2/s2", "lower-b-to-a-pair"),
		linkGidM1("a_acl1/l1_pair_a", "z_acl2/s2"),
		linkGidM1("b_acl1/l1_pair_b", "z_acl2/s2"),
	)
	l2Deletes := layer(t,
		reg("z_plain/.wh.s1", ""),
		reg(".wh.z_acl2", ""),
	)

	checkL0Assertions := func(t *testing.T, root string) {
		t.Helper()
		// NoACL -> HasACL: must have NO access ACL and GID 0.
		for _, p := range []string{"a_acl1/from_plain_1", "a_acl1/from_plain_2a", "b_acl1/from_plain_2b", "z_plain/s3"} {
			assertNoAccessACL(t, filepath.Join(root, p))
			var st unix.Stat_t
			if assert.NoError(t, unix.Lstat(filepath.Join(root, p), &st)) {
				assert.Equal(t, uint32(0), st.Gid, "%s gid", p)
			}
		}
		var p2a, p2b unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "a_acl1/from_plain_2a"), &p2a)) &&
			assert.NoError(t, unix.Lstat(filepath.Join(root, "b_acl1/from_plain_2b"), &p2b)) {
			assert.Equal(t, p2a.Ino, p2b.Ino)
			assert.Equal(t, uint64(2), uint64(p2a.Nlink)) //nolint:unconvert // Nlink is uint32 on arm64, uint64 on amd64.
		}

		// HasACL -> NoACL & ACL_2000 -> ACL_1000 & deleted/recreated origin: keep ACL_2000 & GID 2222.
		for _, p := range []string{
			"a_plain/from_acl_1", "a_plain/from_acl_2a", "b_plain/from_acl_2b",
			"a_acl1/from_acl2_1", "a_acl1/from_acl2_2a", "b_acl1/from_acl2_2b",
			"a_acl1/from_zdel", "a_acl1/from_zrecreate",
		} {
			assertAccessACL(t, filepath.Join(root, p), wantFileACL2000)
			var st unix.Stat_t
			if assert.NoError(t, unix.Lstat(filepath.Join(root, p), &st)) {
				assert.Equal(t, uint32(2222), st.Gid, "%s gid", p)
			}
		}
		// Post-recreate child in z_recreate/ gets ACL_3000 & GID 3333.
		assertAccessACL(t, filepath.Join(root, "z_recreate/after"), makeExpectedFileACL(3000))
		var stRec unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "z_recreate/after"), &stRec)) {
			assert.Equal(t, uint32(3333), stRec.Gid)
		}
		// Implicit recreate after .wh.z_del gets NO ACL and GID 0, while
		// surviving pre-whiteout alias `a_acl1/from_zdel` kept ACL_2000 & GID 2222.
		assertNoAccessACL(t, filepath.Join(root, "z_del/after"))
		var stZdelAfter unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "z_del/after"), &stZdelAfter)) {
			assert.Equal(t, uint32(0), stZdelAfter.Gid)
		}
		// Implicit recreate after .wh.wiped_acl gets NO ACL and GID 0.
		assertNoAccessACL(t, filepath.Join(root, "wiped_acl/new"))
		var stWiped unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "wiped_acl/new"), &stWiped)) {
			assert.Equal(t, uint32(0), stWiped.Gid)
		}
	}

	checkMultiLayerAssertions := func(t *testing.T, root string, isOverlayRef bool) {
		t.Helper()
		assertNoAccessACL(t, filepath.Join(root, "a_acl1/l1_from_plain"))
		var stPlain unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "a_acl1/l1_from_plain"), &stPlain)) {
			assert.Equal(t, uint32(0), stPlain.Gid)
		}
		for _, p := range []string{"a_plain/l1_from_acl2", "a_acl1/l1_pair_a", "b_acl1/l1_pair_b"} {
			assertAccessACL(t, filepath.Join(root, p), wantFileACL2000)
			var st unix.Stat_t
			if assert.NoError(t, unix.Lstat(filepath.Join(root, p), &st)) {
				assert.Equal(t, uint32(2222), st.Gid, "%s gid", p)
			}
		}
		var pa, pb unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "a_acl1/l1_pair_a"), &pa)) &&
			assert.NoError(t, unix.Lstat(filepath.Join(root, "b_acl1/l1_pair_b"), &pb)) {
			assert.Equal(t, pa.Ino, pb.Ino)
			if isOverlayRef {
				// Linux OverlayFS hides the lower link without decrementing the
				// lower inode's link count (3 links in L1).
				assert.Equal(t, uint64(3), uint64(pa.Nlink)) //nolint:unconvert // Nlink is uint32 on arm64, uint64 on amd64.
			} else {
				// Merged EROFS/FUSE reports the exact surviving visible link count.
				assert.Equal(t, uint64(2), uint64(pa.Nlink)) //nolint:unconvert // Nlink is uint32 on arm64, uint64 on amd64.
			}
		}
	}

	stacks := []struct {
		name       string
		layers     [][]byte
		checkNlink bool
		check      func(t *testing.T, root string, isOverlayRef bool)
	}{
		{
			name:       "Layer0_SingleBind",
			layers:     [][]byte{l0Matrix},
			checkNlink: true,
			check:      func(t *testing.T, root string, _ bool) { checkL0Assertions(t, root) },
		},
		{
			name:       "Layer0_WithEmptyUpper",
			layers:     [][]byte{l0Matrix, layer(t)},
			checkNlink: true,
			check:      func(t *testing.T, root string, _ bool) { checkL0Assertions(t, root) },
		},
		{
			name:       "MultiLayer_LowerDirACLAndUpperWhiteout",
			layers:     [][]byte{l0Dirs, l1Links, l2Deletes},
			checkNlink: false,
			check:      checkMultiLayerAssertions,
		},
	}

	for _, layout := range randomMergeLayouts {
		t.Run(layout.Name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range stacks {
				t.Run(tc.name, func(t *testing.T) {
					work := env.WorkDir(t)
					refWork := env.WorkDir(t)

					origRoot, origExempt, err := overlayOracle(t, refWork, tc.layers)
					if !assert.NoError(t, err) {
						t.FailNow()
					}
					tc.check(t, origRoot, true)

					img := buildMergedImage(t, filepath.Join(work, "nydus"), layout, tc.layers)
					verifyMergedTree(t, img, origRoot, origExempt, tc.checkNlink)
					for _, backend := range mergedMountBackends {
						t.Run("ACL_"+backend.name, func(t *testing.T) {
							mnt := mountMerged(t, backend.adapter, img)
							tc.check(t, mnt, false)
						})
					}
				})
			}
		})
	}
}

// TestCharZeroWhiteoutByLayerRoleMatchesContainerd verifies plain 0:0 character
// devices vs 1:3 character devices across single-layer bind mounts (visible)
// and multi-layer OverlayFS stacks (hidden as OverlayFS whiteout).
func TestCharZeroWhiteoutByLayerRoleMatchesContainerd(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	reg := oracleReg
	chrDev := func(name string, major, minor int64) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeChar, Mode: 0o644, Devmajor: major, Devminor: minor, ModTime: oracleMtime}}
	}
	layer := oracleLayer

	// Plain 0:0 char device vs 1:3 char device across layer roles (bind vs OverlayFS),
	// plus block 0:0, non-UTF-8 path/xattr, and long raw symlink targets on single-layer bind.
	sym100 := strings.Repeat("./", 47) + "x//end"
	sym101 := strings.Repeat("./", 48) + "//end"
	symRaw110 := strings.Repeat("./", 52) + "raw_\xff/"
	lDev := layer(t,
		chrDev("dev/zero", 0, 0),
		chrDev("dev/null", 1, 3),
		tarEntry{hdr: tar.Header{Name: "dev/blk0", Typeflag: tar.TypeBlock, Mode: 0o666, Devmajor: 0, Devminor: 0, ModTime: oracleMtime}},
		oracleRegXattr("raw_\xfe/file_\xff", "bind", 0o644, "user.bad\xff", "keep", "user.ok", "yes"),
		tarEntry{hdr: tar.Header{Name: "sym_100", Typeflag: tar.TypeSymlink, Linkname: sym100, Mode: 0o777, ModTime: oracleMtime}},
		tarEntry{hdr: tar.Header{Name: "sym_101", Typeflag: tar.TypeSymlink, Linkname: sym101, Mode: 0o777, ModTime: oracleMtime}},
		tarEntry{hdr: tar.Header{Name: "sym_raw", Typeflag: tar.TypeSymlink, Linkname: symRaw110, Mode: 0o777, ModTime: oracleMtime}},
	)
	lDevBase := layer(t, reg("dev/zero", "lower-file"), reg("dev/keep", "still-here"))
	devCases := []struct {
		name        string
		layers      [][]byte
		zeroVisible bool
		fullScan    bool
		allLayouts  bool
	}{
		{name: "CharZero_SingleBind_Visible", layers: [][]byte{lDev}, zeroVisible: true, fullScan: true, allLayouts: true},
		// With an empty upper layer, `dev/` is unmerged in OverlayFS so kernel
		// readdir still lists `zero` while lstat returns ENOENT; check lstat and
		// Nydus readdir directly rather than running ScanSource on origRoot.
		{name: "CharZero_WithEmptyUpper_HiddenByOverlayFS", layers: [][]byte{lDev, layer(t)}, zeroVisible: false, fullScan: false},
		{name: "CharZero_UpperLayer_HidesLower", layers: [][]byte{lDevBase, lDev}, zeroVisible: false, fullScan: true},
	}
	for _, tc := range devCases {
		t.Run(tc.name, func(t *testing.T) {
			layouts := randomMergeLayouts[1:2]
			if tc.allLayouts {
				layouts = randomMergeLayouts
			}
			for _, lay := range layouts {
				t.Run(lay.Name, func(t *testing.T) {
					origRoot, origExempt, err := overlayOracle(t, env.WorkDir(t), tc.layers)
					if !assert.NoError(t, err) {
						t.FailNow()
					}
					img := buildMergedImage(t, filepath.Join(env.WorkDir(t), "nydus"), lay, tc.layers)
					if tc.fullScan {
						verifyMergedTree(t, img, origRoot, origExempt, true)
					}
					check := func(root string, checkReaddir bool) {
						_, zerr := os.Lstat(filepath.Join(root, "dev/zero"))
						if tc.zeroVisible {
							assert.NoError(t, zerr, "dev/zero must be visible in %s", root)
							assert.Equal(t, []byte("keep"), fstest.Xattr(t, filepath.Join(root, "raw_\xfe/file_\xff"), "user.bad\xff"))
						} else {
							assert.True(t, os.IsNotExist(zerr), "dev/zero must be hidden in %s", root)
							if checkReaddir {
								entries, rerr := os.ReadDir(filepath.Join(root, "dev"))
								if assert.NoError(t, rerr) {
									for _, e := range entries {
										assert.NotEqual(t, "zero", e.Name(), "dev/zero must not appear in readdir of %s", root)
									}
								}
							}
						}
						var st unix.Stat_t
						if assert.NoError(t, unix.Lstat(filepath.Join(root, "dev/null"), &st)) {
							assert.Equal(t, uint32(1), unix.Major(st.Rdev))
							assert.Equal(t, uint32(3), unix.Minor(st.Rdev))
						}
					}
					check(origRoot, tc.fullScan)
					for _, backend := range mergedMountBackends {
						t.Run("Check_"+backend.name, func(t *testing.T) {
							check(mountMerged(t, backend.adapter, img), true)
						})
					}
				})
			}
		})
	}
}

// TestWhiteoutEdgeCasesAndContainerdSequencesMatchesOracle covers non-regular
// whiteout entries (symlink redirect, hardlink target mutation, non-empty
// whiteout/opaque dirs, malformed whiteout headers), root opaque & root `./`
// headers, and containerd snapshotter/DiffTar multi-layer sequences.
func TestWhiteoutEdgeCasesAndContainerdSequencesMatchesOracle(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	mtime := oracleMtime
	dir := oracleDir
	reg := oracleReg
	regXattr := oracleRegXattr
	link := oracleLink
	layer := oracleLayer
	sym := func(name, target string) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: mtime}}
	}
	dirOwn := func(name string, mode int64, uid, gid int, kv ...string) tarEntry {
		e := dir(name, mode, kv...)
		e.hdr.Uid = uid
		e.hdr.Gid = gid
		return e
	}
	regOwn := func(name, body string, mode int64, uid, gid int) tarEntry {
		return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Uid: uid, Gid: gid, Size: int64(len(body)), ModTime: mtime}, body: []byte(body)}
	}
	capNetRaw := string(fstest.EncodeFileCaps(1<<unix.CAP_NET_RAW, 0))

	cases := []struct {
		name   string
		layers [][]byte
	}{
		{
			name: "SymlinkWhiteoutDoesNotRedirectSingleLayer",
			layers: [][]byte{
				layer(t,
					dir("etc/", 0o755),
					reg("etc/passwd", "root:x:0:0\n"),
					sym(".wh.x", "/etc"),
					regOwn(".wh.x/passwd", "EVIL\n", 0o600, 0, 0),
				),
			},
		},
		{
			name: "SymlinkWhiteoutDoesNotRedirectMultiLayer",
			layers: [][]byte{
				layer(t, dir("etc/", 0o755), reg("etc/passwd", "root:x:0:0\n")),
				layer(t, sym(".wh.x", "/etc"), regOwn(".wh.x/passwd", "EVIL\n", 0o600, 0, 0)),
			},
		},
		{
			name: "HardlinkWhiteoutDoesNotMutateTarget",
			layers: [][]byte{
				layer(t,
					regXattr("bin/ping", "ping", 0o4755, "security.capability", capNetRaw),
					link("bin/.wh.old", "bin/ping"),
					reg("g", "hello"),
					tarEntry{hdr: tar.Header{Name: "d/.wh..wh..opq", Typeflag: tar.TypeLink, Linkname: "g", Mode: 0o700, ModTime: mtime}},
				),
			},
		},
		{
			name: "WhiteoutOrderReplaceAndMalformedFields",
			layers: [][]byte{
				layer(t,
					reg(".wh.x/child", "c"),
					reg("x", "x"),
					reg(".wh.x", ""),
					reg(".wh.y", ""),
					reg(".wh.y/child", "y"),
					link(".wh.dangling", "does/not/exist"),
					sym(".wh.emptysym", ""),
					regXattr(".wh.badacl", "", 0o644, "system.posix_acl_access", "bogus"),
					reg("keep", "ok"),
				),
			},
		},
		{
			name: "NonEmptyWhiteoutAndOpaqueDirs",
			layers: [][]byte{
				layer(t, reg("foo", "f"), reg("keep", "k"), dir("d/", 0o755), reg("d/a", "a")),
				layer(t,
					dir(".wh.foo/", 0o700),
					reg(".wh.foo/x", "x"),
					dir("d/.wh..wh..opq/", 0o700),
					reg("d/.wh..wh..opq/y", "y"),
					reg("d/b", "b"),
				),
			},
		},
		{
			name: "RootOpaqueIgnoredLikeOverlayfs",
			layers: [][]byte{
				layer(t, reg("a", "a"), dir("d/", 0o755), reg("d/x", "x")),
				layer(t, reg(".wh..wh..opq", ""), reg("c", "c")),
			},
		},
		{
			name: "RootDotSlashHeaderIgnored",
			layers: [][]byte{
				layer(t, dirOwn("./", 0o700, 1000, 1000, "user.r", "1"), reg("f", "f")),
				layer(t, dirOwn("./", 0o750, 2000, 2000), reg("g", "g")),
			},
		},
		{
			name: "ContainerdSnapshotRemoveLowerDir",
			layers: [][]byte{
				layer(t, dir("dir/", 0o755), reg("dir/a", "a"), dir("dir/sub/", 0o755), reg("dir/sub/b", "b"), reg("keep", "k")),
				layer(t, reg(".wh.dir", "")),
				layer(t, dir("dir/", 0o750), reg("dir/new", "n")),
			},
		},
		{
			name: "ContainerdSnapshotChownAndRename",
			layers: [][]byte{
				layer(t, dir("old/", 0o755), regOwn("old/f", "body", 0o644, 0, 0)),
				layer(t, reg("old/.wh.f", ""), dir("new/", 0o755), regOwn("new/f", "body", 0o600, 1000, 2000)),
			},
		},
		{
			name: "ContainerdSnapshotMoveFileFromLowerLayer",
			layers: [][]byte{
				layer(t, dir("src/", 0o755), regOwn("src/item", "moved-data", 0o750, 100, 200), dir("dst/", 0o755)),
				layer(t, reg("src/.wh.item", ""), regOwn("dst/item", "moved-data", 0o750, 100, 200)),
			},
		},
		{
			name: "ContainerdSnapshotDirPermissionOnCommit",
			layers: [][]byte{
				layer(t, dir("p/", 0o700), reg("p/f", "f")),
				layer(t, dir("p/", 0o755), reg("p/g", "g")),
				layer(t, dir("p/", 0o750), reg("p/h", "h")),
			},
		},
		{
			name: "ContainerdDiffTarHardlinkUpdatedParent",
			layers: [][]byte{
				layer(t, dir("a/", 0o755), reg("a/f1", "v1"), link("a/f2", "a/f1")),
				layer(t, dir("a/", 0o750), reg("a/f1", "v2"), link("a/f3", "a/f1")),
			},
		},
		{
			name: "ContainerdDiffTarWhiteoutParentRemoval",
			layers: [][]byte{
				layer(t, dir("top/", 0o755), dir("top/sub/", 0o755), reg("top/sub/leaf", "gone"), reg("top/stay", "stay")),
				layer(t, reg("top/.wh.sub", ""), reg("top/sibling", "sib")),
			},
		},
	}

	layouts := randomMergeLayouts[1:3] // tar-erofs-lz4-ebs and tar-zstd
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work := env.WorkDir(t)
			ref, exempt, err := overlayOracle(t, work, tc.layers)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			for _, lay := range layouts {
				t.Run(lay.Name, func(t *testing.T) {
					img := buildMergedImage(t, filepath.Join(work, lay.Name), lay, tc.layers)
					verifyMergedTree(t, img, ref, exempt, false)
				})
			}
		})
	}
}

// TestImplicitDirMergePerformance guards against O(dirs * layers * depth^2 * entries)
// regressions in mkparent_copy_up when an upper layer creates many implicit
// directory chains above a deep multi-layer stack. At this scale the uncached
// lookup took ~30s and the cached one ~0.3s; it runs serially so parallel
// tests do not skew the wall-clock bound.
func TestImplicitDirMergePerformance(t *testing.T) {
	const (
		numLayers     = 64
		filesPerLayer = 200
		newChains     = 3000
	)
	layout := randomMergeLayouts[2] // tar-zstd
	work := env.WorkDir(t)
	blobDir := filepath.Join(work, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}

	blobs := make([]string, 0, numLayers)
	for i := range numLayers {
		entries := make([]tarEntry, 0, filesPerLayer+newChains)
		for j := range filesPerLayer {
			entries = append(entries, oracleReg(fmt.Sprintf("usr/lib/a/b/c/pkg%02d_%03d", i, j), "x"))
		}
		if i == numLayers-1 {
			for k := range newChains {
				entries = append(entries, oracleReg(fmt.Sprintf("usr/lib/a/b/c/new%04d/d/e/f", k), "y"))
			}
		}
		layerBytes := oracleLayer(t, entries...)
		layerDir := filepath.Join(work, fmt.Sprintf("l%02d", i))
		if !assert.NoError(t, os.MkdirAll(layerDir, 0o755)) {
			t.FailNow()
		}
		b, _ := fixture.BuildTar(t, layerDir, filepath.Join(work, fmt.Sprintf("l%02d.boot", i)), strings.NewReader(string(layerBytes)), layout)
		dst := filepath.Join(blobDir, filepath.Base(b))
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if !assert.NoError(t, os.Link(b, dst)) {
				t.FailNow()
			}
			if fileExists(b + ".blob.meta") {
				if !assert.NoError(t, os.Link(b+".blob.meta", dst+".blob.meta")) {
					t.FailNow()
				}
			}
		}
		blobs = append(blobs, dst)
	}

	merged := filepath.Join(work, "merged.boot")
	start := time.Now()
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, blobs...)...)
	elapsed := time.Since(start)
	assert.Less(t, elapsed, 10*time.Second, "merging %d layers with %d implicit dir chains took too long: %v", numLayers, newChains, elapsed)
}
