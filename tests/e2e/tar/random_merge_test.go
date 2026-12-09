package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const defaultRandomMergeSeeds = 24

// randomMergeLayouts are the layer layouts every random stack is built and
// merged with: the default native z_erofs layout, the exact layout
// containerd-vci-ebs-nydus converts layers with (2 MiB data alignment, no
// chunk digests), the chunk-based RAFS-style layout and the uncompressed
// native raw-device layout.
var randomMergeLayouts = []fixture.Layout{
	{Name: "tar-erofs-lz4", Tar: true, Native: true, Args: []string{"--compressor", "erofs-lz4"}},
	{Name: "tar-erofs-lz4-ebs", Tar: true, Native: true, Args: []string{"--compressor", "erofs-lz4", "--erofs-data-alignment", "2mib", "--digester", "none"}},
	{Name: "tar-zstd", Tar: true, Args: []string{"--compressor", "zstd"}},
	{Name: "tar-erofs-none", Tar: true, Native: true, Args: []string{"--compressor", "erofs-none"}},
}

// TestRandomMultiLayerMerge performs differential testing across randomly
// generated 3..6 layer OCI tar stacks: containerd's overlayfs snapshotter
// unpack path (OverlayConvertWhiteout + WithParents mounted via Linux
// overlayfs, i.e. overlayOracle) is the oracle, and nydus build+merge
// mounted via EROFS and FUSE must match it entry for entry in every layout,
// including implicit parent directories, late explicit directory headers,
// setgid and POSIX default/access ACL inheritance, directory xattr
// replacement, whiteouts and opaque markers of any entry type, intra-layer
// (including cross-directory) hardlinks, extended owners and timestamps,
// empty layers, and type flip-flops.
func TestRandomMultiLayerMerge(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("the overlayfs oracle needs root to set trusted.overlay.* and mount")
	}

	// Ensure at least one mount backend can execute so the test doesn't
	// build dozens of layers only to skip every subtest.
	hasFUSE := true
	if _, err := os.Stat("/dev/fuse"); err != nil {
		hasFUSE = false
	}
	if !hasFUSE {
		mount.MustHaveEROFS(t, fixture.MustLayout(t, mergeTarLayout))
	}

	seeds := env.Int(t, "NYDUS_E2E_MERGE_SEEDS", defaultRandomMergeSeeds)
	if !assert.Positive(t, seeds) {
		t.FailNow()
	}

	for seed := range seeds {
		t.Run(fmt.Sprintf("seed-%02d", seed), func(t *testing.T) {
			t.Parallel()
			rng := newTarRand(0x5000 + uint64(seed))
			layers := generateRandomLayerStack(t, rng)
			t.Cleanup(func() {
				if !t.Failed() {
					return
				}
				for i, layer := range layers {
					tr := tar.NewReader(bytes.NewReader(layer))
					var names []string
					for {
						hdr, err := tr.Next()
						if err != nil {
							break
						}
						names = append(names, fmt.Sprintf("%c:%s(%s)", hdr.Typeflag, hdr.Name, hdr.Linkname))
					}
					t.Logf("seed-%02d layer %d: %v", seed, i, names)
				}
			})

			work := env.WorkDir(t)
			ref, exempt, err := overlayOracle(t, work, layers)
			if !assert.NoError(t, err, "oracle failed (seed %d)", seed) {
				t.FailNow()
			}

			for _, layout := range randomMergeLayouts {
				t.Run(layout.Name, func(t *testing.T) {
					t.Parallel()
					work := env.WorkDir(t)
					blobDir := filepath.Join(work, "blobs")
					if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
						t.FailNow()
					}
					blobs := make([]string, 0, len(layers))
					for i, layer := range layers {
						layerDir := filepath.Join(work, fmt.Sprintf("l%d-blobs", i))
						if !assert.NoError(t, os.MkdirAll(layerDir, 0o755)) {
							t.FailNow()
						}
						boot := filepath.Join(work, fmt.Sprintf("l%d.boot", i))
						layerBlob, _ := fixture.BuildTar(t, layerDir, boot, bytes.NewReader(layer), layout)
						dstBlob := filepath.Join(blobDir, filepath.Base(layerBlob))
						if _, err := os.Stat(dstBlob); os.IsNotExist(err) {
							if !assert.NoError(t, os.Link(layerBlob, dstBlob)) {
								t.FailNow()
							}
							if meta := layerBlob + ".blob.meta"; fileExists(meta) {
								if !assert.NoError(t, os.Link(meta, dstBlob+".blob.meta")) {
									t.FailNow()
								}
							}
						}
						blobs = append(blobs, dstBlob)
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
					// OverlayFS reports the read-only lower layer's st_nlink
					// when an upper layer deletes or replaces one link of a
					// lower hardlink group, while CompareTree still verifies
					// hardlink inode identity (Link) on every surviving group.
					verifyMergedTree(t, img, ref, exempt, true, false)
				})
			}
		})
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

type simKind int

const (
	simDir simKind = iota
	simFile
	simSymlink
	simFifo
)

type simNode struct {
	kind     simKind
	target   string
	children map[string]*simNode
}

func newSimDir() *simNode {
	return &simNode{kind: simDir, children: map[string]*simNode{}}
}

func (n *simNode) lookup(rel string) *simNode {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	cur := n
	for _, p := range parts {
		if p == "" {
			continue
		}
		if cur.kind != simDir {
			return nil
		}
		next, ok := cur.children[p]
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func (n *simNode) resolveParent(rel string) (*simNode, string, bool) {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return nil, "", false
	}
	cur := n
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur.children[parts[i]]
		if !ok {
			next = newSimDir()
			cur.children[parts[i]] = next
		}
		if next.kind != simDir {
			return nil, "", false
		}
		cur = next
	}
	return cur, parts[len(parts)-1], true
}

func (n *simNode) dirSet() map[string]bool {
	var dirs, leaves []string
	n.collectPaths("", &dirs, &leaves)
	set := make(map[string]bool, len(dirs))
	for _, d := range dirs {
		set[d] = true
	}
	return set
}

func (n *simNode) hasNonDirPrefix(rel string) bool {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	cur := n
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur.children[parts[i]]
		if !ok {
			return false
		}
		if next.kind != simDir {
			return true
		}
		cur = next
	}
	return false
}

func (n *simNode) collectPaths(prefix string, dirs, leaves *[]string) {
	names := make([]string, 0, len(n.children))
	for k := range n.children {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, name := range names {
		p := name
		if prefix != "" {
			p = prefix + "/" + name
		}
		child := n.children[name]
		if child.kind == simDir {
			*dirs = append(*dirs, p)
			child.collectPaths(p, dirs, leaves)
		} else {
			*leaves = append(*leaves, p)
		}
	}
}

func generateRandomLayerStack(t *testing.T, rng *rand.Rand) [][]byte {
	t.Helper()

	numLayers := 3 + rng.IntN(4) // 3..6 layers
	mtimeBase := int64(1700000000)
	root := newSimDir()
	layers := make([][]byte, 0, numLayers)

	topDirs := []string{"a", "b", "c", "usr", "usr/bin", "usr/lib"}
	leafNames := []string{"f1", "f2", "f3", "x", "y", "z"}
	xattrKeys := []string{"user.alpha", "user.beta", "user.gamma"}

	randPayload := func() []byte {
		switch rng.IntN(5) {
		case 0:
			return nil
		case 1:
			return bytes.Repeat([]byte{byte('a' + rng.IntN(26))}, 1+rng.IntN(200))
		case 2:
			return bytes.Repeat([]byte{byte('A' + rng.IntN(26))}, 4096+rng.IntN(4096))
		case 3:
			// Compressible multi-pcluster payload (> 64 KiB)
			return bytes.Repeat([]byte(fmt.Sprintf("blk-%d-", rng.IntN(100))), 12000)
		default:
			b := make([]byte, 512+rng.IntN(6000))
			for i := range b {
				b[i] = byte(rng.IntN(256))
			}
			return b
		}
	}

	makeXattrs := func(e tarEntry) tarEntry {
		if rng.IntN(3) != 0 {
			return e
		}
		e.hdr.Format = tar.FormatPAX
		e.hdr.PAXRecords = map[string]string{}
		n := 1 + rng.IntN(2)
		for range n {
			k := xattrKeys[rng.IntN(len(xattrKeys))]
			e.hdr.PAXRecords["SCHILY.xattr."+k] = fmt.Sprintf("v-%d", rng.IntN(50))
		}
		return e
	}

	// ids spans compact (16-bit) and extended (32-bit) EROFS inode owners.
	ids := []int{0, 0, 0, 1000, 65535, 65536, 100000, 4294967294}

	// entryTime mostly keeps the layer's mtime, and sometimes picks the
	// epoch, sub-second PAX times, post-2038/2106 times or a pre-1970 time
	// that Apply bounds to the epoch.
	entryTime := func(def time.Time) (time.Time, bool) {
		switch rng.IntN(14) {
		case 0:
			return time.Unix(0, 0), false
		case 1, 2:
			return time.Unix(def.Unix(), int64(1+rng.IntN(999999999))), true
		case 3:
			return time.Unix(4102444800, 0), false // 2100-01-01
		case 4:
			return time.Unix(5000000000, 0), false // past u32 seconds
		case 5:
			return time.Unix(-86400, 0), true
		default:
			return def, false
		}
	}
	withTime := func(e tarEntry, def time.Time) tarEntry {
		t, pax := entryTime(def)
		e.hdr.ModTime = t
		if pax {
			e.hdr.Format = tar.FormatPAX
		}
		return e
	}

	// dirACL returns a POSIX access ACL consistent with mode (owner, mask
	// and other entries mirror its permission bits), with a named user so
	// the kernel keeps it rather than folding it into the mode.
	dirACL := func(mode int64) string {
		return string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
			{Tag: fstest.ACLUserObj, Perm: uint16(mode>>6) & 7, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLUser, Perm: uint16(rng.IntN(8)), ID: 1000},
			{Tag: fstest.ACLGroupObj, Perm: uint16(rng.IntN(8)), ID: fstest.ACLUndefined},
			{Tag: fstest.ACLMask, Perm: uint16(mode>>3) & 7, ID: fstest.ACLUndefined},
			{Tag: fstest.ACLOther, Perm: uint16(mode) & 7, ID: fstest.ACLUndefined},
		}))
	}

	// whiteoutEntry returns a whiteout (or opaque marker) named p, usually a
	// regular file but sometimes a directory, symlink or FIFO: Apply
	// interprets the name whatever the type.
	whiteoutEntry := func(p string, mtime time.Time) tarEntry {
		hdr := tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}
		switch rng.IntN(10) {
		case 0, 1:
			hdr.Typeflag = tar.TypeDir
			hdr.Name = p + "/"
			hdr.Mode = 0o755
		case 2:
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = "anything"
			hdr.Mode = 0o777
		case 3:
			hdr.Typeflag = tar.TypeFifo
		}
		return tarEntry{hdr: hdr}
	}

	// Track directories removed by a direct `.wh.<dir>` whiteout in an
	// earlier layer: containerd's mkparent fails with ENOTDIR if a later
	// layer implicitly creates a subdirectory beneath a physical `c 0 0`
	// parent whiteout. Opaque directories (`d/.wh..wh..opq`) are NOT tracked
	// here so implicit recreation beneath an opaque parent is actively fuzzed.
	whitedOutDirs := map[string]bool{}
	hasWhitedOutDirAncestor := func(p string) bool {
		for cur := path.Dir(p); cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
			if whitedOutDirs[cur] {
				return true
			}
		}
		return false
	}

	for layerIdx := range numLayers {
		mtime := time.Unix(mtimeBase+int64(layerIdx*60), 0)

		// Occasionally emit a completely empty layer to exercise empty-layer skipping.
		if layerIdx > 0 && rng.IntN(6) == 0 {
			layers = append(layers, make([]byte, 2*512))
			continue
		}

		lowerDirs := root.dirSet()
		var entries []tarEntry
		seenPaths := map[string]bool{}
		whitedOutInLayer := map[string]bool{}
		var layerRegulars []string

		hasWhitedOutPrefix := func(p string) bool {
			for cur := p; cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
				if whitedOutInLayer[cur] {
					return true
				}
			}
			return false
		}

		addDir := func(p string) {
			if seenPaths[p] || root.hasNonDirPrefix(p) || hasWhitedOutPrefix(p) {
				return
			}
			parent, base, ok := root.resolveParent(p)
			if !ok {
				return
			}
			// Explicit dir replaces any lower non-dir (including symlink).
			if cur, exists := parent.children[base]; !exists || cur.kind != simDir {
				parent.children[base] = newSimDir()
			}
			mode := []int64{0o755, 0o750, 0o700, 0o2755, 0o775}[rng.IntN(5)]
			uid := ids[rng.IntN(len(ids))]
			gid := ids[rng.IntN(len(ids))]
			if mode&0o2000 != 0 {
				gid = 1000
			}
			e := makeXattrs(tarEntry{
				hdr: tar.Header{Name: p + "/", Typeflag: tar.TypeDir, Mode: mode, Uid: uid, Gid: gid, ModTime: mtime},
			})
			if rng.IntN(4) == 0 {
				e.hdr.Format = tar.FormatPAX
				if e.hdr.PAXRecords == nil {
					e.hdr.PAXRecords = map[string]string{}
				}
				e.hdr.PAXRecords["SCHILY.xattr.system.posix_acl_access"] = dirACL(mode)
			}
			if rng.IntN(5) == 0 {
				e.hdr.Format = tar.FormatPAX
				if e.hdr.PAXRecords == nil {
					e.hdr.PAXRecords = map[string]string{}
				}
				e.hdr.PAXRecords["SCHILY.xattr.system.posix_acl_default"] = dirACL(0o750)
			}
			e = withTime(e, mtime)
			entries = append(entries, e)
			seenPaths[p] = true
		}

		// Layer 0: set up base directories and symlinks.
		if layerIdx == 0 {
			addDir("usr")
			addDir("usr/bin")
			addDir("usr/lib")
			if rng.IntN(2) == 0 {
				parent, base, ok := root.resolveParent("bin")
				if ok {
					parent.children[base] = &simNode{kind: simSymlink, target: "usr/bin"}
					entries = append(entries, tarEntry{
						hdr: tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin", Mode: 0o777, ModTime: mtime},
					})
					seenPaths["bin"] = true
				}
			}
			if rng.IntN(2) == 0 {
				parent, base, ok := root.resolveParent("lib")
				if ok {
					parent.children[base] = &simNode{kind: simSymlink, target: "/usr/lib"}
					entries = append(entries, tarEntry{
						hdr: tar.Header{Name: "lib", Typeflag: tar.TypeSymlink, Linkname: "/usr/lib", Mode: 0o777, ModTime: mtime},
					})
					seenPaths["lib"] = true
				}
			}
		}

		// Phase 1: emit whiteouts / opaque markers first (matching real OCI diffs).
		if layerIdx > 0 {
			var curDirs, curLeaves []string
			root.collectPaths("", &curDirs, &curLeaves)

			// Opaque dir on 0..1 existing directories.
			var opaqueDir string
			if len(curDirs) > 0 && rng.IntN(3) == 0 {
				d := curDirs[rng.IntN(len(curDirs))]
				if lowerDirs[d] {
					parent, base, ok := root.resolveParent(d)
					if ok && parent.children[base] != nil && parent.children[base].kind == simDir {
						parent.children[base].children = map[string]*simNode{}
						addDir(d)
						opaqueDir = d
						opq := whiteoutEntry(d+"/.wh..wh..opq", mtime)
						if opq.hdr.Typeflag != tar.TypeDir {
							opq.hdr = tar.Header{Name: d + "/.wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: mtime}
						}
						entries = append(entries, opq)
					}
				}
			}

			// Specific whiteouts on 0..3 existing leaves or dirs whose parent
			// directory already exists in a lower layer (so Linux overlayfs
			// merges the parent dir instead of exposing c 0 0 in readdir).
			curDirs, curLeaves = nil, nil
			root.collectPaths("", &curDirs, &curLeaves)
			all := append(curLeaves, curDirs...)
			var whVictims []string
			whCount := rng.IntN(4)
			for range whCount {
				if len(all) == 0 {
					break
				}
				victim := all[rng.IntN(len(all))]
				if opaqueDir != "" && (victim == opaqueDir || strings.HasPrefix(opaqueDir, victim+"/") || strings.HasPrefix(victim, opaqueDir+"/")) {
					continue
				}
				skip := false
				for _, prev := range whVictims {
					if victim == prev || strings.HasPrefix(victim, prev+"/") || strings.HasPrefix(prev, victim+"/") {
						skip = true
						break
					}
				}
				if skip {
					continue
				}
				dirPart := path.Dir(victim)
				if dirPart != "." && !lowerDirs[dirPart] {
					continue
				}
				parent, base, ok := root.resolveParent(victim)
				if !ok || parent.children[base] == nil {
					continue
				}
				whPath := ".wh." + base
				if dirPart != "." {
					whPath = dirPart + "/.wh." + base
				}
				if seenPaths[whPath] || seenPaths[victim] {
					continue
				}
				if parent.children[base].kind == simDir {
					whitedOutDirs[victim] = true
				}
				delete(parent.children, base)
				entries = append(entries, whiteoutEntry(whPath, mtime))
				seenPaths[whPath] = true
				whitedOutInLayer[victim] = true
				whVictims = append(whVictims, victim)
			}
		}

		// Phase 2: create / update directories, files, symlinks, hardlinks, FIFOs.
		// On layers > 0, include lower symlinks (bin, lib) as candidate parents
		// so implicit upper directories shadowing lower symlinks (and copying
		// target dir mode/owner/xattrs via mkparent) are actively fuzzed.
		candidateParents := append([]string{}, topDirs...)
		if layerIdx > 0 {
			for _, symName := range []string{"bin", "lib"} {
				if node := root.lookup(symName); node != nil && node.kind == simSymlink && !seenPaths[symName] && !whitedOutInLayer[symName] {
					candidateParents = append(candidateParents, symName)
				}
			}
		}

		ops := 6 + rng.IntN(8)
		for range ops {
			parentName := candidateParents[rng.IntN(len(candidateParents))]
			leaf := leafNames[rng.IntN(len(leafNames))]
			fullPath := parentName + "/" + leaf
			if seenPaths[fullPath] || hasWhitedOutPrefix(fullPath) {
				continue
			}

			// Emit explicit parent directories when required to avoid hitting
			// containerd mkparent's ENOTDIR under a prior `.wh.<dir>`, and half
			// the time otherwise (except lower symlinks, which we also leave
			// implicit to fuzz implicit-dir shadowing).
			parentIsLowerSymlink := false
			if node := root.lookup(parentName); node != nil && node.kind == simSymlink && !seenPaths[parentName] {
				parentIsLowerSymlink = true
			}
			if hasWhitedOutDirAncestor(parentName) {
				for _, seg := range ancestorPaths(parentName) {
					addDir(seg)
				}
			} else if !parentIsLowerSymlink && rng.IntN(2) == 0 {
				addDir(parentName)
			}

			if parentIsLowerSymlink {
				// Upper implicit dir shadows lower symlink in overlayfs Apply.
				root.children[parentName] = newSimDir()
			}
			if root.hasNonDirPrefix(fullPath) {
				continue
			}
			parent, base, ok := root.resolveParent(fullPath)
			if !ok {
				continue
			}

			switch rng.IntN(10) {
			case 0, 1: // Explicit dir (also updates xattrs on existing dirs)
				addDir(fullPath)
			case 2: // Symlink leaf
				target := leafNames[rng.IntN(len(leafNames))]
				if rng.IntN(2) == 0 {
					target = "/" + topDirs[rng.IntN(len(topDirs))] + "/" + target
				}
				parent.children[base] = &simNode{kind: simSymlink, target: target}
				entries = append(entries, withTime(tarEntry{
					hdr: tar.Header{Name: fullPath, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, Uid: ids[rng.IntN(len(ids))], Gid: ids[rng.IntN(len(ids))], ModTime: mtime},
				}, mtime))
				seenPaths[fullPath] = true
			case 3: // Intra-layer hardlink (may span directories to stress link.origin ACLs)
				if len(layerRegulars) > 0 {
					linkTarget := layerRegulars[rng.IntN(len(layerRegulars))]
					parent.children[base] = &simNode{kind: simFile}
					entries = append(entries, withTime(tarEntry{
						hdr: tar.Header{Name: fullPath, Typeflag: tar.TypeLink, Linkname: linkTarget, Mode: 0o644, Uid: ids[rng.IntN(len(ids))], Gid: ids[rng.IntN(len(ids))], ModTime: mtime},
					}, mtime))
					seenPaths[fullPath] = true
				}
			case 4: // FIFO
				parent.children[base] = &simNode{kind: simFifo}
				entries = append(entries, withTime(tarEntry{
					hdr: tar.Header{Name: fullPath, Typeflag: tar.TypeFifo, Mode: 0o644, Uid: ids[rng.IntN(len(ids))], Gid: ids[rng.IntN(len(ids))], ModTime: mtime},
				}, mtime))
				seenPaths[fullPath] = true
			default: // Regular file
				body := randPayload()
				mode := []int64{0o644, 0o600, 0o755}[rng.IntN(3)]
				parent.children[base] = &simNode{kind: simFile}
				e := makeXattrs(tarEntry{
					hdr:  tar.Header{Name: fullPath, Typeflag: tar.TypeReg, Mode: mode, Uid: ids[rng.IntN(len(ids))], Gid: ids[rng.IntN(len(ids))], Size: int64(len(body)), ModTime: mtime},
					body: body,
				})
				e = withTime(e, mtime)
				entries = append(entries, e)
				seenPaths[fullPath] = true
				layerRegulars = append(layerRegulars, fullPath)
			}
		}

		// Occasionally emit a late explicit dir header on an existing dir (even
		// after children were created in this layer) to stress late setgid /
		// default-ACL dir headers and cross-layer xattr replacement.
		if rng.IntN(2) == 0 {
			addDir(topDirs[rng.IntN(len(topDirs))])
		}

		// Occasionally replace a lower symlink (bin / lib) with an explicit dir.
		for _, symName := range []string{"bin", "lib"} {
			if node := root.lookup(symName); node != nil && node.kind == simSymlink && rng.IntN(4) == 0 {
				addDir(symName)
			}
		}

		data, err := writeGoTar(entries...)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		layers = append(layers, data)
	}

	return layers
}

func ancestorPaths(p string) []string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	out := make([]string, 0, len(parts))
	for i := range parts {
		out = append(out, strings.Join(parts[:i+1], "/"))
	}
	return out
}
