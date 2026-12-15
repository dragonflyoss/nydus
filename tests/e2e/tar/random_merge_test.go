package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const defaultRandomMergeSeeds = 24

// TestRandomMultiLayerMerge performs differential testing across randomly
// generated 3..6 layer OCI tar stacks against containerd's overlayfs unpack
// oracle across every supported layout.
func TestRandomMultiLayerMerge(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)
	if _, err := os.Stat("/dev/fuse"); err != nil {
		mount.MustHaveEROFS(t, fixture.MustLayout(t, mergeTarLayout))
	}

	seeds := env.Int(t, "NYDUS_E2E_MERGE_SEEDS", defaultRandomMergeSeeds)
	require.Positive(t, seeds)

	for seed := range seeds {
		t.Run(fmt.Sprintf("seed-%02d", seed), func(t *testing.T) {
			t.Parallel()
			gen := &mergeStackGen{
				rng:           newTarRand(0x5000 + uint64(seed)),
				root:          newSimDir(),
				whitedOutDirs: map[string]bool{},
			}
			layers := gen.generate(t)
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

			ref, exempt, err := overlayOracle(t, env.WorkDir(t), layers)
			require.NoError(t, err, "oracle failed (seed %d)", seed)

			for _, layout := range allMergeLayouts {
				t.Run(layout.Name, func(t *testing.T) {
					t.Parallel()
					img := buildMergedImage(t, env.WorkDir(t), layout, layers)
					verifyMergedTree(t, img, ref, exempt, false)
				})
			}
		})
	}
}

type simKind int

const (
	simDir simKind = iota
	simFile
	simSymlink
	simFIFO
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
	cur := n
	for _, p := range strings.Split(strings.Trim(rel, "/"), "/") {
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

var (
	mergeTopDirs   = []string{"a", "b", "c", "usr", "usr/bin", "usr/lib"}
	mergeLeafNames = []string{"f1", "f2", "f3", "x", "y", "z"}
	mergeXattrKeys = []string{"user.alpha", "user.beta", "user.gamma"}
	mergeOwnerIDs  = []int{0, 0, 0, 1000, 65535, 65536, 100000, 4294967294}
	mergeDirModes  = []int64{0o755, 0o750, 0o700, 0o2755, 0o775}
	mergeFileModes = []int64{0o644, 0o600, 0o755}
)

type mergeStackGen struct {
	rng           *rand.Rand
	root          *simNode
	whitedOutDirs map[string]bool

	mtime         time.Time
	lowerDirs     map[string]bool
	seenPaths     map[string]bool
	whitedOutHere map[string]bool
	layerRegulars []string
	entries       []tarEntry
}

func (g *mergeStackGen) generate(t *testing.T) [][]byte {
	t.Helper()
	numLayers := 3 + g.rng.IntN(4)
	layers := make([][]byte, 0, numLayers)

	for layerIdx := range numLayers {
		if layerIdx > 0 && g.rng.IntN(6) == 0 {
			layers = append(layers, emptyTar)
			continue
		}

		g.mtime = tarMtime.Add(time.Duration(layerIdx*60) * time.Second)
		g.lowerDirs = g.root.dirSet()
		g.seenPaths = map[string]bool{}
		g.whitedOutHere = map[string]bool{}
		g.layerRegulars = nil
		g.entries = nil

		if layerIdx == 0 {
			for _, d := range []string{"usr", "usr/bin", "usr/lib"} {
				g.addDir(d)
			}
			for _, s := range []struct{ name, target string }{{"bin", "usr/bin"}, {"lib", "/usr/lib"}} {
				if g.rng.IntN(2) == 0 {
					if parent, base, ok := g.root.resolveParent(s.name); ok {
						parent.children[base] = &simNode{kind: simSymlink, target: s.target}
						g.entries = append(g.entries, tarSymlink(s.name, s.target).withMtime(g.mtime))
						g.seenPaths[s.name] = true
					}
				}
			}
		} else {
			var curDirs, curLeaves []string
			g.root.collectPaths("", &curDirs, &curLeaves)

			var opaqueDir string
			if len(curDirs) > 0 && g.rng.IntN(3) == 0 {
				d := pick(g.rng, curDirs)
				if g.lowerDirs[d] {
					parent, base, ok := g.root.resolveParent(d)
					if ok && parent.children[base] != nil && parent.children[base].kind == simDir {
						parent.children[base].children = map[string]*simNode{}
						g.addDir(d)
						opaqueDir = d
						opq := tarReg(d+"/.wh..wh..opq", "").withMtime(g.mtime)
						if g.rng.IntN(5) == 0 {
							opq = tarDir(d+"/.wh..wh..opq/", 0o755).withMtime(g.mtime)
						}
						g.entries = append(g.entries, opq)
					}
				}
			}

			curDirs, curLeaves = nil, nil
			g.root.collectPaths("", &curDirs, &curLeaves)
			all := append(curLeaves, curDirs...)
			var whVictims []string
			for range g.rng.IntN(4) {
				if len(all) == 0 {
					break
				}
				victim := pick(g.rng, all)
				if opaqueDir != "" && (victim == opaqueDir || strings.HasPrefix(victim, opaqueDir+"/") || strings.HasPrefix(opaqueDir, victim+"/")) {
					continue
				}
				if slices.ContainsFunc(whVictims, func(prev string) bool {
					return victim == prev || strings.HasPrefix(victim, prev+"/") || strings.HasPrefix(prev, victim+"/")
				}) {
					continue
				}
				dirPart := path.Dir(victim)
				if dirPart != "." && !g.lowerDirs[dirPart] {
					continue
				}
				parent, base, ok := g.root.resolveParent(victim)
				if !ok || parent.children[base] == nil {
					continue
				}
				whPath := ".wh." + base
				if dirPart != "." {
					whPath = dirPart + "/.wh." + base
				}
				if g.seenPaths[whPath] || g.seenPaths[victim] {
					continue
				}
				if parent.children[base].kind == simDir {
					g.whitedOutDirs[victim] = true
				}
				delete(parent.children, base)
				var whEntry tarEntry
				switch g.rng.IntN(10) {
				case 0, 1:
					whEntry = tarDir(whPath+"/", 0o755).withMtime(g.mtime)
				case 2:
					whEntry = tarSymlink(whPath, "anything").withMtime(g.mtime)
				case 3:
					whEntry = tarFifo(whPath).withMtime(g.mtime)
				default:
					whEntry = tarReg(whPath, "").withMtime(g.mtime)
				}
				g.entries = append(g.entries, whEntry)
				g.seenPaths[whPath] = true
				g.whitedOutHere[victim] = true
				whVictims = append(whVictims, victim)
			}
		}

		candidateParents := slices.Clone(mergeTopDirs)
		if layerIdx > 0 {
			for _, symName := range []string{"bin", "lib"} {
				if node := g.root.lookup(symName); node != nil && node.kind == simSymlink && !g.seenPaths[symName] && !g.whitedOutHere[symName] {
					candidateParents = append(candidateParents, symName)
				}
			}
		}

		for range 6 + g.rng.IntN(8) {
			parentName := pick(g.rng, candidateParents)
			leaf := pick(g.rng, mergeLeafNames)
			fullPath := parentName + "/" + leaf
			if g.seenPaths[fullPath] {
				continue
			}
			whitedOut := false
			for cur := fullPath; cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
				if g.whitedOutHere[cur] {
					whitedOut = true
					break
				}
			}
			if whitedOut {
				continue
			}

			parentIsLowerSymlink := false
			if node := g.root.lookup(parentName); node != nil && node.kind == simSymlink && !g.seenPaths[parentName] {
				parentIsLowerSymlink = true
			}
			ancestorWhitedOut := false
			for cur := path.Dir(parentName); cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
				if g.whitedOutDirs[cur] {
					ancestorWhitedOut = true
					break
				}
			}
			if ancestorWhitedOut {
				parts := strings.Split(strings.Trim(parentName, "/"), "/")
				for i := range parts {
					g.addDir(strings.Join(parts[:i+1], "/"))
				}
			} else if !parentIsLowerSymlink && g.rng.IntN(2) == 0 {
				g.addDir(parentName)
			}

			if parentIsLowerSymlink {
				g.root.children[parentName] = newSimDir()
			}
			if g.root.hasNonDirPrefix(fullPath) {
				continue
			}
			parent, base, ok := g.root.resolveParent(fullPath)
			if !ok {
				continue
			}

			uid, gid := pick(g.rng, mergeOwnerIDs), pick(g.rng, mergeOwnerIDs)
			var entry tarEntry
			emit := true
			switch g.rng.IntN(10) {
			case 0, 1:
				g.addDir(fullPath)
				emit = false
			case 2:
				target := pick(g.rng, mergeLeafNames)
				if g.rng.IntN(2) == 0 {
					target = "/" + pick(g.rng, mergeTopDirs) + "/" + target
				}
				parent.children[base] = &simNode{kind: simSymlink, target: target}
				entry = tarSymlink(fullPath, target).withOwner(uid, gid)
			case 3:
				if len(g.layerRegulars) == 0 {
					emit = false
					break
				}
				parent.children[base] = &simNode{kind: simFile}
				entry = tarLink(fullPath, pick(g.rng, g.layerRegulars)).withOwner(uid, gid)
			case 4:
				parent.children[base] = &simNode{kind: simFIFO}
				entry = tarFifo(fullPath).withOwner(uid, gid)
			default:
				var body []byte
				switch g.rng.IntN(5) {
				case 1:
					body = bytes.Repeat([]byte{byte('a' + g.rng.IntN(26))}, 1+g.rng.IntN(200))
				case 2:
					body = bytes.Repeat([]byte{byte('A' + g.rng.IntN(26))}, 4096+g.rng.IntN(4096))
				case 3:
					body = bytes.Repeat([]byte(fmt.Sprintf("blk-%d-", g.rng.IntN(100))), 12000)
				case 4:
					body = make([]byte, 512+g.rng.IntN(6000))
					fillRandom(g.rng, body)
				}
				parent.children[base] = &simNode{kind: simFile}
				entry = tarReg(fullPath, string(body)).withMode(pick(g.rng, mergeFileModes)).withOwner(uid, gid)
				if g.rng.IntN(3) == 0 {
					for range 1 + g.rng.IntN(2) {
						entry = entry.withXattrs(pick(g.rng, mergeXattrKeys), fmt.Sprintf("v-%d", g.rng.IntN(50)))
					}
				}
				g.layerRegulars = append(g.layerRegulars, fullPath)
			}
			if emit {
				g.entries = append(g.entries, g.withTime(entry))
				g.seenPaths[fullPath] = true
			}
		}

		if g.rng.IntN(2) == 0 {
			g.addDir(pick(g.rng, mergeTopDirs))
		}
		for _, symName := range []string{"bin", "lib"} {
			if node := g.root.lookup(symName); node != nil && node.kind == simSymlink && g.rng.IntN(4) == 0 {
				g.addDir(symName)
			}
		}

		layers = append(layers, tarLayer(t, g.entries...))
	}

	return layers
}

func (g *mergeStackGen) addDir(p string) {
	if g.seenPaths[p] || g.root.hasNonDirPrefix(p) {
		return
	}
	for cur := p; cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
		if g.whitedOutHere[cur] {
			return
		}
	}
	parent, base, ok := g.root.resolveParent(p)
	if !ok {
		return
	}
	if cur, exists := parent.children[base]; !exists || cur.kind != simDir {
		parent.children[base] = newSimDir()
	}
	mode := pick(g.rng, mergeDirModes)
	uid, gid := pick(g.rng, mergeOwnerIDs), pick(g.rng, mergeOwnerIDs)
	if mode&0o2000 != 0 {
		gid = 1000
	}
	e := tarDir(p+"/", mode).withOwner(uid, gid)
	if g.rng.IntN(3) == 0 {
		for range 1 + g.rng.IntN(2) {
			e = e.withXattrs(pick(g.rng, mergeXattrKeys), fmt.Sprintf("v-%d", g.rng.IntN(50)))
		}
	}
	if g.rng.IntN(4) == 0 {
		e = e.withXattrs("system.posix_acl_access", namedUserACL(
			1000, uint16(mode>>6)&7, uint16(g.rng.IntN(8)), uint16(g.rng.IntN(8)), uint16(mode>>3)&7, uint16(mode)&7,
		))
	}
	if g.rng.IntN(5) == 0 {
		e = e.withXattrs("system.posix_acl_default", namedUserACL(
			1000, 7, uint16(g.rng.IntN(8)), uint16(g.rng.IntN(8)), 5, 0,
		))
	}
	g.entries = append(g.entries, g.withTime(e))
	g.seenPaths[p] = true
}

func (g *mergeStackGen) withTime(e tarEntry) tarEntry {
	switch g.rng.IntN(14) {
	case 0:
		return e.withMtime(time.Unix(0, 0))
	case 1, 2:
		return e.withMtime(time.Unix(g.mtime.Unix(), int64(1+g.rng.IntN(999999999)))).withFormat(tar.FormatPAX)
	case 3:
		return e.withMtime(time.Unix(4102444800, 0))
	case 4:
		return e.withMtime(time.Unix(5000000000, 0))
	case 5:
		return e.withMtime(time.Unix(-86400, 0)).withFormat(tar.FormatPAX)
	default:
		return e.withMtime(g.mtime)
	}
}
