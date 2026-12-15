package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive"
	contfstest "github.com/containerd/continuity/fs/fstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

var (
	tarMtime = time.Unix(1700000000, 0)
	emptyTar = make([]byte, 2*512)

	layoutTarEROFS     = fixture.Layout{Name: "tar-erofs-lz4", Tar: true, Native: true, Args: []string{"--compressor", "erofs-lz4"}}
	layoutTarEROFSEBS  = fixture.Layout{Name: "tar-erofs-lz4-ebs", Tar: true, Native: true, Args: []string{"--compressor", "erofs-lz4", "--erofs-data-alignment", "2mib", "--digester", "none"}}
	layoutTarZstd      = fixture.Layout{Name: "tar-zstd", Tar: true, Args: []string{"--compressor", "zstd"}}
	layoutTarEROFSNone = fixture.Layout{Name: "tar-erofs-none", Tar: true, Native: true, Args: []string{"--compressor", "erofs-none"}}

	allMergeLayouts = []fixture.Layout{
		layoutTarEROFS,
		layoutTarEROFSEBS,
		layoutTarZstd,
		layoutTarEROFSNone,
	}

	mergedMountBackends = []struct {
		name    string
		adapter mount.Adapter
	}{
		{name: "EROFS", adapter: mount.Kernel{}},
		{name: "FUSE", adapter: mount.FUSE{}},
	}
)

func tarLayer(t testing.TB, entries ...tarEntry) []byte {
	t.Helper()
	b, err := writeGoTar(entries...)
	require.NoError(t, err)

	return b
}

func tarReg(name, body string) tarEntry {
	return tarEntry{
		hdr:  tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: tarMtime},
		body: []byte(body),
	}
}

func tarDir(name string, mode int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode, ModTime: tarMtime}}
}

func tarSymlink(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: tarMtime}}
}

func tarLink(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644, ModTime: tarMtime}}
}

func tarChar(name string, major, minor int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeChar, Mode: 0o644, Devmajor: major, Devminor: minor, ModTime: tarMtime}}
}

func tarBlock(name string, major, minor int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeBlock, Mode: 0o600, Devmajor: major, Devminor: minor, ModTime: tarMtime}}
}

func tarFifo(name string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeFifo, Mode: 0o644, ModTime: tarMtime}}
}

func (e tarEntry) withMode(mode int64) tarEntry {
	e.hdr.Mode = mode
	return e
}

func (e tarEntry) withOwner(uid, gid int) tarEntry {
	e.hdr.Uid = uid
	e.hdr.Gid = gid
	if uid < 0 || gid < 0 {
		e.hdr.Format = tar.FormatGNU
	}
	return e
}

func (e tarEntry) withMtime(mt time.Time) tarEntry {
	e.hdr.ModTime = mt
	return e
}

func (e tarEntry) withFormat(format tar.Format) tarEntry {
	e.hdr.Format = format
	return e
}

func (e tarEntry) withXattrs(kv ...string) tarEntry {
	if len(kv) == 0 {
		return e
	}
	e.hdr.Format = tar.FormatPAX
	if e.hdr.PAXRecords == nil {
		e.hdr.PAXRecords = make(map[string]string, len(kv)/2)
	}
	for i := 0; i < len(kv); i += 2 {
		e.hdr.PAXRecords["SCHILY.xattr."+kv[i]] = kv[i+1]
	}
	return e
}

func minimalACL(u, g, o uint16) string {
	return string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: u, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLGroupObj, Perm: g, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: o, ID: fstest.ACLUndefined},
	}))
}

func namedUserACL(uid uint32, u, named, g, mask, o uint16) string {
	return string(fstest.EncodePOSIXACL([]fstest.ACLEntry{
		{Tag: fstest.ACLUserObj, Perm: u, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLUser, Perm: named, ID: uid},
		{Tag: fstest.ACLGroupObj, Perm: g, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLMask, Perm: mask, ID: fstest.ACLUndefined},
		{Tag: fstest.ACLOther, Perm: o, ID: fstest.ACLUndefined},
	}))
}

func lstat(t testing.TB, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Lstat(path, &st), path)

	return st
}

// overlayOracle unpacks every layer the way containerd's overlayfs
// snapshotter does (OverlayConvertWhiteout into its own upper directory,
// with the lower layers as parents) and mounts them read-only as one
// overlay, returning the mountpoint and the directories whose mtime comes
// from unpacking rather than an explicit tar header.
func overlayOracle(t *testing.T, work string, layers [][]byte) (string, map[fstest.Bytes]bool, error) {
	t.Helper()
	exempt := map[fstest.Bytes]bool{}
	var uppers []string
	for i, layer := range layers {
		upper := filepath.Join(work, fmt.Sprintf("ovl-l%d", i))
		if err := os.Mkdir(upper, 0o755); err != nil {
			return "", nil, err
		}
		explicitInLayer := map[fstest.Bytes]bool{}
		touchedInLayer := map[fstest.Bytes]bool{}
		opts := []archive.ApplyOpt{
			archive.WithFilter(func(hdr *tar.Header) (bool, error) {
				name := strings.TrimLeft(filepath.Clean(hdr.Name), "/")
				if name == "" || name == "." {
					return true, nil
				}
				for dir := filepath.Dir(name); dir != "." && dir != "" && dir != "/"; dir = filepath.Dir(dir) {
					touchedInLayer[fstest.Bytes(dir)] = true
				}
				if hdr.Typeflag == tar.TypeDir && !strings.HasPrefix(filepath.Base(name), ".wh.") {
					explicitInLayer[fstest.Bytes(name)] = true
				}
				return true, nil
			}),
		}
		// Match containerd's core/diff/apply/apply_linux.go split: layer 0
		// mounts as a plain bind mount (no OverlayConvertWhiteout), while
		// layers with parents mount as overlayfs with OverlayConvertWhiteout
		// and WithParents.
		if len(uppers) > 0 {
			parents := slices.Clone(uppers)
			slices.Reverse(parents)
			opts = append(opts,
				archive.WithConvertWhiteout(archive.OverlayConvertWhiteout),
				archive.WithParents(parents),
			)
		}
		if _, err := archive.Apply(t.Context(), upper, bytes.NewReader(layer), opts...); err != nil {
			return "", nil, fmt.Errorf("overlay apply of layer %d: %w", i, err)
		}
		for dir := range explicitInLayer {
			delete(exempt, dir)
		}
		for dir := range touchedInLayer {
			if !explicitInLayer[dir] {
				exempt[dir] = true
			}
		}
		uppers = append(uppers, upper)
	}

	mnt := filepath.Join(work, "ovl-mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		return "", nil, err
	}
	var err error
	if len(uppers) == 1 {
		err = unix.Mount(uppers[0], mnt, "", unix.MS_BIND|unix.MS_RDONLY, "")
	} else {
		lowers := slices.Clone(uppers)
		slices.Reverse(lowers)
		err = unix.Mount("overlay", mnt, "overlay", unix.MS_RDONLY, "lowerdir="+strings.Join(lowers, ":"))
	}
	if err != nil {
		return "", nil, fmt.Errorf("mount overlay oracle: %w", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mnt, unix.MNT_DETACH) })

	return mnt, exempt, nil
}

// tryBuildTarLayer runs `nydus build --source-type tar` into blobDir without
// calling t.FailNow, so callers may test expected rejections or run in worker
// goroutines.
func tryBuildTarLayer(t *testing.T, blobDir, boot string, layer []byte, layout fixture.Layout) (string, error) {
	t.Helper()
	beforeEntries, err := os.ReadDir(blobDir)
	if err != nil {
		return "", err
	}
	before := make(map[string]bool, len(beforeEntries))
	for _, entry := range beforeEntries {
		before[entry.Name()] = true
	}

	args := append([]string{"build", "--blob-dir", blobDir, "--bootstrap", boot}, layout.Args...)
	args = append(args, "--source-type", "tar", "/dev/stdin")
	cmd := env.Command(t, env.Nydus(t), args...)
	cmd.Stdin = bytes.NewReader(layer)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build tar layer: %w: %s", err, out)
	}

	afterEntries, err := os.ReadDir(blobDir)
	if err != nil {
		return "", err
	}
	for _, entry := range afterEntries {
		name := entry.Name()
		if !before[name] && !strings.HasSuffix(name, ".blob.meta") {
			return filepath.Join(blobDir, name), nil
		}
	}

	return "", nil
}

// tryBuildLayerBlobs builds every tar layer with layout into its own directory
// and hardlinks the resulting blobs (and `.blob.meta` sidecars) into one store.
func tryBuildLayerBlobs(t *testing.T, work string, layout fixture.Layout, layers [][]byte) (string, []string, error) {
	t.Helper()
	blobDir := filepath.Join(work, "blobs")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		return "", nil, err
	}
	blobs := make([]string, 0, len(layers))
	for i, layer := range layers {
		layerDir := filepath.Join(work, fmt.Sprintf("l%d-blobs", i))
		if err := os.MkdirAll(layerDir, 0o755); err != nil {
			return "", nil, err
		}
		blob, err := tryBuildTarLayer(t, layerDir, filepath.Join(work, fmt.Sprintf("l%d.boot", i)), layer, layout)
		if err != nil {
			return "", nil, err
		}
		if blob == "" {
			continue
		}
		dst := filepath.Join(blobDir, filepath.Base(blob))
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if err := os.Link(blob, dst); err != nil {
				return "", nil, err
			}
			if _, err := os.Stat(blob + ".blob.meta"); err == nil {
				if err := os.Link(blob+".blob.meta", dst+".blob.meta"); err != nil {
					return "", nil, err
				}
			}
		}
		blobs = append(blobs, dst)
	}

	return blobDir, blobs, nil
}

// buildMergedImage builds every layer with layout into its own directory,
// collects the blobs into one store and merges them in order.
func buildMergedImage(t *testing.T, work string, layout fixture.Layout, layers [][]byte) fixture.Image {
	t.Helper()
	blobDir, blobs, err := tryBuildLayerBlobs(t, work, layout, layers)
	require.NoError(t, err)
	merged := filepath.Join(work, "merged.boot")
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, blobs...)...)

	return fixture.Image{Layout: layout, Bootstrap: merged, BlobDir: blobDir, Blobs: blobs, Merged: true}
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

func verifyMergedTree(
	t *testing.T,
	img fixture.Image,
	ref string,
	exemptMtimes map[fstest.Bytes]bool,
	checkNlink bool,
	extra ...func(t *testing.T, mnt string),
) {
	t.Helper()
	wantTree := zeroDirMtimesIn(fstest.ScanSource(t, ref), exemptMtimes)

	for _, backend := range mergedMountBackends {
		t.Run(backend.name, func(t *testing.T) {
			mnt := mountMerged(t, backend.adapter, img)
			if _, isFUSE := backend.adapter.(mount.FUSE); !isFUSE {
				assert.NoError(t, contfstest.CheckDirectoryEqual(ref, mnt))
			}
			fstest.CompareTree(t, wantTree, zeroDirMtimesIn(fstest.ScanTree(t, mnt), exemptMtimes), fstest.CompareOptions{Nlink: checkNlink})
			for _, entry := range wantTree {
				if entry.Type == fstest.TypeReg && entry.SHA256 == "" {
					fstest.VerifyExtents(t, filepath.Join(mnt, string(entry.Path)), entry.Size, entry.Extents)
				}
			}
			for _, fn := range extra {
				fn(t, mnt)
			}
		})
	}
}

// zeroDirMtimesIn clears the mtime of the given directories.
func zeroDirMtimesIn(entries []fstest.Entry, dirs map[fstest.Bytes]bool) []fstest.Entry {
	for i := range entries {
		if entries[i].Type == fstest.TypeDir && dirs[entries[i].Path] {
			entries[i].MtimeSec = 0
			entries[i].MtimeNsec = 0
		}
	}

	return entries
}

// TestOverlayOracleExemptDirs verifies that overlayOracle exempts only
// directories materialized implicitly during upper-layer unpack, while
// untouched and explicitly re-headered directories keep their exact mtimes.
func TestOverlayOracleExemptDirs(t *testing.T) {
	t.Parallel()
	env.MustHaveRoot(t)

	l0 := tarLayer(t, tarDir("d/", 0o755), tarDir("d/sub/", 0o755), tarDir("untouched/", 0o755))
	l1 := tarLayer(t, tarDir("d/sub/", 0o700).withMtime(time.Unix(1700000100, 0)))

	mnt, exempt, err := overlayOracle(t, t.TempDir(), [][]byte{l0, l1})
	require.NoError(t, err)

	assert.True(t, exempt[fstest.Bytes("d")], "implicit parent created in upper layer gets unpack mtime")
	assert.False(t, exempt[fstest.Bytes("d/sub")], "explicitly re-headered child dir mtime must stay verified")
	assert.False(t, exempt[fstest.Bytes("untouched")], "untouched lower dir mtime must stay verified")
	assert.Equal(t, int64(1700000000), lstat(t, filepath.Join(mnt, "untouched")).Mtim.Sec)
	assert.Equal(t, int64(1700000100), lstat(t, filepath.Join(mnt, "d/sub")).Mtim.Sec)
}
