package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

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
		filter := func(hdr *tar.Header) (bool, error) {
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
		}
		opts := []archive.ApplyOpt{
			archive.WithFilter(filter),
		}
		// Match containerd's core/diff/apply/apply_linux.go split: layer 0
		// mounts as a plain bind mount (no OverlayConvertWhiteout), while
		// layers with parents mount as overlayfs with OverlayConvertWhiteout
		// and WithParents.
		if len(uppers) > 0 {
			parents := make([]string, 0, len(uppers))
			for j := len(uppers) - 1; j >= 0; j-- {
				parents = append(parents, uppers[j])
			}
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
		lowers := make([]string, 0, len(uppers))
		for j := len(uppers) - 1; j >= 0; j-- {
			lowers = append(lowers, uppers[j])
		}
		err = unix.Mount("overlay", mnt, "overlay", unix.MS_RDONLY, "lowerdir="+strings.Join(lowers, ":"))
	}
	if err != nil {
		return "", nil, fmt.Errorf("mount overlay oracle: %w", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mnt, unix.MNT_DETACH) })
	return mnt, exempt, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// buildLayerBlobs builds every tar layer with layout into its own directory
// and collects the resulting blobs (and `.blob.meta` sidecars) into one store.
func buildLayerBlobs(t *testing.T, work string, layout fixture.Layout, layers [][]byte) (string, []string) {
	t.Helper()
	blobDir := filepath.Join(work, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}
	blobs := make([]string, 0, len(layers))
	for i, layer := range layers {
		layerDir := filepath.Join(work, fmt.Sprintf("l%d-blobs", i))
		blob, _ := fixture.BuildTar(t, layerDir, filepath.Join(work, fmt.Sprintf("l%d.boot", i)), bytes.NewReader(layer), layout)
		dst := filepath.Join(blobDir, filepath.Base(blob))
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if !assert.NoError(t, os.Link(blob, dst)) {
				t.FailNow()
			}
			if fileExists(blob + ".blob.meta") {
				if !assert.NoError(t, os.Link(blob+".blob.meta", dst+".blob.meta")) {
					t.FailNow()
				}
			}
		}
		blobs = append(blobs, dst)
	}
	return blobDir, blobs
}

// buildMergedImage builds every layer with layout into its own directory,
// collects the blobs into one store and merges them in order.
func buildMergedImage(t *testing.T, work string, layout fixture.Layout, layers [][]byte) fixture.Image {
	t.Helper()
	blobDir, blobs := buildLayerBlobs(t, work, layout, layers)
	merged := filepath.Join(work, "merged.boot")
	env.Run(t, env.Nydus(t), append([]string{"merge", "--bootstrap", merged}, blobs...)...)
	return fixture.Image{Layout: layout, Bootstrap: merged, BlobDir: blobDir, Blobs: blobs, Merged: true}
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

	l0, err := writeGoTar(
		tarEntry{hdr: tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)}},
		tarEntry{hdr: tar.Header{Name: "d/sub/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)}},
		tarEntry{hdr: tar.Header{Name: "untouched/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)}},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	l1, err := writeGoTar(
		tarEntry{hdr: tar.Header{Name: "d/sub/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: time.Unix(1700000100, 0)}},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	mnt, exempt, err := overlayOracle(t, t.TempDir(), [][]byte{l0, l1})
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	assert.True(t, exempt[fstest.Bytes("d")], "implicit parent created in upper layer gets unpack mtime")
	assert.False(t, exempt[fstest.Bytes("d/sub")], "explicitly re-headered child dir mtime must stay verified")
	assert.False(t, exempt[fstest.Bytes("untouched")], "untouched lower dir mtime must stay verified")

	var st unix.Stat_t
	if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "untouched"), &st)) {
		assert.Equal(t, int64(1700000000), st.Mtim.Sec)
	}
	if assert.NoError(t, unix.Lstat(filepath.Join(mnt, "d/sub"), &st)) {
		assert.Equal(t, int64(1700000100), st.Mtim.Sec)
	}
}
