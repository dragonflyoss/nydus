package nydusify

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

var duplicateLayerMtime = time.Unix(1700000000, 0)

func buildTarLayer(t *testing.T, name string, write func(tw *tar.Writer)) v1.Layer {
	t.Helper()
	require := require.New(t)
	p := filepath.Join(t.TempDir(), name)
	f, err := os.Create(p)
	require.NoError(err)
	defer func() { _ = f.Close() }()

	if write != nil {
		tw := tar.NewWriter(f)
		write(tw)
		require.NoError(tw.Close())
	} else {
		_, err = f.Write(make([]byte, 2*512))
		require.NoError(err)
	}
	require.NoError(f.Close())

	layer, err := tarball.LayerFromFile(p)
	require.NoError(err)

	return layer
}

func writeTarReg(t *testing.T, tw *tar.Writer, path, body string) {
	t.Helper()
	require := require.New(t)
	require.NoError(tw.WriteHeader(&tar.Header{
		Name:     path,
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(body)),
		ModTime:  duplicateLayerMtime,
		Format:   tar.FormatPAX,
	}))
	if body != "" {
		_, err := tw.Write([]byte(body))
		require.NoError(err)
	}
}

func writeTarDir(t *testing.T, tw *tar.Writer, path string, mode int64, xattrs map[string]string) {
	t.Helper()
	hdr := &tar.Header{
		Name:     path,
		Typeflag: tar.TypeDir,
		Mode:     mode,
		ModTime:  duplicateLayerMtime,
		Format:   tar.FormatPAX,
	}
	if len(xattrs) > 0 {
		hdr.PAXRecords = make(map[string]string, len(xattrs))
		for k, v := range xattrs {
			hdr.PAXRecords["SCHILY.xattr."+k] = v
		}
	}
	require.NoError(t, tw.WriteHeader(hdr))
}

func verifyDuplicateZeroLayerMount(t *testing.T, root string) {
	t.Helper()
	assert := assert.New(t)

	for rel, want := range map[string]string{
		"dir/override": "from-A",
		"dir/reborn":   "alive-A",
		"onlyA":        "A-only",
		"onlyB":        "B-only",
	} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if assert.NoError(err, rel) {
			assert.Equal(want, string(data), rel)
		}
	}

	fi, err := os.Lstat(filepath.Join(root, "meta_dir"))
	if assert.NoError(err) {
		assert.True(fi.IsDir())
	}

	var dirSt unix.Stat_t
	if assert.NoError(unix.Lstat(filepath.Join(root, "dir"), &dirSt)) {
		assert.Equal(uint32(0o750), dirSt.Mode&0o7777)
	}
	assert.Equal([]byte("A"), fstest.Xattr(t, filepath.Join(root, "dir"), "user.tag"))

	for _, hidden := range []string{".wh.nonexistent", "dir/.wh.reborn"} {
		_, err := os.Lstat(filepath.Join(root, hidden))
		assert.ErrorIs(err, os.ErrNotExist, "whiteout %s must not be exposed", hidden)
	}
}

// TestConvertDuplicateAndZeroDataLayersPipeline verifies the full OCI pipeline
// (convert -> manifest/config/bootstrap tar assertions -> check -> FUSE & Kernel
// EROFS mount) for an image stacking [A, EmptyTar, MetaOnlyZeroData, B, A] plus
// a history.empty_layer entry.
func TestConvertDuplicateAndZeroDataLayersPipeline(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	reg := registry.Start(t)

	layerA := buildTarLayer(t, "layer-a.tar", func(tw *tar.Writer) {
		writeTarDir(t, tw, "dir/", 0o750, map[string]string{"user.tag": "A"})
		writeTarReg(t, tw, "dir/override", "from-A")
		writeTarReg(t, tw, "dir/reborn", "alive-A")
		writeTarReg(t, tw, "onlyA", "A-only")
	})
	layerEmpty := buildTarLayer(t, "layer-empty.tar", nil)
	layerMetaOnly := buildTarLayer(t, "layer-meta.tar", func(tw *tar.Writer) {
		writeTarDir(t, tw, "meta_dir/", 0o755, nil)
		writeTarReg(t, tw, ".wh.nonexistent", "")
	})
	layerB := buildTarLayer(t, "layer-b.tar", func(tw *tar.Writer) {
		writeTarDir(t, tw, "dir/", 0o755, map[string]string{"user.tag": "B"})
		writeTarReg(t, tw, "dir/override", "from-B")
		writeTarReg(t, tw, "dir/.wh.reborn", "")
		writeTarReg(t, tw, "onlyB", "B-only")
	})

	srcImg := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	srcImg = mutate.ConfigMediaType(srcImg, types.OCIConfigJSON)
	srcImg, err := mutate.Append(srcImg,
		mutate.Addendum{Layer: layerA, History: v1.History{CreatedBy: "layer A (first)"}},
		mutate.Addendum{Layer: layerEmpty, History: v1.History{CreatedBy: "empty tar layer"}},
		mutate.Addendum{Layer: layerMetaOnly, History: v1.History{CreatedBy: "meta-only zero-data layer"}},
		mutate.Addendum{Layer: layerB, History: v1.History{CreatedBy: "layer B"}},
		mutate.Addendum{Layer: layerA, History: v1.History{CreatedBy: "layer A (replayed)"}},
	)
	require.NoError(t, err)

	cfg, err := srcImg.ConfigFile()
	require.NoError(t, err)
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture = "linux", "amd64"
	cfg.History = append(cfg.History, v1.History{CreatedBy: "ENV FOO=bar", EmptyLayer: true})
	srcImg, err = mutate.ConfigFile(srcImg, cfg)
	require.NoError(t, err)

	srcRef := reg.Ref("dup-zero-pipeline", "oci")
	require.NoError(t, remote.Write(ref(srcRef).parse(t), srcImg))

	tests := []struct {
		compressor    string
		wantDeviceIdx []int
		wantSidecars  int
		checkEROFS    bool
	}{
		{compressor: "erofs-lz4", wantDeviceIdx: []int{0, 3}, wantSidecars: 0, checkEROFS: true},
		{compressor: "zstd", wantDeviceIdx: []int{0, 1, 2, 3}, wantSidecars: 4, checkEROFS: false},
	}

	for _, tc := range tests {
		t.Run(tc.compressor, func(t *testing.T) {
			t.Parallel()
			assert := assert.New(t)
			require := require.New(t)

			target := reg.Ref("dup-zero-pipeline", tc.compressor)
			nydusify(t, "convert", "--source", srcRef, "--target", target, "--compressor", tc.compressor)
			nydusify(t, "check", "--source", srcRef, "--target", target)

			remoteImg := ref(target).image(t)
			manifest, err := remoteImg.Manifest()
			require.NoError(err)

			const wantLogicalLayers = 5
			require.Len(manifest.Layers, wantLogicalLayers+1)
			for _, desc := range manifest.Layers[:wantLogicalLayers] {
				assert.Equal(registry.MediaTypeNydusBlob, string(desc.MediaType))
				assert.Contains(desc.Annotations, registry.LayerAnnotationNydusBlob)
			}
			assert.Equal(manifest.Layers[0].Digest, manifest.Layers[4].Digest)
			assert.NotEqual(manifest.Layers[0].Digest, manifest.Layers[3].Digest)
			assert.Contains(manifest.Layers[wantLogicalLayers].Annotations, registry.LayerAnnotationNydusBootstrap)

			layers, err := remoteImg.Layers()
			require.NoError(err)
			targetCfg, err := remoteImg.ConfigFile()
			require.NoError(err)
			if assert.Len(targetCfg.RootFS.DiffIDs, len(manifest.Layers)) {
				for i := range wantLogicalLayers {
					rc, err := layers[i].Compressed()
					require.NoError(err)
					h := sha256.New()
					_, copyErr := io.Copy(h, rc)
					assert.NoError(rc.Close())
					require.NoError(copyErr)

					computed := v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(h.Sum(nil))}
					assert.Equal(manifest.Layers[i].Digest, computed)
					assert.Equal(computed.String(), manifest.Layers[i].Annotations["containerd.io/uncompressed"])
					assert.Equal(computed, targetCfg.RootFS.DiffIDs[i])
				}
				assert.Equal(targetCfg.RootFS.DiffIDs[0], targetCfg.RootFS.DiffIDs[4])
			}
			assert.True(slices.ContainsFunc(targetCfg.History, func(h v1.History) bool {
				return h.EmptyLayer && h.CreatedBy == "ENV FOO=bar"
			}))

			entries, bootDiffID := inspectBootstrapTar(t, remoteImg)
			assert.Equal(bootDiffID.String(), manifest.Layers[wantLogicalLayers].Annotations["containerd.io/uncompressed"])
			assert.Equal(bootDiffID, targetCfg.RootFS.DiffIDs[wantLogicalLayers])
			assert.Contains(entries, registry.BootstrapFileNameInLayer)

			sidecarCount := 0
			for name := range entries {
				if strings.HasSuffix(name, ".blob.meta") {
					sidecarCount++
				}
			}
			assert.Equal(tc.wantSidecars, sidecarCount)

			img := ref(target).pull(t, nil)
			img.Layout = fixture.MustLayout(t, tc.compressor)
			tags, err := erofs.DeviceTags(img.Bootstrap)
			require.NoError(err)

			wantTags := make([]string, len(tc.wantDeviceIdx))
			for i, idx := range tc.wantDeviceIdx {
				wantTags[i] = manifest.Layers[idx].Digest.Hex
			}
			assert.Equal(wantTags, tags)

			m := mount.Mount(t, mount.FUSE{}, img, mount.Options{})
			verifyDuplicateZeroLayerMount(t, m.Root)
			m.Unmount()

			if tc.checkEROFS {
				t.Run("KernelEROFS", func(t *testing.T) {
					km := mount.Mount(t, mount.Kernel{}, img, mount.Options{})
					verifyDuplicateZeroLayerMount(t, km.Root)
					km.Unmount()
				})
			}
		})
	}
}
