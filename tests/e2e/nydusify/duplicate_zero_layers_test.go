package nydusify

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// TestConvertDuplicateAndZeroDataLayersPipeline verifies the full OCI pipeline
// (OCI manifest -> nydusify convert -> manifest/config/bootstrap tar assertions
// -> nydusify check -> FUSE & Kernel EROFS mount) for an image stacking
// [A, EmptyTar, MetaOnlyZeroData, B, A] plus a history.empty_layer entry.
func TestConvertDuplicateAndZeroDataLayersPipeline(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	reg := registry.Start(t)

	mtime := time.Unix(1700000000, 0)
	writeLayerFile := func(name string, entries func(tw *tar.Writer)) string {
		p := filepath.Join(t.TempDir(), name)
		f, err := os.Create(p)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if entries != nil {
			tw := tar.NewWriter(f)
			entries(tw)
			if !assert.NoError(t, tw.Close()) {
				t.FailNow()
			}
		} else {
			// True empty tar archive (two 512-byte zero blocks).
			if _, err := f.Write(make([]byte, 1024)); !assert.NoError(t, err) {
				t.FailNow()
			}
		}
		if !assert.NoError(t, f.Close()) {
			t.FailNow()
		}
		return p
	}
	addReg := func(tw *tar.Writer, path, body string) {
		hdr := &tar.Header{
			Name:     path,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
			ModTime:  mtime,
			Format:   tar.FormatPAX,
		}
		if !assert.NoError(t, tw.WriteHeader(hdr)) {
			t.FailNow()
		}
		if body != "" {
			if _, err := tw.Write([]byte(body)); !assert.NoError(t, err) {
				t.FailNow()
			}
		}
	}
	addDir := func(tw *tar.Writer, path string, mode int64, xattrs map[string]string) {
		hdr := &tar.Header{
			Name:     path,
			Typeflag: tar.TypeDir,
			Mode:     mode,
			ModTime:  mtime,
			Format:   tar.FormatPAX,
		}
		if len(xattrs) > 0 {
			hdr.PAXRecords = make(map[string]string, len(xattrs))
			for k, v := range xattrs {
				hdr.PAXRecords["SCHILY.xattr."+k] = v
			}
		}
		if !assert.NoError(t, tw.WriteHeader(hdr)) {
			t.FailNow()
		}
	}

	tarA := writeLayerFile("layer-a.tar", func(tw *tar.Writer) {
		addDir(tw, "dir/", 0o750, map[string]string{"user.tag": "A"})
		addReg(tw, "dir/override", "from-A")
		addReg(tw, "dir/reborn", "alive-A")
		addReg(tw, "onlyA", "A-only")
	})
	tarEmpty := writeLayerFile("layer-empty.tar", nil)
	tarMetaOnly := writeLayerFile("layer-meta.tar", func(tw *tar.Writer) {
		addDir(tw, "meta_dir/", 0o755, nil)
		addReg(tw, ".wh.nonexistent", "")
	})
	tarB := writeLayerFile("layer-b.tar", func(tw *tar.Writer) {
		addDir(tw, "dir/", 0o755, map[string]string{"user.tag": "B"})
		addReg(tw, "dir/override", "from-B")
		addReg(tw, "dir/.wh.reborn", "")
		addReg(tw, "onlyB", "B-only")
	})

	layerFrom := func(p string) v1.Layer {
		l, err := tarball.LayerFromFile(p)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		return l
	}
	layerA := layerFrom(tarA)
	layerEmpty := layerFrom(tarEmpty)
	layerMetaOnly := layerFrom(tarMetaOnly)
	layerB := layerFrom(tarB)

	srcImg := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	srcImg = mutate.ConfigMediaType(srcImg, types.OCIConfigJSON)
	var err error
	srcImg, err = mutate.Append(srcImg,
		mutate.Addendum{Layer: layerA, History: v1.History{CreatedBy: "layer A (first)"}},
		mutate.Addendum{Layer: layerEmpty, History: v1.History{CreatedBy: "empty tar layer"}},
		mutate.Addendum{Layer: layerMetaOnly, History: v1.History{CreatedBy: "meta-only zero-data layer"}},
		mutate.Addendum{Layer: layerB, History: v1.History{CreatedBy: "layer B"}},
		mutate.Addendum{Layer: layerA, History: v1.History{CreatedBy: "layer A (replayed)"}},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	cfg, err := srcImg.ConfigFile()
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture = "linux", "amd64"
	cfg.History = append(cfg.History, v1.History{CreatedBy: "ENV FOO=bar", EmptyLayer: true})
	srcImg, err = mutate.ConfigFile(srcImg, cfg)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	srcRef := reg.Ref("dup-zero-pipeline", "oci")
	if !assert.NoError(t, remote.Write(ref(srcRef).parse(t), srcImg)) {
		t.FailNow()
	}

	verifyMounted := func(t *testing.T, root string) {
		t.Helper()
		checkFile := func(rel, want string) {
			data, rerr := os.ReadFile(filepath.Join(root, rel))
			if assert.NoError(t, rerr, rel) {
				assert.Equal(t, want, string(data), rel)
			}
		}
		checkFile("dir/override", "from-A")
		checkFile("dir/reborn", "alive-A")
		checkFile("onlyA", "A-only")
		checkFile("onlyB", "B-only")

		fi, serr := os.Lstat(filepath.Join(root, "meta_dir"))
		if assert.NoError(t, serr) {
			assert.True(t, fi.IsDir())
		}
		var dirSt unix.Stat_t
		if assert.NoError(t, unix.Lstat(filepath.Join(root, "dir"), &dirSt)) {
			assert.Equal(t, uint32(0o750), dirSt.Mode&0o7777)
		}
		assert.Equal(t, []byte("A"), fstest.Xattr(t, filepath.Join(root, "dir"), "user.tag"))

		for _, hidden := range []string{".wh.nonexistent", "dir/.wh.reborn"} {
			_, herr := os.Lstat(filepath.Join(root, hidden))
			assert.True(t, os.IsNotExist(herr), "whiteout %s must not be exposed", hidden)
		}
	}

	for _, tc := range []struct {
		compressor      string
		wantDeviceSlots int
		wantSidecars    int
		checkEROFS      bool
	}{
		// Native z_erofs: manifest preserves all 5 logical layers + bootstrap,
		// while the EROFS device table omits empty/meta-only zero-data layers
		// and deduplicates replayed A -> 2 device slots [A, B].
		{compressor: "erofs-lz4", wantDeviceSlots: 2, wantSidecars: 0, checkEROFS: true},
		// Chunked zstd: manifest preserves all 5 logical layers + bootstrap,
		// while the bootstrap tar deduplicates sidecars and the EROFS device
		// table deduplicates replayed A -> 4 unique device slots & 4 sidecars.
		{compressor: "zstd", wantDeviceSlots: 4, wantSidecars: 4, checkEROFS: false},
	} {
		t.Run(tc.compressor, func(t *testing.T) {
			t.Parallel()
			target := reg.Ref("dup-zero-pipeline", tc.compressor)
			nydusify(t, "convert", "--source", srcRef, "--target", target, "--compressor", tc.compressor)
			nydusify(t, "check", "--source", srcRef, "--target", target)

			remoteImg := ref(target).image(t)
			manifest, merr := remoteImg.Manifest()
			if !assert.NoError(t, merr) {
				t.FailNow()
			}
			// OCI manifest preserves all 5 logical layers [A, Empty, MetaOnly, B, A] + 1 bootstrap.
			const wantLogicalLayers = 5
			if !assert.Len(t, manifest.Layers, wantLogicalLayers+1) {
				t.FailNow()
			}
			for _, desc := range manifest.Layers[:wantLogicalLayers] {
				assert.Equal(t, nydusBlobMediaType, string(desc.MediaType))
				assert.Contains(t, desc.Annotations, nydusBlobAnnotation)
			}
			assert.Equal(t, manifest.Layers[0].Digest, manifest.Layers[4].Digest,
				"replayed layer A must reuse the exact same blob digest in manifest")
			assert.NotEqual(t, manifest.Layers[0].Digest, manifest.Layers[3].Digest)
			assert.Contains(t, manifest.Layers[wantLogicalLayers].Annotations, nydusBootstrapAnnotation)

			layers, lerr := remoteImg.Layers()
			if !assert.NoError(t, lerr) {
				t.FailNow()
			}
			targetCfg, cerr := remoteImg.ConfigFile()
			if !assert.NoError(t, cerr) {
				t.FailNow()
			}
			if assert.Len(t, targetCfg.RootFS.DiffIDs, len(manifest.Layers)) {
				// Independently hash every Nydus data blob's raw bytes from the
				// registry: Nydus blobs are uncompressed at the OCI layer level,
				// so their SHA-256 must match manifest digest, uncompressed
				// annotation, and RootFS.DiffIDs[i].
				for i := range wantLogicalLayers {
					brc, berr := layers[i].Compressed()
					if !assert.NoError(t, berr, "open data blob %d", i) {
						t.FailNow()
					}
					h := sha256.New()
					_, cerr := io.Copy(h, brc)
					assert.NoError(t, brc.Close())
					if !assert.NoError(t, cerr, "hash data blob %d", i) {
						t.FailNow()
					}
					computed := v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(h.Sum(nil))}
					assert.Equal(t, manifest.Layers[i].Digest, computed,
						"data layer %d raw SHA-256 must match manifest digest", i)
					assert.Equal(t, computed.String(), manifest.Layers[i].Annotations["containerd.io/uncompressed"],
						"data layer %d uncompressed annotation must match raw SHA-256", i)
					assert.Equal(t, computed, targetCfg.RootFS.DiffIDs[i],
						"RootFS DiffID[%d] must match independently hashed data blob %d", i, i)
				}
				assert.Equal(t, targetCfg.RootFS.DiffIDs[0], targetCfg.RootFS.DiffIDs[4],
					"RootFS DiffIDs must preserve logical layer order including replayed A")
			}
			hasEmptyLayerHistory := false
			for _, h := range targetCfg.History {
				if h.EmptyLayer && h.CreatedBy == "ENV FOO=bar" {
					hasEmptyLayerHistory = true
				}
			}
			assert.True(t, hasEmptyLayerHistory, "history.empty_layer entry must be preserved")

			// Stream raw bootstrap tar, independently recompute its uncompressed
			// tar SHA-256 DiffID, and verify ZERO duplicate entry paths
			// (including deduplicated .blob.meta sidecars for chunked layouts).
			rc, rerr := layers[len(layers)-1].Compressed()
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, rc.Close()) }()
			gz, gerr := gzip.NewReader(rc)
			if !assert.NoError(t, gerr) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, gz.Close()) }()
			bootHash := sha256.New()
			bootStream := io.TeeReader(gz, bootHash)
			tr := tar.NewReader(bootStream)
			seenTarNames := map[string]bool{}
			sidecarCount := 0
			for {
				h, herr := tr.Next()
				if herr == io.EOF {
					break
				}
				if !assert.NoError(t, herr) {
					t.FailNow()
				}
				assert.False(t, seenTarNames[h.Name], "duplicate entry %q in bootstrap tar", h.Name)
				seenTarNames[h.Name] = true
				if strings.HasSuffix(h.Name, ".blob.meta") {
					sidecarCount++
				}
				_, _ = io.Copy(io.Discard, tr)
			}
			// Drain trailing tar EOF padding so bootHash covers every uncompressed byte.
			if !assert.NoError(t, func() error {
				_, derr := io.Copy(io.Discard, bootStream)
				return derr
			}()) {
				t.FailNow()
			}
			bootDiffID := v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(bootHash.Sum(nil))}
			assert.Equal(t, bootDiffID.String(), manifest.Layers[wantLogicalLayers].Annotations["containerd.io/uncompressed"],
				"bootstrap uncompressed annotation must match recomputed uncompressed tar SHA-256")
			assert.Equal(t, bootDiffID, targetCfg.RootFS.DiffIDs[wantLogicalLayers],
				"RootFS bootstrap DiffID must match independently recomputed uncompressed tar SHA-256")
			assert.True(t, seenTarNames[bootstrapInLayer], "bootstrap tar must contain %s", bootstrapInLayer)
			assert.Equal(t, tc.wantSidecars, sidecarCount)

			// Pull and assert actual EROFS device table tags & order.
			img := ref(target).pull(t, nil)
			tags, terr := erofs.DeviceTags(img.Bootstrap)
			if !assert.NoError(t, terr) {
				t.FailNow()
			}
			if tc.compressor == "erofs-lz4" {
				assert.Equal(t, []string{
					manifest.Layers[0].Digest.Hex,
					manifest.Layers[3].Digest.Hex,
				}, tags, "native z_erofs device table must contain only [A, B]")
			} else {
				assert.Equal(t, []string{
					manifest.Layers[0].Digest.Hex,
					manifest.Layers[1].Digest.Hex,
					manifest.Layers[2].Digest.Hex,
					manifest.Layers[3].Digest.Hex,
				}, tags, "chunked device table must deduplicate replayed A")
			}
			assert.Len(t, tags, tc.wantDeviceSlots)

			m := mount.Mount(t, mount.FUSE{}, img, mount.Options{})
			verifyMounted(t, m.Root)
			m.Unmount()

			if tc.checkEROFS {
				t.Run("KernelEROFS", func(t *testing.T) {
					mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
					devices := make([]string, len(tags))
					for i, tag := range tags {
						devices[i] = filepath.Join(img.BlobDir, tag)
					}
					mnt := filepath.Join(env.WorkDir(t), "erofs-mnt")
					mount.EROFS(t, mnt, img.Bootstrap, devices)
					verifyMounted(t, mnt)
				})
			}
		})
	}
}
