package nydusify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

func TestPackStagingLayoutLocalCache(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)

	reg := registry.Start(t)
	dir := env.WorkDir(t)
	cache, emptyBlobs := filepath.Join(dir, "cache"), filepath.Join(dir, "empty-backend")
	require.NoError(t, os.Mkdir(cache, 0o700))
	require.NoError(t, os.Mkdir(emptyBlobs, 0o700))

	var parent, parentBoot string
	blobIDs := map[string]bool{}
	for generation := 0; generation < 3; generation++ {
		stagingLayout := filepath.Join(dir, fmt.Sprintf("layout-%d", generation))
		args := []string{"--staging-layout", "--output-dir", stagingLayout}
		if parentBoot != "" {
			args = append(args, "--bootstrap", parentBoot, "--blob-dir", emptyBlobs)
		}
		env.Run(t, env.Writer(t), args...)

		target := reg.Ref("staging-layout", fmt.Sprintf("v%d", generation))
		packArgs := []string{"pack", "--staging-dir", stagingLayout, "--target", target, "--prune-blobs", "--work-dir", filepath.Join(stagingLayout, ".nydusify")}
		if parent != "" {
			packArgs = append(packArgs, "--parent-image", parent)
		}
		if generation == 2 {
			packArgs = append(packArgs, "--compact-max-blobs", "1", "--cache-dir", cache)
		}
		nydusify(t, packArgs...)

		data, err := os.ReadFile(filepath.Join(stagingLayout, "image.manifest.json"))
		require.NoError(t, err)
		manifestDigest := digest.FromBytes(data)

		var publishedManifest ocispec.Manifest
		require.NoError(t, json.Unmarshal(data, &publishedManifest))
		require.Equal(t, 2, publishedManifest.SchemaVersion)

		var packedBlob *ocispec.Descriptor
		hasBootstrapLayer := false
		for i := range publishedManifest.Layers {
			layer := &publishedManifest.Layers[i]
			if layer.Annotations[nydusBootstrapAnnotation] == "true" {
				hasBootstrapLayer = true
				continue
			}
			if layer.Annotations[nydusBlobAnnotation] != "true" {
				continue
			}
			if _, statErr := os.Stat(filepath.Join(stagingLayout, layer.Digest.Encoded()+".blob.data")); statErr == nil {
				require.Nil(t, packedBlob)
				packedBlob = layer
			}
		}
		require.True(t, hasBootstrapLayer)
		require.NotNil(t, packedBlob)

		source, err := os.Stat(filepath.Join(stagingLayout, "staging.data"))
		require.NoError(t, err)
		decoded, err := os.Stat(filepath.Join(stagingLayout, packedBlob.Digest.Encoded()+".blob.data"))
		require.NoError(t, err)
		require.Equal(t, generation != 2, os.SameFile(source, decoded))

		blobIDs[packedBlob.Digest.String()] = true
		for _, suffix := range []string{".blob.data", ".blob.meta", ".group.map"} {
			name := packedBlob.Digest.Encoded() + suffix
			require.NoError(t, os.Link(filepath.Join(stagingLayout, name), filepath.Join(cache, name)))
		}
		require.NoFileExists(t, filepath.Join(stagingLayout, packedBlob.Digest.Encoded()))

		layoutDir := filepath.Join(stagingLayout, ".nydusify", "content")
		require.FileExists(t, filepath.Join(layoutDir, "oci-layout"))
		data, err = os.ReadFile(filepath.Join(layoutDir, "index.json"))
		require.NoError(t, err)
		var index ocispec.Index
		require.NoError(t, json.Unmarshal(data, &index))
		require.Len(t, index.Manifests, 1)
		require.Equal(t, manifestDigest, index.Manifests[0].Digest)
		require.NoFileExists(t, filepath.Join(layoutDir, "blobs", "sha256", packedBlob.Digest.Encoded()))

		// Pull the bootstrap only. The configured backend is the registry,
		// so a broken ready map cannot silently fall back to a local blob.
		remoteImage := ref(target).image(t)
		manifest, err := remoteImage.Manifest()
		require.NoError(t, err)
		wantLayers := 2
		if generation == 1 {
			wantLayers = 3
		}
		require.Len(t, manifest.Layers, wantLayers)

		entries := bootstrapEntries(t, remoteImage)
		bootstrap := filepath.Join(stagingLayout, "pulled.boot")
		require.NotEmpty(t, entries[bootstrapInLayer])
		require.NoError(t, os.WriteFile(bootstrap, entries[bootstrapInLayer], 0o600))

		img := fixture.Image{Bootstrap: bootstrap, BlobDir: emptyBlobs}
		m := mount.Mount(t, mount.FUSE{}, img, mount.Options{
			CacheDir: cache,
			Config: func(config *mount.Config) {
				config.Backend = mount.RegistryBackend(mount.RegistryConfig{Addr: reg.URL, Repository: "staging-layout"})
			},
		})
		changed := "child changed\n"
		if generation == 0 {
			changed = "staging changed\n"
		}
		for name, want := range map[string]string{
			"changed":   changed,
			"created":   "child created\n",
			"unchanged": "staging unchanged\n",
		} {
			got, err := os.ReadFile(filepath.Join(m.Root, name))
			require.NoError(t, err)
			require.Equal(t, want, string(got))
		}
		require.Zero(t, m.API.Metrics(t).Sum("nydus_backend_read_total"))
		m.Unmount()

		require.Zero(t, reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && r.Path == "/v2/staging-layout/blobs/"+packedBlob.Digest.String()
		}))

		parent, parentBoot = target, filepath.Join(stagingLayout, "image.boot")
	}

	require.Zero(t, reg.Faults.Count(func(r registry.Request) bool {
		digestStr, ok := strings.CutPrefix(r.Path, "/v2/staging-layout/blobs/")
		return r.Method == http.MethodGet && ok && blobIDs[digestStr]
	}))
}
