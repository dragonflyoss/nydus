package registry

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
)

const (
	// nydusBlobMediaType is the OCI media type of a nydus data blob layer.
	nydusBlobMediaType = "application/vnd.oci.image.layer.nydus.blob.v1"

	// nydusBlobAnnotation marks a manifest layer as a nydus data blob.
	nydusBlobAnnotation = "containerd.io/snapshot/nydus-blob"

	// nydusOptimizedAnnotation marks a manifest layer as an optimized nydus blob.
	nydusOptimizedAnnotation = "containerd.io/snapshot/nydus-blob-optimized"

	// nydusBootstrapAnnotation marks a manifest layer as a nydus bootstrap.
	nydusBootstrapAnnotation = "containerd.io/snapshot/nydus-bootstrap"

	// bootstrapEntry is the tar path of the bootstrap file inside the bootstrap layer.
	bootstrapEntry = "image/image.boot"
)

// PullNydus pulls the nydus image at ref over plain HTTP into a fresh work
// directory, unpacking image/image.boot and each data blob, and returns the
// local image layout alongside its OCI config.
func PullNydus(t testing.TB, ref string) (fixture.Image, *v1.ConfigFile) {
	t.Helper()
	parsed, err := name.ParseReference(ref, name.Insecure)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	remoteImg, err := remote.Image(parsed)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	imgCfg, err := remoteImg.ConfigFile()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	manifest, err := remoteImg.Manifest()
	if !assert.NoError(t, err) || !assert.GreaterOrEqual(t, len(manifest.Layers), 2) {
		t.FailNow()
	}

	dir := env.WorkDir(t)
	img := fixture.Image{
		Name:      ref,
		Bootstrap: filepath.Join(dir, "image.boot"),
		BlobDir:   filepath.Join(dir, "blobs"),
	}
	if !assert.NoError(t, os.MkdirAll(img.BlobDir, 0o755)) {
		t.FailNow()
	}

	last := len(manifest.Layers) - 1
	layers := 0
	for i, desc := range manifest.Layers {
		layer, err := remoteImg.LayerByDigest(desc.Digest)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		if i == last {
			assert.Contains(t, desc.Annotations, nydusBootstrapAnnotation)
			extractBootstrap(t, layer, img.Bootstrap)
			continue
		}

		if !assert.Equal(t, nydusBlobMediaType, string(desc.MediaType)) || !assert.Contains(t, desc.Annotations, nydusBlobAnnotation) {
			t.FailNow()
		}

		if _, ok := desc.Annotations[nydusOptimizedAnnotation]; !ok {
			layers++
		}

		blob := filepath.Join(img.BlobDir, desc.Digest.Hex)
		rc, err := layer.Compressed()
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		func() {
			defer func() { _ = rc.Close() }()
			copyToFile(t, blob, rc)
		}()
		img.Blobs = append(img.Blobs, blob)
	}

	if !assert.NotEmpty(t, img.Blobs) {
		t.FailNow()
	}

	img.Merged = layers > 1

	return img, imgCfg
}

// extractBootstrap unpacks image/image.boot from the bootstrap layer tar into dst.
func extractBootstrap(t testing.TB, layer v1.Layer, dst string) {
	t.Helper()
	rc, err := layer.Uncompressed()
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = rc.Close() }()

	tr := tar.NewReader(rc)
	seen := map[string]struct{}{}
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if !assert.NoError(t, err) {
			t.FailNow()
		}

		_, dup := seen[hdr.Name]
		assert.False(t, dup)
		seen[hdr.Name] = struct{}{}
		if hdr.Name == bootstrapEntry {
			copyToFile(t, dst, tr)
			found = true
		}
	}

	if !assert.True(t, found) {
		t.FailNow()
	}
}

// copyToFile writes all bytes from r into a new file at dst.
func copyToFile(t testing.TB, dst string, r io.Reader) {
	t.Helper()
	f, err := os.Create(dst)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if !assert.NoError(t, copyErr) || !assert.NoError(t, closeErr) {
		t.FailNow()
	}
}
