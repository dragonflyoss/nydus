package registry

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
)

const (
	// MediaTypeNydusBlob is the OCI media type of a nydus data blob layer.
	MediaTypeNydusBlob = "application/vnd.oci.image.layer.nydus.blob.v1"

	// LayerAnnotationNydusBlob marks a manifest layer as a nydus data blob.
	LayerAnnotationNydusBlob = "containerd.io/snapshot/nydus-blob"

	// LayerAnnotationNydusBlobOptimized marks a manifest layer as an optimized nydus blob.
	LayerAnnotationNydusBlobOptimized = "containerd.io/snapshot/nydus-blob-optimized"

	// LayerAnnotationNydusBootstrap marks a manifest layer as a nydus bootstrap.
	LayerAnnotationNydusBootstrap = "containerd.io/snapshot/nydus-bootstrap"

	// BootstrapFileNameInLayer is the tar path of the bootstrap file inside the bootstrap layer.
	BootstrapFileNameInLayer = "image/image.boot"
)

// Pull fetches the nydus image at ref over plain HTTP into dir, unpacking
// image/image.boot and each data blob, and returns the local image layout
// alongside its OCI config.
func Pull(ref, dir string) (img fixture.Image, cfg v1.Config, err error) {
	parsed, err := name.ParseReference(ref, name.Insecure)
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("parse reference %q: %w", ref, err)
	}

	remoteImg, err := remote.Image(parsed)
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("fetch image %q: %w", ref, err)
	}

	cfgFile, err := remoteImg.ConfigFile()
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("read config of %q: %w", ref, err)
	}

	manifest, err := remoteImg.Manifest()
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("read manifest of %q: %w", ref, err)
	}

	if len(manifest.Layers) < 2 {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("image %q has %d layers, want at least 2", ref, len(manifest.Layers))
	}

	dataLayers := manifest.Layers[:len(manifest.Layers)-1]
	img = fixture.Image{
		Name:      ref,
		Bootstrap: filepath.Join(dir, "image.boot"),
		BlobDir:   filepath.Join(dir, "blobs"),
		Blobs:     make([]string, 0, len(dataLayers)),
	}
	if err := os.MkdirAll(img.BlobDir, 0o755); err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("create blob dir: %w", err)
	}

	// Unpack data blobs from all layers before the trailing bootstrap layer.
	layers := 0
	for _, desc := range dataLayers {
		if string(desc.MediaType) != MediaTypeNydusBlob {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("layer %s has media type %q, want %q", desc.Digest, desc.MediaType, MediaTypeNydusBlob)
		}

		if _, ok := desc.Annotations[LayerAnnotationNydusBlob]; !ok {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("layer %s missing annotation %q", desc.Digest, LayerAnnotationNydusBlob)
		}

		if _, ok := desc.Annotations[LayerAnnotationNydusBlobOptimized]; !ok {
			layers++
		}

		layer, err := remoteImg.LayerByDigest(desc.Digest)
		if err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("get layer %s: %w", desc.Digest, err)
		}

		rc, err := layer.Compressed()
		if err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("open blob %s: %w", desc.Digest, err)
		}

		blob := filepath.Join(img.BlobDir, desc.Digest.Hex)
		f, err := os.Create(blob)
		if err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("create blob %s: %w", desc.Digest, errors.Join(err, rc.Close()))
		}

		_, copyErr := io.Copy(f, rc)
		if err := errors.Join(copyErr, f.Close(), rc.Close()); err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("write blob %s: %w", desc.Digest, err)
		}

		img.Blobs = append(img.Blobs, blob)
	}

	// Unpack image/image.boot from the trailing bootstrap layer.
	bootstrapDesc := manifest.Layers[len(manifest.Layers)-1]
	if _, ok := bootstrapDesc.Annotations[LayerAnnotationNydusBootstrap]; !ok {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("bootstrap layer %s missing annotation %q", bootstrapDesc.Digest, LayerAnnotationNydusBootstrap)
	}

	bootstrapLayer, err := remoteImg.LayerByDigest(bootstrapDesc.Digest)
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("get bootstrap layer %s: %w", bootstrapDesc.Digest, err)
	}

	rc, err := bootstrapLayer.Uncompressed()
	if err != nil {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("open bootstrap layer %s: %w", bootstrapDesc.Digest, err)
	}
	defer func() {
		if closeErr := rc.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close bootstrap layer %s: %w", bootstrapDesc.Digest, closeErr)
		}
	}()

	tr := tar.NewReader(rc)
	seen := map[string]struct{}{}
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("read bootstrap tar: %w", err)
		}

		if _, dup := seen[hdr.Name]; dup {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("duplicate bootstrap tar entry %q", hdr.Name)
		}

		seen[hdr.Name] = struct{}{}
		if hdr.Name != BootstrapFileNameInLayer {
			continue
		}

		f, err := os.Create(img.Bootstrap)
		if err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("create bootstrap file: %w", err)
		}

		_, copyErr := io.Copy(f, tr)
		if err := errors.Join(copyErr, f.Close()); err != nil {
			return fixture.Image{}, v1.Config{}, fmt.Errorf("write bootstrap file: %w", err)
		}

		found = true
	}

	if !found {
		return fixture.Image{}, v1.Config{}, fmt.Errorf("bootstrap entry %q not found in layer %s", BootstrapFileNameInLayer, bootstrapDesc.Digest)
	}

	img.Merged = layers > 1

	return img, cfgFile.Config, nil
}
