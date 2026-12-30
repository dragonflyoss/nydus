// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dragonflyoss/nydus/nydusify/internal/pipeline"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestWriteCacheFilePreservesOutputOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	path := mockFile(t, filepath.Join(dir, "image.json"), "original")
	failure := errors.New("write failed")
	err := writeCacheFile(path, func(file *os.File) error { _, _ = file.WriteString("partial"); return failure })
	data, readErr := os.ReadFile(path)
	if !errors.Is(err, failure) || readErr != nil || string(data) != "original" {
		t.Fatal("output changed", err, readErr)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatal("temporary output leaked")
	}
}

func TestCompleteCachePublication(t *testing.T) {
	for _, mode := range []string{"unchanged", "pruned", "explicit output", "output in OCI layout", "checkpoint failure", "layout failure"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			local := mockFile(t, filepath.Join(dir, "image.boot"), "original")
			contentDir := filepath.Join(dir, "content")
			if err := os.Mkdir(contentDir, 0700); err != nil {
				t.Fatal(err)
			}
			bootstrap, output, expected := local, "", "original"
			if mode == "pruned" {
				bootstrap = mockFile(t, filepath.Join(dir, "repacked.boot"), "pruned")
				expected = "pruned"
			}
			if mode == "explicit output" {
				output = filepath.Join(dir, "export.boot")
			}
			if mode == "output in OCI layout" {
				output = filepath.Join(contentDir, "export.boot")
			}
			if mode == "checkpoint failure" {
				output = filepath.Join(dir, "absent", "export.boot")
			}
			if mode == "layout failure" {
				contentDir = filepath.Join(dir, "absent")
			}
			image := ocispec.Descriptor{Digest: digest.FromString("published"), Size: 8, MediaType: ocispec.MediaTypeImageManifest}
			blob := pipeline.UploadedBlob{Descriptor: ocispec.Descriptor{Digest: digest.FromString("encoded"), Size: 7}}
			err := completeCachePublication(dir, bootstrap, output, contentDir, image, []pipeline.UploadedBlob{blob})
			marker := filepath.Join(dir, "image.json")
			if strings.Contains(mode, "failure") {
				if _, statErr := os.Lstat(marker); err == nil || !os.IsNotExist(statErr) {
					t.Fatal("failed export marked published", err, statErr)
				}
				return
			}
			var result cacheImageResult
			if readErr := readCacheJSON(filepath.Join(dir, "image.json"), &result); readErr != nil {
				t.Fatal(readErr)
			}
			if err != nil || result.Image == nil || result.Image.Digest != image.Digest || result.Blob == nil || result.Blob.Digest != blob.Descriptor.Digest || result.Blob.Size != blob.Descriptor.Size {
				t.Fatal("missing publication marker", err)
			}
			for _, path := range []string{local, output} {
				if path == "" {
					continue
				}
				bytes, err := os.ReadFile(path)
				if err != nil || string(bytes) != expected {
					t.Fatal("invalid bootstrap", err)
				}
			}
			var index ocispec.Index
			if err := readCacheJSON(filepath.Join(contentDir, "index.json"), &index); err != nil {
				t.Fatal(err)
			}
			if index.SchemaVersion != 2 || len(index.Manifests) != 1 || index.Manifests[0].Digest != image.Digest {
				t.Fatal("invalid OCI index")
			}
			var layout ocispec.ImageLayout
			if err := readCacheJSON(filepath.Join(contentDir, "oci-layout"), &layout); err != nil || layout.Version != ocispec.ImageLayoutVersion {
				t.Fatal("invalid OCI layout", err)
			}
		})
	}
}

func TestCachePublicationProtectsLayoutFiles(t *testing.T) {
	id := digest.FromString("decoded blob").Encoded()
	for _, name := range []string{"cache.boot", "cache.data", "cache.json", "image.json", id + ".blob.data", id + ".blob.meta", id + ".group.map"} {
		t.Run(name, func(t *testing.T) {
			dir, content := t.TempDir(), t.TempDir()
			alias := filepath.Join(t.TempDir(), "alias")
			if err := os.Symlink(dir, alias); err != nil {
				t.Fatal(err)
			}
			boot := mockFile(t, filepath.Join(dir, "image.boot"), "bootstrap")
			input := filepath.Join(dir, name)
			if name != "image.json" {
				mockFile(t, input, "original")
			}
			err := completeCachePublication(dir, boot, filepath.Join(alias, name), content, ocispec.Descriptor{}, nil)
			if err == nil || !strings.Contains(err.Error(), "would overwrite cache layout file") {
				t.Fatalf("expected layout overwrite to be rejected, got %v", err)
			}
			if name != "image.json" {
				data, err := os.ReadFile(input)
				if err != nil || string(data) != "original" {
					t.Fatalf("cache layout file changed: %q, %v", data, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "image.json")); !os.IsNotExist(err) {
				t.Fatal("invalid export marked the layout published", err)
			}
		})
	}
}

func TestConvertCacheLayoutRejectsBootstrapOverwriteBeforePreparation(t *testing.T) {
	dir := t.TempDir()
	data := mockFile(t, filepath.Join(dir, "cache.data"), "decoded cache")
	work := filepath.Join(dir, "work")
	err := mockApp().Run([]string{"nydusify", "convert", "--target", mockTargetRef,
		"--cache-dir", dir, "--output-bootstrap", data, "--work-dir", work})
	if err == nil || !strings.Contains(err.Error(), "would overwrite cache layout file") {
		t.Fatalf("expected layout overwrite to be rejected, got %v", err)
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatal("invalid export started conversion work", err)
	}
}

func TestConvertCacheLayoutRejectsOCILayoutOverwriteBeforeRegistry(t *testing.T) {
	var requests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	defer registry.Close()
	ref := strings.TrimPrefix(registry.URL, "http://") + "/test/cache:"

	cache, work := t.TempDir(), t.TempDir()
	content := filepath.Join(work, "content")
	blobs := filepath.Join(content, ocispec.ImageBlobsDir, "sha256")
	if err := os.MkdirAll(blobs, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "content-alias")
	if err := os.Symlink(content, alias); err != nil {
		t.Fatal(err)
	}
	blobAlias := filepath.Join(t.TempDir(), "blob-alias")
	if err := os.Symlink(blobs, blobAlias); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		output string
	}{
		{"index", filepath.Join(content, ocispec.ImageIndexFile)},
		{"layout via symlink", filepath.Join(alias, ocispec.ImageLayoutFile)},
		{"blob via symlink", filepath.Join(blobAlias, digest.FromString("metadata").Encoded())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockFile(t, tc.output, "original")
			err := mockApp().Run([]string{"nydusify", "convert", "--target", ref + "child",
				"--parent-image", ref + "parent", "--target-plain-http", "--cache-dir", cache,
				"--output-bootstrap", tc.output, "--work-dir", work})
			if err == nil || !strings.Contains(err.Error(), "would overwrite OCI layout file") {
				t.Fatalf("expected OCI layout overwrite to be rejected, got %v", err)
			}
			if n := requests.Load(); n != 0 {
				t.Fatalf("invalid export sent %d registry requests", n)
			}
			data, err := os.ReadFile(tc.output)
			if err != nil || string(data) != "original" {
				t.Fatalf("OCI layout file changed: %q, %v", data, err)
			}
		})
	}
}

func readCacheJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}
