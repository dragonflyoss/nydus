/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

func TestWriteStagingFilePreservesOutputOnWriteFailure(t *testing.T) {
	assert := assert.New(t)
	dir := t.TempDir()
	path := mockFile(t, filepath.Join(dir, nydus.ImageManifestFile), "original")
	failure := errors.New("write failed")

	err := writeStagingFile(path, func(file *os.File) error {
		_, _ = file.WriteString("partial")
		return failure
	})

	assert.ErrorIs(err, failure)
	data, readErr := os.ReadFile(path)
	assert.NoError(readErr)
	assert.Equal("original", string(data))

	entries, err := os.ReadDir(dir)
	assert.NoError(err)
	assert.Len(entries, 1)
}

func TestCompleteStagingPublication(t *testing.T) {
	manifestObj := ocispec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromString("config"), Size: 6},
		Layers: []ocispec.Descriptor{
			{MediaType: nydus.MediaTypeNydusBlob, Digest: digest.FromString("packed"), Size: 6},
		},
	}
	manifestBytes, err := json.Marshal(manifestObj)
	if err != nil {
		t.Fatal(err)
	}
	imageDesc := ocispec.Descriptor{
		Digest:    digest.FromBytes(manifestBytes),
		Size:      int64(len(manifestBytes)),
		MediaType: ocispec.MediaTypeImageManifest,
	}

	tests := []struct {
		name      string
		setup     func(t *testing.T, dir, local, contentDir string) (bootstrap, output, targetContent string, payload []byte)
		wantBoot  string
		wantError bool
	}{
		{
			name: "unchanged",
			setup: func(_ *testing.T, _, local, contentDir string) (string, string, string, []byte) {
				return local, "", contentDir, manifestBytes
			},
			wantBoot: "original",
		},
		{
			name: "pruned",
			setup: func(t *testing.T, dir, _, contentDir string) (string, string, string, []byte) {
				return mockFile(t, filepath.Join(dir, "pruned.boot"), "pruned"), "", contentDir, manifestBytes
			},
			wantBoot: "pruned",
		},
		{
			name: "explicit output",
			setup: func(_ *testing.T, dir, local, contentDir string) (string, string, string, []byte) {
				return local, filepath.Join(dir, "export.boot"), contentDir, manifestBytes
			},
			wantBoot: "original",
		},
		{
			name: "output in OCI layout",
			setup: func(_ *testing.T, _, local, contentDir string) (string, string, string, []byte) {
				return local, filepath.Join(contentDir, "export.boot"), contentDir, manifestBytes
			},
			wantBoot: "original",
		},
		{
			name: "checkpoint failure",
			setup: func(_ *testing.T, dir, local, contentDir string) (string, string, string, []byte) {
				return local, filepath.Join(dir, "absent", "export.boot"), contentDir, manifestBytes
			},
			wantError: true,
		},
		{
			name: "layout failure",
			setup: func(_ *testing.T, dir, local, _ string) (string, string, string, []byte) {
				return local, "", filepath.Join(dir, "absent"), manifestBytes
			},
			wantError: true,
		},
		{
			name: "manifest mismatch failure",
			setup: func(_ *testing.T, _, local, contentDir string) (string, string, string, []byte) {
				return local, "", contentDir, []byte(`{"wrong":true}`)
			},
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			dir := t.TempDir()
			local := mockFile(t, filepath.Join(dir, nydus.ImageBootstrapFile), "original")
			contentDir := filepath.Join(dir, "content")
			if err := os.Mkdir(contentDir, 0o700); err != nil {
				t.Fatal(err)
			}

			bootstrap, output, targetContent, payload := tc.setup(t, dir, local, contentDir)
			err := completeStagingPublication(dir, bootstrap, output, targetContent, imageDesc, payload)
			marker := filepath.Join(dir, nydus.ImageManifestFile)

			if tc.wantError {
				assert.Error(err)
				_, statErr := os.Lstat(marker)
				assert.True(os.IsNotExist(statErr))
				return
			}

			assert.NoError(err)

			written, readErr := os.ReadFile(marker)
			assert.NoError(readErr)
			assert.Equal(manifestBytes, written)
			assert.Equal(imageDesc.Digest, digest.FromBytes(written))

			var decoded ocispec.Manifest
			assert.NoError(json.Unmarshal(written, &decoded))
			assert.Len(decoded.Layers, 1)
			assert.Equal(manifestObj.Layers[0].Digest, decoded.Layers[0].Digest)

			for _, path := range []string{local, output} {
				if path == "" {
					continue
				}
				data, readErr := os.ReadFile(path)
				assert.NoError(readErr)
				assert.Equal(tc.wantBoot, string(data))
			}

			var index ocispec.Index
			assert.NoError(readStagingJSON(filepath.Join(targetContent, ocispec.ImageIndexFile), &index))
			assert.Equal(2, index.SchemaVersion)
			assert.Len(index.Manifests, 1)
			assert.Equal(imageDesc.Digest, index.Manifests[0].Digest)

			var layout ocispec.ImageLayout
			assert.NoError(readStagingJSON(filepath.Join(targetContent, ocispec.ImageLayoutFile), &layout))
			assert.Equal(ocispec.ImageLayoutVersion, layout.Version)
		})
	}
}

func TestStagingPublicationProtectsLayoutFiles(t *testing.T) {
	id := digest.FromString("decoded blob").Encoded()

	tests := []struct {
		name     string
		fileName string
		suffix   string
	}{
		{name: nydus.StagingBootstrapFile, fileName: nydus.StagingBootstrapFile},
		{name: nydus.StagingDataFile, fileName: nydus.StagingDataFile},
		{name: nydus.StagingDataFile + " trailing slash", fileName: nydus.StagingDataFile, suffix: string(filepath.Separator)},
		{name: nydus.StagingMetaFile, fileName: nydus.StagingMetaFile},
		{name: nydus.ImageManifestFile, fileName: nydus.ImageManifestFile},
		{name: "blob.data", fileName: id + ".blob.data"},
		{name: "blob.meta", fileName: id + ".blob.meta"},
		{name: "group.map", fileName: id + ".group.map"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			dir, content := t.TempDir(), t.TempDir()
			alias := filepath.Join(t.TempDir(), "alias")
			if err := os.Symlink(dir, alias); err != nil {
				t.Fatal(err)
			}

			boot := mockFile(t, filepath.Join(dir, nydus.ImageBootstrapFile), "bootstrap")
			input := filepath.Join(dir, tc.fileName)
			if tc.fileName != nydus.ImageManifestFile {
				mockFile(t, input, "original")
			}

			err := completeStagingPublication(dir, boot, filepath.Join(alias, tc.fileName)+tc.suffix, content, ocispec.Descriptor{}, nil)
			assert.ErrorContains(err, "would overwrite staging layout file")

			if tc.fileName != nydus.ImageManifestFile {
				data, readErr := os.ReadFile(input)
				assert.NoError(readErr)
				assert.Equal("original", string(data))
			}

			_, statErr := os.Stat(filepath.Join(dir, nydus.ImageManifestFile))
			assert.True(os.IsNotExist(statErr))
		})
	}
}

func readStagingJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, value)
}
