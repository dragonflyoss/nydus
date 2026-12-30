// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func writeStagingFile(path string, write func(*os.File) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".staging-output-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	defer func() { _ = file.Close() }()
	if err := write(file); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// Reject exports that would replace inputs or managed outputs of this layout.
func validateStagingBootstrapOutput(stagingDir, output string) error {
	if output == "" {
		return nil
	}
	parentDir, name := filepath.Split(output)
	switch name {
	case nydus.StagingBootstrapFile, nydus.StagingDataFile, nydus.StagingMetaFile, nydus.ImageManifestFile:
		// Reserved layout file.
	default:
		id, suffix, ok := strings.Cut(name, ".")
		if !ok || digest.SHA256.Validate(id) != nil {
			return nil
		}
		switch suffix {
		case "blob.data", "blob.meta", "group.map":
		default:
			return nil
		}
	}
	staging, err := os.Stat(stagingDir)
	if err != nil {
		return err
	}
	if parentDir == "" {
		parentDir = "."
	}
	parent, err := os.Stat(parentDir)
	if err != nil {
		return err
	}
	if os.SameFile(staging, parent) {
		return fmt.Errorf("--output-bootstrap would overwrite staging layout file %q", output)
	}
	return nil
}

// Protect the entry points and the content store of the retained OCI layout.
func validateOCILayoutBootstrapOutput(contentDir, output string) error {
	if output == "" {
		return nil
	}

	dir, name := filepath.Split(output)
	if dir == "" {
		dir = "."
	}
	resolve := func(path string) (string, error) {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", err
		}
		return filepath.Abs(resolved)
	}
	// Resolve the parent, not the output itself: saveBootstrap replaces the
	// directory entry rather than writing through a final symlink.
	dir, err := resolve(dir)
	if err != nil {
		return fmt.Errorf("resolve --output-bootstrap directory: %w", err)
	}
	contentDir, err = resolve(contentDir)
	if err != nil {
		return err
	}
	if dir == contentDir {
		switch name {
		case ocispec.ImageLayoutFile, ocispec.ImageIndexFile, ocispec.ImageBlobsDir:
			return fmt.Errorf("--output-bootstrap would overwrite OCI layout file %q", output)
		}
	}
	if blobs, err := resolve(filepath.Join(contentDir, ocispec.ImageBlobsDir)); err == nil {
		if rel, err := filepath.Rel(blobs, filepath.Join(dir, name)); err == nil && filepath.IsLocal(rel) {
			return fmt.Errorf("--output-bootstrap would overwrite OCI layout file %q", output)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func completeStagingPublication(stagingDir, bootstrap, output, contentDir string, image ocispec.Descriptor, manifest []byte) error {
	if err := validateStagingBootstrapOutput(stagingDir, output); err != nil {
		return err
	}
	if err := validateOCILayoutBootstrapOutput(contentDir, output); err != nil {
		return err
	}
	if len(manifest) == 0 || digest.FromBytes(manifest) != image.Digest || int64(len(manifest)) != image.Size {
		return fmt.Errorf("published manifest bytes do not match descriptor %s", image.Digest)
	}
	local := filepath.Join(stagingDir, nydus.ImageBootstrapFile)
	if filepath.Clean(bootstrap) != filepath.Clean(local) {
		if err := saveBootstrap(local, bootstrap); err != nil {
			return fmt.Errorf("save checkpoint bootstrap: %w", err)
		}
	}
	if output != "" && filepath.Clean(output) != filepath.Clean(local) {
		if err := saveBootstrap(output, local); err != nil {
			return fmt.Errorf("save published bootstrap: %w", err)
		}
	}
	// Expose the existing metadata blobs as an OCI layout, without copying
	// streamed data blobs into the local content store.
	if err := writeStagingFile(filepath.Join(contentDir, ocispec.ImageLayoutFile), func(f *os.File) error {
		return json.NewEncoder(f).Encode(ocispec.ImageLayout{Version: ocispec.ImageLayoutVersion})
	}); err != nil {
		return err
	}
	if err := writeStagingFile(filepath.Join(contentDir, ocispec.ImageIndexFile), func(f *os.File) error {
		return json.NewEncoder(f).Encode(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{image}})
	}); err != nil {
		return err
	}
	return writeStagingFile(filepath.Join(stagingDir, nydus.ImageManifestFile), func(file *os.File) error {
		_, err := file.Write(manifest)
		return err
	})
}
