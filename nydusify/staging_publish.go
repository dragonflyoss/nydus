/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

// writeStagingFile atomically writes path via a sibling temp file, fsyncs both
// the file and its parent directory, and removes the temp file on failure.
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

// validateStagingBootstrapOutput rejects an --output-bootstrap path that would
// overwrite staging inputs, managed decoded outputs, or the publication marker.
func validateStagingBootstrapOutput(stagingDir, output string) error {
	if output == "" {
		return nil
	}

	parentDir, name := filepath.Split(filepath.Clean(output))
	switch name {
	case nydus.StagingBootstrapFile, nydus.StagingDataFile, nydus.StagingMetaFile, nydus.ImageManifestFile:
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
		return errors.Errorf("--output-bootstrap would overwrite staging layout file %q", output)
	}

	return nil
}

// validateOCILayoutBootstrapOutput rejects an --output-bootstrap path that
// points at the entry files or blobs directory of the retained OCI layout.
func validateOCILayoutBootstrapOutput(contentDir, output string) error {
	if output == "" {
		return nil
	}

	dir, name := filepath.Split(filepath.Clean(output))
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
		return errors.Wrap(err, "resolve --output-bootstrap directory")
	}
	contentDir, err = resolve(contentDir)
	if err != nil {
		return err
	}
	if dir == contentDir {
		switch name {
		case ocispec.ImageLayoutFile, ocispec.ImageIndexFile, ocispec.ImageBlobsDir:
			return errors.Errorf("--output-bootstrap would overwrite OCI layout file %q", output)
		}
	}
	if blobs, err := resolve(filepath.Join(contentDir, ocispec.ImageBlobsDir)); err == nil {
		if rel, err := filepath.Rel(blobs, filepath.Join(dir, name)); err == nil && filepath.IsLocal(rel) {
			return errors.Errorf("--output-bootstrap would overwrite OCI layout file %q", output)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	return nil
}

// completeStagingPublication exports the final bootstrap, writes the OCI
// metadata layout entry points, and atomically records image.manifest.json last
// as the completion marker.
func completeStagingPublication(stagingDir, bootstrap, output, contentDir string, image ocispec.Descriptor, manifest []byte) error {
	if err := validateStagingBootstrapOutput(stagingDir, output); err != nil {
		return err
	}
	if err := validateOCILayoutBootstrapOutput(contentDir, output); err != nil {
		return err
	}
	if len(manifest) == 0 || digest.FromBytes(manifest) != image.Digest || int64(len(manifest)) != image.Size {
		return errors.Errorf("published manifest bytes do not match descriptor %s", image.Digest)
	}

	local := filepath.Join(stagingDir, nydus.ImageBootstrapFile)
	if filepath.Clean(bootstrap) != filepath.Clean(local) {
		if err := saveBootstrap(local, bootstrap); err != nil {
			return errors.Wrap(err, "save checkpoint bootstrap")
		}
	}
	if output != "" && filepath.Clean(output) != filepath.Clean(local) {
		if err := saveBootstrap(output, local); err != nil {
			return errors.Wrap(err, "save published bootstrap")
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
		return json.NewEncoder(f).Encode(ocispec.Index{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ocispec.MediaTypeImageIndex,
			Manifests: []ocispec.Descriptor{image},
		})
	}); err != nil {
		return err
	}

	return writeStagingFile(filepath.Join(stagingDir, nydus.ImageManifestFile), func(file *os.File) error {
		_, err := file.Write(manifest)
		return err
	})
}
