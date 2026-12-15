/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package nydus

import (
	"archive/tar"
	"bytes"
	"io"
	"strings"

	"github.com/pkg/errors"
)

// validateBootstrapEntryName reports an error if name is not a plain single
// path component suitable for placement under image/ in a bootstrap tar.
func validateBootstrapEntryName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errors.Errorf("invalid bootstrap tar entry name %q", name)
	}
	return nil
}

// WriteBootstrapTar writes the `image/` directory, the `image/image.boot` file,
// one `image/<full_blob_sha256>.blob.meta` entry per layer, and optionally
// extra appended files into tw. The caller owns tw and must close it.
func WriteBootstrapTar(tw *tar.Writer, bootstrapData []byte, blobMetas []BlobMetaFile, appendFiles []AppendFile) error {
	return WriteBootstrapTarFromReader(tw, bytes.NewReader(bootstrapData), int64(len(bootstrapData)), blobMetas, appendFiles)
}

// validateBootstrapTarEntries validates entry names, rejects colliding paths,
// and deduplicates identical blob meta entries while rejecting conflicts.
func validateBootstrapTarEntries(blobMetas []BlobMetaFile, appendFiles []AppendFile) ([]BlobMetaFile, error) {
	usedPaths := map[string]struct{}{
		"image":                  {},
		BootstrapFileNameInLayer: {},
	}
	seenMetas := make(map[string][]byte, len(blobMetas))
	uniqueMetas := make([]BlobMetaFile, 0, len(blobMetas))
	for _, meta := range blobMetas {
		if err := validateBootstrapEntryName(meta.Name); err != nil {
			return nil, err
		}
		if prev, exists := seenMetas[meta.Name]; exists {
			if !bytes.Equal(prev, meta.Data) {
				return nil, errors.Errorf("conflicting blob meta %q", meta.Name)
			}
			continue
		}
		entryPath := BlobMetaDirInLayer + "/" + meta.Name
		if _, exists := usedPaths[entryPath]; exists {
			return nil, errors.Errorf("duplicate bootstrap tar entry %s", entryPath)
		}
		usedPaths[entryPath] = struct{}{}
		seenMetas[meta.Name] = meta.Data
		uniqueMetas = append(uniqueMetas, meta)
	}
	for _, f := range appendFiles {
		if err := validateBootstrapEntryName(f.Name); err != nil {
			return nil, err
		}
		entryPath := "image/" + f.Name
		if _, exists := usedPaths[entryPath]; exists {
			return nil, errors.Errorf("duplicate bootstrap tar entry %s", entryPath)
		}
		usedPaths[entryPath] = struct{}{}
	}
	return uniqueMetas, nil
}

// WriteBootstrapTarFromReader streams exactly size bootstrap bytes into the
// same archive layout. The caller owns the reader and tar writer.
func WriteBootstrapTarFromReader(tw *tar.Writer, bootstrap io.Reader, size int64, blobMetas []BlobMetaFile, appendFiles []AppendFile) error {
	uniqueMetas, err := validateBootstrapTarEntries(blobMetas, appendFiles)
	if err != nil {
		return err
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:     "image",
		Mode:     0o755,
		Typeflag: tar.TypeDir,
	}); err != nil {
		return errors.Wrap(err, "write bootstrap dir header")
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: BootstrapFileNameInLayer,
		Mode: 0o444,
		Size: size,
	}); err != nil {
		return errors.Wrap(err, "write bootstrap file header")
	}
	if _, err := io.CopyN(tw, bootstrap, size); err != nil {
		return errors.Wrap(err, "write bootstrap file")
	}
	for _, meta := range uniqueMetas {
		if err := tw.WriteHeader(&tar.Header{
			Name: BlobMetaDirInLayer + "/" + meta.Name,
			Mode: 0o444,
			Size: int64(len(meta.Data)),
		}); err != nil {
			return errors.Wrapf(err, "write blob meta header %s", meta.Name)
		}
		if _, err := tw.Write(meta.Data); err != nil {
			return errors.Wrapf(err, "write blob meta %s", meta.Name)
		}
	}
	for _, f := range appendFiles {
		if err := tw.WriteHeader(&tar.Header{
			Name: "image/" + f.Name,
			Mode: 0o444,
			Size: int64(len(f.Data)),
		}); err != nil {
			return errors.Wrapf(err, "write appended file header %s", f.Name)
		}
		if _, err := tw.Write(f.Data); err != nil {
			return errors.Wrapf(err, "write appended file %s", f.Name)
		}
	}
	return nil
}
