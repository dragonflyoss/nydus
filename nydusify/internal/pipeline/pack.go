/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package pipeline

import (
	"context"
	"io"
	"os"
	"path/filepath"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"

	"github.com/dragonflyoss/nydus/nydusify/internal/remote"
	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

// stagingUpload abstracts a streaming blob upload session for testing.
type stagingUpload interface {
	io.Writer
	Finish() (ocispec.Descriptor, error)
	Abort()
}

// lazyStagingUpload defers opening a registry upload session until the first
// non-empty write so metadata-only staging layouts never open an upload.
type lazyStagingUpload struct {
	ctx    context.Context
	open   func(context.Context) (stagingUpload, error)
	upload stagingUpload
}

// Write opens the underlying upload session on the first non-empty slice and
// forwards data to it.
func (u *lazyStagingUpload) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if u.upload == nil {
		upload, err := u.open(u.ctx)
		if err != nil {
			return 0, err
		}
		u.upload = upload
	}

	return u.upload.Write(data)
}

// Finish commits the opened upload session.
func (u *lazyStagingUpload) Finish() (ocispec.Descriptor, error) {
	if u.upload == nil {
		return ocispec.Descriptor{}, errors.New("builder emitted no blob bytes")
	}

	return u.upload.Finish()
}

// Abort cancels an opened upload session if one was started.
func (u *lazyStagingUpload) Abort() {
	if u.upload != nil {
		u.upload.Abort()
	}
}

// PackStaging streams a staging layout to the target registry without storing
// the packed blob on disk. Artifact packaging validates bootstrap references.
func PackStaging(ctx context.Context, opt nydus.StagingPackOption, provider *remote.Provider, target string) (string, []UploadedBlob, error) {
	return packStaging(ctx, opt, func(ctx context.Context) (stagingUpload, error) {
		return provider.NewBlobStreamUpload(ctx, target)
	})
}

func packStaging(ctx context.Context, opt nydus.StagingPackOption, openUpload func(context.Context) (stagingUpload, error)) (string, []UploadedBlob, error) {
	if _, err := os.Lstat(filepath.Join(opt.StagingDir, nydus.ImageManifestFile)); err == nil {
		return "", nil, errors.Errorf("staging layout already has %s", nydus.ImageManifestFile)
	} else if !os.IsNotExist(err) {
		return "", nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	upload := &lazyStagingUpload{ctx: ctx, open: openUpload}
	defer upload.Abort()

	if err := nydus.RunNydusPack(ctx, opt, upload, cancel); err != nil {
		return "", nil, err
	}

	bootstrap := filepath.Join(opt.StagingDir, nydus.ImageBootstrapFile)
	if err := checkStagingFile(bootstrap); err != nil {
		return "", nil, err
	}
	if upload.upload == nil {
		return bootstrap, nil, nil
	}

	desc, err := upload.Finish()
	if err != nil {
		return "", nil, err
	}
	if desc.Digest.Validate() != nil || desc.Digest.Algorithm() != digest.SHA256 || desc.Size <= 0 {
		return "", nil, errors.Errorf("invalid packed blob descriptor (%s, size %d)", desc.Digest, desc.Size)
	}

	id := desc.Digest.Encoded()
	for _, suffix := range []string{".blob.data", ".blob.meta", ".group.map"} {
		if err := checkStagingFile(filepath.Join(opt.StagingDir, id+suffix)); err != nil {
			return "", nil, err
		}
	}

	return bootstrap, []UploadedBlob{{
		Descriptor:   desc,
		MetadataPath: filepath.Join(opt.StagingDir, id+".blob.meta"),
	}}, nil
}

// checkStagingFile verifies that path exists and is a regular file (not a symlink).
func checkStagingFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.Errorf("staging layout output is not a regular file: %s", path)
	}

	return nil
}
