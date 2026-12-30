// SPDX-License-Identifier: Apache-2.0
package pipeline

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dragonflyoss/nydus/nydusify/internal/remote"
	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type stagingUpload interface {
	io.Writer
	Finish() (ocispec.Descriptor, error)
	Abort()
}

// Metadata-only layouts never open a registry upload session.
type lazyStagingUpload struct {
	ctx    context.Context
	open   func(context.Context) (stagingUpload, error)
	upload stagingUpload
}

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
func (u *lazyStagingUpload) Finish() (ocispec.Descriptor, error) {
	if u.upload == nil {
		return ocispec.Descriptor{}, fmt.Errorf("builder emitted no blob bytes")
	}
	return u.upload.Finish()
}
func (u *lazyStagingUpload) Abort() {
	if u.upload != nil {
		u.upload.Abort()
	}
}

// EncodeStaging streams a staging layout to the target registry without storing
// the encoded blob on disk. Artifact packaging validates bootstrap references.
func EncodeStaging(ctx context.Context, opt nydus.EncodeOption, provider *remote.Provider, target string) (string, []UploadedBlob, error) {
	return encodeStaging(ctx, opt, func(ctx context.Context) (stagingUpload, error) {
		return provider.NewBlobStreamUpload(ctx, target)
	})
}

func encodeStaging(ctx context.Context, opt nydus.EncodeOption, openUpload func(context.Context) (stagingUpload, error)) (string, []UploadedBlob, error) {
	if _, err := os.Lstat(filepath.Join(opt.StagingDir, nydus.ImageManifestFile)); err == nil {
		return "", nil, fmt.Errorf("staging layout already has %s", nydus.ImageManifestFile)
	} else if !os.IsNotExist(err) {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	upload := &lazyStagingUpload{ctx: ctx, open: openUpload}
	defer upload.Abort()
	if err := nydus.RunNydusEncode(ctx, opt, upload, cancel); err != nil {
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
		return "", nil, fmt.Errorf("invalid encoded blob descriptor")
	}
	id := desc.Digest.Encoded()
	for _, suffix := range []string{".blob.data", ".blob.meta", ".group.map"} {
		if err := checkStagingFile(filepath.Join(opt.StagingDir, id+suffix)); err != nil {
			return "", nil, err
		}
	}
	return bootstrap, []UploadedBlob{{Descriptor: desc, MetadataPath: filepath.Join(opt.StagingDir, id+".blob.meta")}}, nil
}

func checkStagingFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("staging layout output is not a regular file: %s", path)
	}
	return nil
}
