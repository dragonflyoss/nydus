/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package nydus

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"

	digest "github.com/opencontainers/go-digest"
	"github.com/pkg/errors"
)

// ReaderAt is the minimal random-access blob reader accepted by Merge. It is
// intentionally a subset of containerd's content.ReaderAt so that both
// containerd v1 and v2 content stores satisfy it.
type ReaderAt interface {
	io.ReaderAt
	Size() int64
}

// Layer is a converted nydus full blob layer to merge.
type Layer struct {
	// Digest is the full blob digest (sha256 of the entire blob artifact).
	Digest digest.Digest
	// ReaderAt provides random access to the full blob content.
	ReaderAt ReaderAt
}

// MergeOption configures a bootstrap merge (see Merge).
type MergeOption struct {
	// BuilderPath is the nydus binary path (PATH-resolvable). Defaults to "nydus".
	BuilderPath string
	// WorkDir is a scratch directory used for staging blobs and the bootstrap.
	// Defaults to os.TempDir().
	WorkDir string
	// LogLevel is the log level forwarded to `nydus merge` (trace/debug/info/
	// warn/error). Defaults to "info" when empty.
	LogLevel string
	// AppendFiles are extra files bundled into the bootstrap layer tar under
	// "image/" alongside image.boot and the blob meta artifacts.
	AppendFiles []AppendFile
}

// Merge overlays the given nydus full blob layers into a single bootstrap and
// writes the uncompressed bootstrap layer tar (`image/image.boot` plus one
// `image/<full_blob_sha256>.blob.meta` per layer) into dest. The caller is
// responsible for compressing the stream (e.g. gzip) and committing it as the
// bootstrap layer.
//
// Each layer is staged as a sparse file that materializes only the metadata
// tail (bootstrap + blob meta + footer); the data region is never read.
//
// It returns the deduplicated blob digests referenced by the merged bootstrap,
// in device table order.
func Merge(ctx context.Context, layers []Layer, dest io.Writer, opt MergeOption) ([]digest.Digest, error) {
	bootstrapData, blobMetas, err := MergeBootstrap(ctx, layers, opt)
	if err != nil {
		return nil, err
	}

	tw := tar.NewWriter(dest)
	if err := WriteBootstrapTar(tw, bootstrapData, blobMetas, opt.AppendFiles); err != nil {
		return nil, errors.Wrap(err, "write bootstrap layer tar")
	}
	if err := tw.Close(); err != nil {
		return nil, errors.Wrap(err, "close bootstrap tar writer")
	}

	blobDigests, err := erofsDeviceDigests(bootstrapData)
	if err != nil {
		return nil, errors.Wrap(err, "read merged bootstrap device table")
	}
	return blobDigests, nil
}

// erofsDeviceDigests reads the sha256 blob digests recorded in the merged
// bootstrap's EROFS device table, in slot order. An all-empty native stack
// emits zero extra devices and returns an empty slice.
func erofsDeviceDigests(bootstrapData []byte) ([]digest.Digest, error) {
	const (
		superOffset     = 1024
		superSize       = 128
		superMagic      = 0xE0F5E1E2
		extraDevicesOff = 86
		devtSlotOff     = 88
		devSlotSize     = 128
		devTagLen       = 64
	)
	if len(bootstrapData) < superOffset+superSize {
		return nil, errors.Errorf("bootstrap too short for EROFS superblock (%d bytes)", len(bootstrapData))
	}
	sb := bootstrapData[superOffset : superOffset+superSize]
	if magic := binary.LittleEndian.Uint32(sb); magic != superMagic {
		return nil, errors.Errorf("invalid EROFS superblock magic %#x", magic)
	}
	count := int(binary.LittleEndian.Uint16(sb[extraDevicesOff:]))
	if count == 0 {
		return []digest.Digest{}, nil
	}
	slotOff := int(binary.LittleEndian.Uint16(sb[devtSlotOff:])) * devSlotSize
	end := slotOff + count*devSlotSize
	if slotOff < superOffset+superSize || end > len(bootstrapData) {
		return nil, errors.Errorf("EROFS device table [%d:%d] out of range (%d bytes)", slotOff, end, len(bootstrapData))
	}
	digests := make([]digest.Digest, 0, count)
	for i := range count {
		tag := bootstrapData[slotOff+i*devSlotSize : slotOff+i*devSlotSize+devTagLen]
		digestHex := string(bytes.TrimRight(tag, "\x00"))
		dgst, err := digest.Parse("sha256:" + digestHex)
		if err != nil {
			return nil, errors.Wrapf(err, "invalid device slot %d tag %q", i, digestHex)
		}
		digests = append(digests, dgst)
	}
	return digests, nil
}

// MergeBootstrap stages the given nydus full blob layers (in order), runs
// `nydus merge` over them, and returns the merged bootstrap bytes together
// with the deduplicated per-layer `<full_blob_sha256>.blob.meta` artifacts. It
// is the shared core of Merge and of the store-backed merge pipelines in
// nydusify.
//
// Each layer is staged as a sparse file that materializes only the metadata
// tail (bootstrap + blob meta + footer); the data region is never read.
// Repeated layers keep their logical order in `nydus merge` while sharing one
// staged blob file and one sidecar entry.
func MergeBootstrap(ctx context.Context, layers []Layer, opt MergeOption) ([]byte, []BlobMetaFile, error) {
	if len(layers) == 0 {
		return nil, nil, errors.New("no layers to merge")
	}

	mergeDir, err := os.MkdirTemp(opt.WorkDir, "nydus-merge-")
	if err != nil {
		return nil, nil, errors.Wrap(err, "create merge scratch dir")
	}
	defer func() { _ = os.RemoveAll(mergeDir) }()

	sourcePaths := make([]string, 0, len(layers))
	blobMetas := make([]BlobMetaFile, 0, len(layers))
	stagedPaths := make(map[string]string, len(layers))
	seenMetas := make(map[string][]byte, len(layers))
	for _, layer := range layers {
		digestHex := layer.Digest.Encoded()
		blobPath, ok := stagedPaths[digestHex]
		if !ok {
			blobPath, err = StageNydusMetadata(layer.ReaderAt, layer.ReaderAt.Size(), digestHex, mergeDir)
			if err != nil {
				return nil, nil, errors.Wrapf(err, "stage blob %s", layer.Digest)
			}
			stagedPaths[digestHex] = blobPath
		}
		sourcePaths = append(sourcePaths, blobPath)

		meta, err := ExtractBlobMeta(layer.ReaderAt, layer.ReaderAt.Size())
		if err != nil {
			return nil, nil, errors.Wrapf(err, "extract blob meta %s", layer.Digest)
		}
		// Native layers carry no blob meta and get no sidecar.
		if meta != nil {
			name := digestHex + ".blob.meta"
			if prev, exists := seenMetas[name]; exists {
				if !bytes.Equal(prev, meta) {
					return nil, nil, errors.Errorf("conflicting blob meta %q", name)
				}
				continue
			}
			seenMetas[name] = meta
			blobMetas = append(blobMetas, BlobMetaFile{
				Name: name,
				Data: meta,
			})
		}
	}

	bootstrapPath := filepath.Join(mergeDir, "bootstrap")
	if err := RunNydusMerge(ctx, MergeBuildOption{
		BuilderPath:   opt.BuilderPath,
		SourcePaths:   sourcePaths,
		BootstrapPath: bootstrapPath,
		LogLevel:      opt.LogLevel,
	}); err != nil {
		return nil, nil, err
	}

	bootstrapData, err := os.ReadFile(bootstrapPath)
	if err != nil {
		return nil, nil, errors.Wrap(err, "read bootstrap")
	}
	return bootstrapData, blobMetas, nil
}
