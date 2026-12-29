/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package oci

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/pkg/archive/compression"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

// CommitBlob streams a blob into the content store and commits it, tolerating
// content that already exists. write receives the content-store writer; the
// blob digest is computed from the written bytes. expected, when non-empty, is
// verified by the content store on commit. labelsFn, when non-nil, is called
// with the final digest after write has returned and its result is attached as
// content-store labels — this allows labels derived from the written data
// (e.g. an uncompressed digest hashed during write). CommitBlob returns the
// committed digest and size.
func CommitBlob(ctx context.Context, cs content.Store, ref string, expected digest.Digest, labelsFn func(digest.Digest) map[string]string, write func(io.Writer) error) (digest.Digest, int64, error) {
	cw, err := content.OpenWriter(ctx, cs, content.WithRef(ref))
	if err != nil {
		return "", 0, errors.Wrap(err, "open content writer")
	}
	defer func() { _ = cw.Close() }()

	// A writer resumed from an interrupted ingest may hold partial data;
	// restart from a clean slate (mirrors content.Copy).
	if status, err := cw.Status(); err != nil {
		return "", 0, errors.Wrap(err, "get writer status")
	} else if status.Offset > 0 {
		if err := cw.Truncate(0); err != nil {
			return "", 0, errors.Wrap(err, "truncate content writer")
		}
	}

	if err := write(cw); err != nil {
		return "", 0, err
	}

	dgst := cw.Digest()
	var opts []content.Opt
	var labels map[string]string
	if labelsFn != nil {
		labels = labelsFn(dgst)
		if len(labels) > 0 {
			opts = append(opts, content.WithLabels(labels))
		}
	}
	commitErr := cw.Commit(ctx, 0, expected, opts...)
	if commitErr != nil && !errdefs.IsAlreadyExists(commitErr) {
		return "", 0, errors.Wrap(commitErr, "commit blob")
	}
	// Commit does not apply labels to existing content. A reopened store
	// still needs its diff-id labels before the converter can reuse blobs.
	if errdefs.IsAlreadyExists(commitErr) && len(labels) > 0 {
		fields := make([]string, 0, len(labels))
		for key := range labels {
			fields = append(fields, "labels."+key)
		}
		if _, err := cs.Update(ctx, content.Info{Digest: dgst, Labels: labels}, fields...); err != nil {
			return "", 0, errors.Wrap(err, "restore existing blob labels")
		}
	}

	info, err := cs.Info(ctx, dgst)
	if err != nil {
		return "", 0, errors.Wrap(err, "stat committed blob")
	}
	return dgst, info.Size, nil
}

// WriteJSON marshals x to JSON and commits it to the content store, returning a
// descriptor derived from oldDesc with the new digest and size.
func WriteJSON(ctx context.Context, cs content.Store, x interface{}, oldDesc ocispec.Descriptor, labels map[string]string) (*ocispec.Descriptor, error) {
	b, err := json.Marshal(x)
	if err != nil {
		return nil, errors.Wrap(err, "marshal json")
	}
	dgst := digest.SHA256.FromBytes(b)
	if _, _, err := CommitBlob(ctx, cs, "nydus-write-json-"+dgst.String(), dgst,
		func(digest.Digest) map[string]string { return labels },
		func(w io.Writer) error {
			_, err := w.Write(b)
			return err
		},
	); err != nil {
		return nil, errors.Wrap(err, "commit json")
	}
	newDesc := oldDesc
	newDesc.Size = int64(len(b))
	newDesc.Digest = dgst
	newDesc.Data = nil
	return &newDesc, nil
}

// IngestBlobFile commits a nydus full blob file into the content store as a
// nydus data blob layer, returning its descriptor. When dgst is empty, the
// digest is computed by streaming the file; otherwise the given digest is
// trusted and verified by the content store on commit.
func IngestBlobFile(ctx context.Context, cs content.Store, path string, dgst digest.Digest) (ocispec.Descriptor, error) {
	f, err := os.Open(path)
	if err != nil {
		return ocispec.Descriptor{}, errors.Wrap(err, "open blob file")
	}
	defer func() { _ = f.Close() }()

	if dgst == "" {
		digester := digest.SHA256.Digester()
		if _, err := io.Copy(digester.Hash(), f); err != nil {
			return ocispec.Descriptor{}, errors.Wrap(err, "hash blob file")
		}
		dgst = digester.Digest()

		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return ocispec.Descriptor{}, errors.Wrap(err, "seek blob file")
		}
	}

	// A nydus full blob is uncompressed at the layer level, so its diff id
	// equals the blob digest.
	_, size, err := CommitBlob(ctx, cs, "nydus-local-blob-"+dgst.String(), dgst,
		func(d digest.Digest) map[string]string {
			return map[string]string{nydus.LayerAnnotationUncompressed: d.String()}
		},
		func(w io.Writer) error {
			_, err := io.Copy(w, f)
			return errors.Wrap(err, "copy blob file")
		},
	)
	if err != nil {
		return ocispec.Descriptor{}, errors.Wrap(err, "commit blob to content store")
	}

	return ocispec.Descriptor{
		MediaType: nydus.MediaTypeNydusBlob,
		Digest:    dgst,
		Size:      size,
		Annotations: map[string]string{
			nydus.LayerAnnotationUncompressed: dgst.String(),
			nydus.LayerAnnotationNydusBlob:    "true",
		},
	}, nil
}

// WriteBootstrapLayer packs bootstrap bytes and per-layer blob meta artifacts
// into a gzip-compressed tar layer (under `image/`) and commits it to the
// content store, returning the bootstrap layer descriptor. If appendFiles is
// non-empty, each file is placed under "image/" alongside image.boot.
func WriteBootstrapLayer(ctx context.Context, cs content.Store, bootstrapData []byte, blobMetas []nydus.BlobMetaFile, appendFiles []nydus.AppendFile) (*ocispec.Descriptor, error) {
	return writeBootstrapLayer(ctx, cs, func(tw *tar.Writer) error {
		return nydus.WriteBootstrapTar(tw, bootstrapData, blobMetas, appendFiles)
	})
}

// WriteBootstrapLayerFromFile packages a bootstrap without materializing it in
// memory. Existing byte-slice callers use the same tar and compression path.
func WriteBootstrapLayerFromFile(ctx context.Context, cs content.Store, path string, blobMetas []nydus.BlobMetaFile, appendFiles []nydus.AppendFile) (*ocispec.Descriptor, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.Wrap(err, "open bootstrap")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Wrap(err, "stat bootstrap")
	}
	return writeBootstrapLayer(ctx, cs, func(tw *tar.Writer) error {
		return nydus.WriteBootstrapTarFromReader(tw, file, info.Size(), blobMetas, appendFiles)
	})
}

func writeBootstrapLayer(ctx context.Context, cs content.Store, writeTar func(*tar.Writer) error) (*ocispec.Descriptor, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, errors.Wrap(err, "create bootstrap ingest reference")
	}
	ref := "nydus-bootstrap-" + hex.EncodeToString(token[:])
	// The digest is unknown until compression finishes. Each invocation owns
	// its ingest reference and aborts any partial data on failure.
	defer func() { _ = cs.Abort(context.WithoutCancel(ctx), ref) }()
	uncompressedDigester := digest.SHA256.Digester()
	compressedDigest, size, err := CommitBlob(ctx, cs, ref, "",
		func(digest.Digest) map[string]string {
			return map[string]string{nydus.LayerAnnotationUncompressed: uncompressedDigester.Digest().String()}
		},
		func(w io.Writer) error {
			gw := gzip.NewWriter(w)
			defer func() { _ = gw.Close() }()
			tw := tar.NewWriter(io.MultiWriter(gw, uncompressedDigester.Hash()))
			if err := writeTar(tw); err != nil {
				return err
			}
			if err := tw.Close(); err != nil {
				return errors.Wrap(err, "close tar writer")
			}
			return errors.Wrap(gw.Close(), "close gzip writer")
		},
	)
	if err != nil {
		return nil, errors.Wrap(err, "commit bootstrap layer")
	}
	uncompressedDigest := uncompressedDigester.Digest()

	return &ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayerGzip,
		Digest:    compressedDigest,
		Size:      size,
		Annotations: map[string]string{
			nydus.LayerAnnotationUncompressed:   uncompressedDigest.String(),
			nydus.LayerAnnotationNydusBootstrap: "true",
			nydus.LayerAnnotationNydusFsVersion: nydus.NydusFsVersion,
		},
	}, nil
}

// OpenDecompressedBlob opens a content-store blob and returns a reader over
// its decompressed bytes (gzip/zstd/uncompressed are auto-detected). Closing
// the returned reader also releases the underlying content-store ReaderAt.
func OpenDecompressedBlob(ctx context.Context, cs content.Store, desc ocispec.Descriptor) (io.ReadCloser, error) {
	ra, err := cs.ReaderAt(ctx, desc)
	if err != nil {
		return nil, errors.Wrap(err, "open blob reader")
	}
	sr := io.NewSectionReader(ra, 0, ra.Size())
	decompressed, err := compression.DecompressStream(sr)
	if err != nil {
		_ = ra.Close()
		return nil, errors.Wrap(err, "decompress blob")
	}
	return &decompressedBlob{ReadCloser: decompressed, ra: ra}, nil
}

// WalkBootstrapLayer visits each tar entry in a decompressed nydus bootstrap
// layer. The visitor must consume the current entry before returning.
func WalkBootstrapLayer(ctx context.Context, cs content.Store, desc ocispec.Descriptor, visit func(*tar.Header, *tar.Reader) error) error {
	decompressed, err := OpenDecompressedBlob(ctx, cs, desc)
	if err != nil {
		return errors.Wrap(err, "open bootstrap layer")
	}
	defer func() { _ = decompressed.Close() }()

	tr := tar.NewReader(decompressed)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.Wrap(err, "read bootstrap tar")
		}
		if err := visit(hdr, tr); err != nil {
			return err
		}
	}
}

type decompressedBlob struct {
	io.ReadCloser
	ra content.ReaderAt
}

func (b *decompressedBlob) Close() error {
	err := b.ReadCloser.Close()
	if raErr := b.ra.Close(); err == nil {
		err = raErr
	}
	return err
}
