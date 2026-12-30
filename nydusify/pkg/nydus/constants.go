/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package nydus exposes the reusable parts of the nydus image
// conversion pipeline: media type and annotation constants, `nydus
// build` / `nydus merge` invocation helpers, full blob footer parsing,
// and store-agnostic streaming Pack / Merge entry points designed for
// integration into external build systems (e.g. buildkit).
package nydus

// Media types and annotations used by nydus images.
//
// The on-wire manifest format intentionally mirrors the nydus image format so
// that existing snapshotters and tooling that already understand the nydus
// layout can consume nydus images with minimal changes.
const (
	// ManifestOSFeatureNydus marks a platform manifest in an image index as a
	// remote (lazy-loadable) nydus image.
	ManifestOSFeatureNydus = "nydus.remoteimage.v1"

	// MediaTypeNydusBlob is the media type of a single converted data layer
	// (a nydus full blob: data + bootstrap + blob meta + footer).
	MediaTypeNydusBlob = "application/vnd.oci.image.layer.nydus.blob.v1"

	// BootstrapFileNameInLayer is the path of the bootstrap entry inside the
	// gzip-compressed bootstrap layer tarball.
	BootstrapFileNameInLayer = "image/image.boot"

	// BlobMetaDirInLayer is the directory inside the bootstrap layer tarball
	// that holds the per-layer `<full_blob_sha256>.blob.meta` artifacts, packed
	// alongside image.boot.
	BlobMetaDirInLayer = "image"

	// LayerAnnotationNydusBlob marks a layer as a nydus data blob.
	LayerAnnotationNydusBlob = "containerd.io/snapshot/nydus-blob"

	// LayerAnnotationNydusBlobOptimized marks a nydus data blob as the ondemand
	// blob appended by `nydusify optimize`. It holds a rearranged copy of data
	// already present in the other blobs and describes no filesystem tree of
	// its own.
	LayerAnnotationNydusBlobOptimized = "containerd.io/snapshot/nydus-blob-optimized"

	// LayerAnnotationNydusBootstrap marks a layer as the nydus bootstrap.
	LayerAnnotationNydusBootstrap = "containerd.io/snapshot/nydus-bootstrap"

	// LayerAnnotationNydusFsVersion marks a bootstrap layer as a nydus pmem
	// image for snapshotters that dispatch by nydus fs-version annotations.
	LayerAnnotationNydusFsVersion = "containerd.io/snapshot/nydus-fs-version"

	// NydusFsVersion is the pseudo nydus fs-version used for nydus pmem images.
	NydusFsVersion = "7"

	// NydusFsVersionUnknown is reported for nydus images whose bootstrap layer
	// predates LayerAnnotationNydusFsVersion and therefore declares no version.
	NydusFsVersionUnknown = "unknown"

	// LayerAnnotationUncompressed holds the uncompressed digest (diff id) of a
	// layer, following the containerd convention.
	LayerAnnotationUncompressed = "containerd.io/uncompressed"
)

// Staging layout file names written before and after deferred encoding.
const (
	// StagingBootstrapFile is the provisional bootstrap in a staging directory.
	StagingBootstrapFile = "staging.boot"

	// StagingDataFile is the decoded data file in a staging directory.
	StagingDataFile = "staging.data"

	// StagingMetaFile is the chunk group metadata table in a staging directory.
	StagingMetaFile = "staging.meta.json"

	// ImageBootstrapFile is the finalized mountable bootstrap written by nydus encode.
	ImageBootstrapFile = "image.boot"

	// ImageManifestFile is the published OCI image manifest written by nydusify.
	ImageManifestFile = "image.manifest.json"
)

// Default conversion parameters applied when the corresponding option is zero.
const (
	// DefaultChunkSize is the default nydus chunk size in bytes: the largest
	// chunk a file is cut into. The builder's chunk group minimum size
	// defaults independently to 2 MiB, even when this chunk size is smaller.
	DefaultChunkSize = 2 << 20

	// DefaultCompressor is the default chunk data compressor.
	DefaultCompressor = "zstd"
)

// IsNydusCompressor reports whether the builder supports this data layout and
// compressor: the chunk-based layouts (none, zstd, lz4) or the native EROFS
// layouts (erofs-none, erofs-lz4, erofs-zstd).
func IsNydusCompressor(compressor string) bool {
	switch compressor {
	case "none", "zstd", "lz4", "erofs-none", "erofs-lz4", "erofs-zstd":
		return true
	default:
		return false
	}
}
