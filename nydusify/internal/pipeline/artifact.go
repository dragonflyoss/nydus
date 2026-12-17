/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package pipeline

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/platforms"
	"github.com/dragonflyoss/nydus/nydusify/internal/oci"
	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
)

// ArtifactOption configures packaging existing nydus runtime artifacts into an
// OCI nydus image manifest. It is intended for images produced outside
// nydusify, such as an incremental writer that already emitted image.boot and
// the full blob files referenced by that bootstrap.
type ArtifactOption struct {
	// Prune removes unreferenced bootstrap devices without reading blob data.
	Prune bool
	// CompactMaxLayers is the data-blob threshold; zero disables compaction.
	CompactMaxLayers uint
	// WorkDir retains compacted artifacts until the caller finishes uploading them.
	WorkDir           string
	CompactCompressor string
	// OpenCompactBlob opens a seekable registry reader only when compact needs data.
	OpenCompactBlob func(context.Context, ocispec.Descriptor, string) (io.ReadSeekCloser, error)
	// Private configuration of the transient range backend used by repack.
	repackConfig string
	// BuilderPath is the nydus binary used to inspect the bootstrap metadata.
	BuilderPath string
	// BootstrapPath is the writer-produced nydus bootstrap to pack as
	// image/image.boot in the bootstrap layer.
	BootstrapPath string
	// BlobPaths are full nydus blob files to include in the manifest. Paths may
	// be in any order; when BlobDir is also set, both sets are included.
	BlobPaths []string
	// BlobDir, when set, contributes every regular file whose basename is a
	// lowercase sha256 hex digest. This matches nydus blob cache directories that
	// store blobs by digest.
	BlobDir string
	// UploadedBlobs have already been pushed into the target repository.
	// Their metadata sidecars are packed, but their data is never read here.
	UploadedBlobs []UploadedBlob
	// ParentImages are already-pulled nydus images whose data blobs are reused by
	// descriptor only. Their data blobs are not read from the local content store.
	ParentImages []ParentImageMetadata
	// AppendInBootstrap lists local files to bundle into the bootstrap layer tar
	// alongside image.boot and blob meta artifacts.
	AppendInBootstrap []string
	// Annotations are added to the generated OCI image manifest.
	Annotations map[string]string
	// Platform is the single platform the output manifest targets.
	Platform ocispec.Platform
}

// UploadedBlob describes a streamed Nydus data layer in the target repository.
type UploadedBlob struct {
	Digest       digest.Digest
	Size         int64
	MetadataPath string
}

// ParentImageMetadata is the metadata required to reuse an existing nydus image
// as the lower part of an artifact image without downloading its data blobs.
type ParentImageMetadata struct {
	Blobs       []ocispec.Descriptor
	BlobMetas   []nydus.BlobMetaFile
	Config      json.RawMessage
	Annotations map[string]string
}

// LocalBlob is a writer-produced blob that is referenced by the artifact
// manifest but remains at its original path instead of being copied into the
// nydusify content store.
type LocalBlob struct {
	Path       string
	Descriptor ocispec.Descriptor
}

// ArtifactResult contains the manifest assembled in the content store and the
// data blobs that must be available in the target repository before it is
// pushed. External blobs already belong to the parent repository; local blobs
// must be uploaded directly from Path.
type ArtifactResult struct {
	// Pruned reports whether unused source devices were removed.
	Pruned bool
	// Compacted reports whether live data blobs were merged into a new blob.
	Compacted  bool
	Descriptor *ocispec.Descriptor
	// BootstrapPath remains valid until the caller removes WorkDir. Sources must
	// stay unchanged through packaging, upload and optional local export.
	BootstrapPath string
	ExternalBlobs []ocispec.Descriptor
	LocalBlobs    []LocalBlob
}

// ConvertNydusArtifacts packages an existing nydus bootstrap and full blob
// files into an OCI nydus image rooted at a single manifest descriptor. It
// leaves local data blobs at their source paths so callers can upload them
// directly instead of copying them through the content store.
func ConvertNydusArtifacts(ctx context.Context, cs content.Store, opt ArtifactOption) (_ *ArtifactResult, retErr error) {
	var repackWork string
	defer func() {
		if retErr != nil && repackWork != "" {
			_ = os.RemoveAll(repackWork)
		}
	}()
	if opt.BootstrapPath == "" {
		return nil, errors.New("--bootstrap is required when packaging nydus artifacts")
	}
	if opt.Platform.OS == "" {
		opt.Platform = platforms.DefaultSpec()
	}

	bootstrapPath := opt.BootstrapPath
	appendFiles, err := validateAndReadAppendFiles(opt.AppendInBootstrap)
	if err != nil {
		return nil, err
	}
	blobPaths, err := collectArtifactBlobPaths(opt.BlobPaths, opt.BlobDir)
	if err != nil {
		return nil, err
	}
	if len(opt.ParentImages) > 1 {
		return nil, errors.New("only one --parent-image is supported")
	}
	blobDescs := make([]ocispec.Descriptor, 0, len(blobPaths))
	blobMetas := make([]nydus.BlobMetaFile, 0, len(blobPaths))
	externalBlobs := make([]ocispec.Descriptor, 0)
	localBlobs := make([]LocalBlob, 0, len(blobPaths))
	var baseConfig json.RawMessage
	var manifestAnnotations map[string]string
	var compactPaths map[digest.Digest]string
	prepare := func(referenced map[digest.Digest]struct{}) error {
		blobPaths = filterArtifactBlobPaths(blobPaths, referenced)
		for _, parent := range opt.ParentImages {
			blobDescs = append(blobDescs, parent.Blobs...)
			blobMetas = append(blobMetas, parent.BlobMetas...)
			externalBlobs = append(externalBlobs, parent.Blobs...)
			if len(parent.Config) > 0 {
				baseConfig = parent.Config
			}
			for key, value := range parent.Annotations {
				if manifestAnnotations == nil {
					manifestAnnotations = make(map[string]string)
				}
				manifestAnnotations[key] = value
			}
		}
		for key, value := range opt.Annotations {
			if manifestAnnotations == nil {
				manifestAnnotations = make(map[string]string)
			}
			manifestAnnotations[key] = value
		}

		for _, path := range blobPaths {
			desc, meta, err := describeArtifactBlob(path)
			if err != nil {
				return errors.Wrapf(err, "inspect blob %q", path)
			}
			blobDescs = append(blobDescs, desc)
			blobMetas = append(blobMetas, meta)
			localBlobs = append(localBlobs, LocalBlob{Path: path, Descriptor: desc})
		}
		for _, uploaded := range opt.UploadedBlobs {
			if _, ok := referenced[uploaded.Digest]; !ok {
				return errors.Errorf("bootstrap does not reference uploaded nydus blob %s", uploaded.Digest)
			}
			if err := uploaded.Digest.Validate(); err != nil || uploaded.Digest.Algorithm() != digest.SHA256 || uploaded.Size <= 0 {
				return errors.Errorf("invalid uploaded nydus blob %s (size %d)", uploaded.Digest, uploaded.Size)
			}
			meta, err := os.ReadFile(uploaded.MetadataPath)
			if err != nil {
				return errors.Wrapf(err, "read uploaded blob metadata %q", uploaded.MetadataPath)
			}
			desc := ocispec.Descriptor{
				MediaType: nydus.MediaTypeNydusBlob,
				Digest:    uploaded.Digest,
				Size:      uploaded.Size,
				Annotations: map[string]string{
					nydus.LayerAnnotationUncompressed: uploaded.Digest.String(),
					nydus.LayerAnnotationNydusBlob:    "true",
				},
			}
			blobDescs = append(blobDescs, desc)
			blobMetas = append(blobMetas, nydus.BlobMetaFile{Name: uploaded.Digest.Encoded() + ".blob.meta", Data: meta})
			externalBlobs = append(externalBlobs, desc)
		}
		// Preserve local data sources independently of which descriptors need upload.
		if opt.Prune || opt.CompactMaxLayers > 0 {
			compactPaths = make(map[digest.Digest]string, len(localBlobs))
			for _, blob := range localBlobs {
				compactPaths[blob.Descriptor.Digest] = blob.Path
			}
		}
		blobDescs, blobMetas, externalBlobs, localBlobs, err = deduplicateArtifactBlobs(blobDescs, blobMetas, externalBlobs, localBlobs)
		if err != nil {
			return err
		}
		blobDescs, blobMetas, externalBlobs, localBlobs, err = filterArtifactBlobsByReferences(referenced, blobDescs, blobMetas, externalBlobs, localBlobs)
		if err != nil {
			return err
		}
		if err := validateArtifactBlobMetas(blobDescs, blobMetas); err != nil {
			return err
		}
		return nil
	}

	var compacted, pruned bool
	if opt.Prune || opt.CompactMaxLayers > 0 {
		// The number of supplied blobs bounds the live count before pruning.
		// Avoid starting a remote backend when compaction cannot trigger.
		sourceBlobCount := len(blobPaths) + len(opt.UploadedBlobs)
		for _, parent := range opt.ParentImages {
			sourceBlobCount += len(parent.Blobs)
		}
		report, work, err := repackArtifact(ctx, opt, sourceBlobCount, func(plan repackReport, blobs string) error {
			referenced, err := plan.references()
			if err != nil {
				return err
			}
			if err := prepare(referenced); err != nil {
				return err
			}
			if plan.Compacted {
				return stageRepackBlobs(opt, blobDescs, compactPaths, blobs, blobMetas)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		repackWork = work
		compacted, pruned = report.Compacted, report.Pruned
		if compacted || pruned {
			bootstrapPath = filepath.Join(work, "output", "image.boot")
		} else {
			_ = os.RemoveAll(work)
			repackWork = ""
		}
		if compacted {
			if len(report.Blobs) != 1 {
				return nil, errors.Errorf("compact produced %d blobs, expected one", len(report.Blobs))
			}
			path := filepath.Join(work, "output", report.Blobs[0])
			desc, meta, err := describeArtifactBlob(path)
			if err != nil {
				return nil, err
			}
			blobDescs = []ocispec.Descriptor{desc}
			blobMetas = []nydus.BlobMetaFile{meta}
			localBlobs = []LocalBlob{{Path: path, Descriptor: desc}}
			externalBlobs = nil
		}
	} else {
		referenced, err := inspectBootstrapBlobDigests(ctx, opt.BuilderPath, opt.BootstrapPath)
		if err != nil {
			return nil, err
		}
		if err := prepare(referenced); err != nil {
			return nil, err
		}
	}

	bootstrapDesc, err := oci.WriteBootstrapLayerFromFile(ctx, cs, bootstrapPath, blobMetas, appendFiles)
	if err != nil {
		return nil, errors.Wrap(err, "write bootstrap layer")
	}

	manifestDesc, err := writeNydusManifest(ctx, cs, blobDescs, *bootstrapDesc, baseConfig, opt.Platform, "Nydus Artifact", manifestAnnotations)
	if err != nil {
		return nil, err
	}
	return &ArtifactResult{
		Compacted:     compacted,
		Pruned:        pruned,
		Descriptor:    manifestDesc,
		BootstrapPath: bootstrapPath,
		ExternalBlobs: externalBlobs,
		LocalBlobs:    localBlobs,
	}, nil
}

// LoadParentNydusArtifact reads only the manifest/config/bootstrap metadata of
// a pulled parent nydus image. The parent's data blobs may be absent locally.
func LoadParentNydusArtifact(ctx context.Context, cs content.Store, rootDesc ocispec.Descriptor, platformMC platforms.MatchComparer) (ParentImageMetadata, error) {
	manifestDesc, err := oci.ResolveManifest(ctx, cs, rootDesc, platformMC)
	if err != nil {
		return ParentImageMetadata{}, err
	}
	var manifest ocispec.Manifest
	if err := oci.ReadJSON(ctx, cs, manifestDesc, &manifest); err != nil {
		return ParentImageMetadata{}, errors.Wrap(err, "read parent manifest")
	}
	blobs, bootstrap, optimized, err := nydus.SplitLayers(manifest.Layers)
	if err != nil {
		return ParentImageMetadata{}, err
	}
	if optimized != nil {
		return ParentImageMetadata{}, errors.New("--parent-image does not support optimized nydus blob layers")
	}
	if bootstrap == nil {
		return ParentImageMetadata{}, errors.New("parent image has no nydus bootstrap layer")
	}
	metas, err := readBootstrapBlobMetas(ctx, cs, *bootstrap)
	if err != nil {
		return ParentImageMetadata{}, err
	}
	if err := validateArtifactBlobMetas(blobs, metas); err != nil {
		return ParentImageMetadata{}, err
	}
	var config json.RawMessage
	if err := oci.ReadJSON(ctx, cs, manifest.Config, &config); err != nil {
		return ParentImageMetadata{}, errors.Wrap(err, "read parent config")
	}
	return ParentImageMetadata{
		Blobs:       blobs,
		BlobMetas:   metas,
		Config:      config,
		Annotations: manifest.Annotations,
	}, nil
}

func deduplicateArtifactBlobs(
	blobDescs []ocispec.Descriptor,
	blobMetas []nydus.BlobMetaFile,
	externalBlobs []ocispec.Descriptor,
	localBlobs []LocalBlob,
) ([]ocispec.Descriptor, []nydus.BlobMetaFile, []ocispec.Descriptor, []LocalBlob, error) {
	descriptors := make(map[digest.Digest]ocispec.Descriptor, len(blobDescs))
	filteredDescs := blobDescs[:0]
	for _, desc := range blobDescs {
		if previous, ok := descriptors[desc.Digest]; ok {
			if !compatibleArtifactDescriptors(previous, desc) {
				return nil, nil, nil, nil, errors.Errorf("conflicting descriptors for nydus blob %s", desc.Digest)
			}
			continue
		}
		descriptors[desc.Digest] = desc
		filteredDescs = append(filteredDescs, desc)
	}

	metas := make(map[string][]byte, len(blobMetas))
	filteredMetas := blobMetas[:0]
	for _, meta := range blobMetas {
		if previous, ok := metas[meta.Name]; ok {
			if !bytes.Equal(previous, meta.Data) {
				return nil, nil, nil, nil, errors.Errorf("conflicting blob meta %q", meta.Name)
			}
			continue
		}
		metas[meta.Name] = meta.Data
		filteredMetas = append(filteredMetas, meta)
	}

	external := make(map[digest.Digest]struct{}, len(externalBlobs))
	filteredExternal := externalBlobs[:0]
	for _, desc := range externalBlobs {
		if _, ok := external[desc.Digest]; ok {
			continue
		}
		external[desc.Digest] = struct{}{}
		filteredExternal = append(filteredExternal, desc)
	}

	local := make(map[digest.Digest]struct{}, len(localBlobs))
	filteredLocal := localBlobs[:0]
	for _, blob := range localBlobs {
		if _, ok := external[blob.Descriptor.Digest]; ok {
			continue
		}
		if _, ok := local[blob.Descriptor.Digest]; ok {
			continue
		}
		local[blob.Descriptor.Digest] = struct{}{}
		filteredLocal = append(filteredLocal, blob)
	}

	return filteredDescs, filteredMetas, filteredExternal, filteredLocal, nil
}

func compatibleArtifactDescriptors(a, b ocispec.Descriptor) bool {
	return a.Size == b.Size &&
		a.MediaType == b.MediaType &&
		a.Annotations[nydus.LayerAnnotationUncompressed] == b.Annotations[nydus.LayerAnnotationUncompressed]
}

func readBootstrapBlobMetas(ctx context.Context, cs content.Store, desc ocispec.Descriptor) ([]nydus.BlobMetaFile, error) {
	var metas []nydus.BlobMetaFile
	err := oci.WalkBootstrapLayer(ctx, cs, desc, func(hdr *tar.Header, tr *tar.Reader) error {
		if !strings.HasSuffix(hdr.Name, ".blob.meta") {
			return nil
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return errors.Wrapf(err, "read parent blob meta %s", hdr.Name)
		}
		metas = append(metas, nydus.BlobMetaFile{Name: filepath.Base(hdr.Name), Data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return metas, nil
}

func validateArtifactBlobMetas(blobDescs []ocispec.Descriptor, blobMetas []nydus.BlobMetaFile) error {
	expected := make(map[string]ocispec.Descriptor, len(blobDescs))
	for _, desc := range blobDescs {
		if desc.Digest.Algorithm() != digest.SHA256 {
			return errors.Errorf("nydus blob layer %s is not a sha256 digest", desc.Digest)
		}
		name := desc.Digest.Encoded() + ".blob.meta"
		if previous, ok := expected[name]; ok {
			if !compatibleArtifactDescriptors(previous, desc) {
				return errors.Errorf("conflicting descriptors for nydus blob %s", desc.Digest)
			}
			continue
		}
		expected[name] = desc
	}

	seen := make(map[string]struct{}, len(blobMetas))
	for _, meta := range blobMetas {
		if _, ok := seen[meta.Name]; ok {
			return errors.Errorf("duplicate blob meta %q", meta.Name)
		}
		seen[meta.Name] = struct{}{}
		if _, ok := expected[meta.Name]; !ok {
			return errors.Errorf("blob meta %q does not match any nydus blob layer", meta.Name)
		}
	}
	for name := range expected {
		if _, ok := seen[name]; !ok {
			return errors.Errorf("missing blob meta %q", name)
		}
	}
	return nil
}

func filterArtifactBlobsByReferences(
	referenced map[digest.Digest]struct{},
	blobDescs []ocispec.Descriptor,
	blobMetas []nydus.BlobMetaFile,
	externalBlobs []ocispec.Descriptor,
	localBlobs []LocalBlob,
) ([]ocispec.Descriptor, []nydus.BlobMetaFile, []ocispec.Descriptor, []LocalBlob, error) {
	provided := make(map[digest.Digest]struct{}, len(blobDescs))
	for _, desc := range blobDescs {
		provided[desc.Digest] = struct{}{}
	}
	for dgst := range referenced {
		if _, ok := provided[dgst]; !ok {
			return nil, nil, nil, nil, errors.Errorf("bootstrap references missing nydus blob %s; pass it with --blob/--blob-dir or include it through --parent-image", dgst)
		}
	}

	filteredDescs := blobDescs[:0]
	for _, desc := range blobDescs {
		if _, ok := referenced[desc.Digest]; ok {
			filteredDescs = append(filteredDescs, desc)
		}
	}

	filteredMetas := blobMetas[:0]
	for _, meta := range blobMetas {
		dgst, ok := blobMetaDigest(meta.Name)
		if ok {
			if _, referenced := referenced[dgst]; referenced {
				filteredMetas = append(filteredMetas, meta)
			}
		}
	}

	filteredExternal := externalBlobs[:0]
	for _, desc := range externalBlobs {
		if _, ok := referenced[desc.Digest]; ok {
			filteredExternal = append(filteredExternal, desc)
		}
	}

	filteredLocal := localBlobs[:0]
	for _, blob := range localBlobs {
		if _, ok := referenced[blob.Descriptor.Digest]; ok {
			filteredLocal = append(filteredLocal, blob)
		}
	}
	return filteredDescs, filteredMetas, filteredExternal, filteredLocal, nil
}

var inspectBootstrapBlobDigests = bootstrapBlobDigestsFromNydusCheck

type bootstrapCheckReport struct {
	Blobs []struct {
		SlotSHA256 string `json:"slot_sha256"`
	} `json:"blobs"`
}

func bootstrapBlobDigestsFromNydusCheck(ctx context.Context, builderPath string, bootstrapPath string) (map[digest.Digest]struct{}, error) {
	cmd := exec.CommandContext(ctx, cmp.Or(builderPath, nydus.DefaultBuilder), "check", "--bootstrap", bootstrapPath, "--output", "json")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, errors.Errorf("inspect bootstrap %q with nydus check: %v: %s", bootstrapPath, err, strings.TrimSpace(string(out)))
	}

	var report bootstrapCheckReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, errors.Wrap(err, "parse nydus check json output")
	}
	referenced := make(map[digest.Digest]struct{}, len(report.Blobs))
	for index, blob := range report.Blobs {
		dgst, err := digest.Parse("sha256:" + blob.SlotSHA256)
		if err != nil || dgst.Algorithm() != digest.SHA256 {
			return nil, errors.Errorf("nydus check blob %d has invalid sha256 %q", index+1, blob.SlotSHA256)
		}
		referenced[dgst] = struct{}{}
	}
	return referenced, nil
}

func blobMetaDigest(name string) (digest.Digest, bool) {
	encoded, ok := strings.CutSuffix(name, ".blob.meta")
	if !ok {
		return "", false
	}
	dgst, err := digest.Parse("sha256:" + encoded)
	return dgst, err == nil && dgst.Algorithm() == digest.SHA256
}

func collectArtifactBlobPaths(paths []string, dir string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(paths))
	add := func(path string) error {
		if path == "" {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			return errors.Wrapf(err, "stat blob %q", path)
		}
		if info.IsDir() {
			return errors.Errorf("blob path %q is a directory", path)
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return errors.Wrapf(err, "resolve blob %q", path)
		}
		if _, ok := seen[abs]; ok {
			return nil
		}
		seen[abs] = struct{}{}
		out = append(out, abs)
		return nil
	}

	for _, path := range paths {
		if err := add(path); err != nil {
			return nil, err
		}
	}
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, errors.Wrapf(err, "read blob dir %q", dir)
		}
		var names []string
		for _, entry := range entries {
			if entry.Type().IsRegular() && isSha256Hex(entry.Name()) {
				names = append(names, entry.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			if err := add(filepath.Join(dir, name)); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func filterArtifactBlobPaths(paths []string, referenced map[digest.Digest]struct{}) []string {
	if len(referenced) == 0 {
		return nil
	}
	filtered := paths[:0]
	for _, path := range paths {
		dgst, ok := artifactBlobDigestFromPath(path)
		if !ok {
			// Preserve compatibility with explicitly supplied, non-digest-named
			// blobs. describeArtifactBlob hashes them before the final filter.
			filtered = append(filtered, path)
			continue
		}
		if _, ok := referenced[dgst]; ok {
			filtered = append(filtered, path)
		}
	}
	return filtered
}

func describeArtifactBlob(path string) (ocispec.Descriptor, nydus.BlobMetaFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return ocispec.Descriptor{}, nydus.BlobMetaFile{}, errors.Wrap(err, "open blob")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return ocispec.Descriptor{}, nydus.BlobMetaFile{}, errors.Wrap(err, "stat blob")
	}

	dgst, ok := artifactBlobDigestFromPath(path)
	if !ok {
		digester := digest.SHA256.Digester()
		if _, err := io.Copy(digester.Hash(), f); err != nil {
			return ocispec.Descriptor{}, nydus.BlobMetaFile{}, errors.Wrap(err, "hash non-digest-named blob")
		}
		dgst = digester.Digest()
	}

	meta, err := os.ReadFile(path + ".blob.meta")
	if errors.Is(err, os.ErrNotExist) {
		meta, err = nydus.ExtractBlobMeta(f, info.Size())
	}
	if err != nil {
		return ocispec.Descriptor{}, nydus.BlobMetaFile{}, errors.Wrap(err, "read blob metadata")
	}
	desc := ocispec.Descriptor{
		MediaType: nydus.MediaTypeNydusBlob,
		Digest:    dgst,
		Size:      info.Size(),
		Annotations: map[string]string{
			nydus.LayerAnnotationUncompressed: dgst.String(),
			nydus.LayerAnnotationNydusBlob:    "true",
		},
	}
	return desc, nydus.BlobMetaFile{Name: desc.Digest.Encoded() + ".blob.meta", Data: meta}, nil
}

func artifactBlobDigestFromPath(path string) (digest.Digest, bool) {
	name := filepath.Base(path)
	if !isSha256Hex(name) {
		return "", false
	}
	dgst, err := digest.Parse("sha256:" + name)
	return dgst, err == nil
}

func isSha256Hex(name string) bool {
	if len(name) != 64 || strings.Contains(name, ".") {
		return false
	}
	_, err := digest.Parse("sha256:" + name)
	return err == nil
}
