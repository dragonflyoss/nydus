// Package oci reads and writes OCI image structures (manifests, indexes,
// configs, layer blobs) in a containerd content store.
package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/platforms"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
)

// ResolveManifest returns the manifest descriptor for the requested platform.
// If rootDesc is already a manifest it is returned as-is; an index is resolved
// to its most specific matching manifest entry, skipping non-manifest entries
// and ignored manifests.
func ResolveManifest(ctx context.Context, cs content.Store, rootDesc ocispec.Descriptor, platformMC platforms.MatchComparer) (ocispec.Descriptor, error) {
	if images.IsManifestType(rootDesc.MediaType) {
		return rootDesc, nil
	}

	if !images.IsIndexType(rootDesc.MediaType) {
		return ocispec.Descriptor{}, errors.Errorf("unsupported root media type %q", rootDesc.MediaType)
	}

	var index ocispec.Index
	if err := ReadJSON(ctx, cs, rootDesc, &index); err != nil {
		return ocispec.Descriptor{}, errors.Wrap(err, "read index")
	}

	if len(index.Manifests) == 0 {
		return ocispec.Descriptor{}, errors.New("image index has no manifests")
	}

	var candidates []ocispec.Descriptor
	for _, m := range index.Manifests {
		if !images.IsManifestType(m.MediaType) || IsIgnoredManifest(m) {
			continue
		}

		if m.Platform == nil || platformMC.Match(*m.Platform) {
			candidates = append(candidates, m)
		}
	}

	if len(candidates) == 0 {
		return ocispec.Descriptor{}, errors.New("no manifest matches the requested platform")
	}

	// Prefer a manifest that names its platform, then the most specific platform.
	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.Platform == nil {
			continue
		}

		if best.Platform == nil || platformMC.Less(*c.Platform, *best.Platform) {
			best = c
		}
	}

	return best, nil
}

// IsIgnoredManifest reports whether desc in an image index points at content a
// nydus conversion leaves out: an OCI artifact such as a SOCI index, a buildkit
// attestation manifest, or a windows image that nydus can not run, refer to
// https://github.com/opencontainers/image-spec/blob/main/descriptor.md and
// https://github.com/moby/buildkit/blob/master/docs/attestations/attestation-storage.md.
func IsIgnoredManifest(desc ocispec.Descriptor) bool {
	return desc.ArtifactType != "" ||
		desc.Annotations["vnd.docker.reference.type"] == "attestation-manifest" ||
		(desc.Platform != nil && desc.Platform.OS == "windows")
}

// DropIgnoredManifests returns the index desc without its ignored manifests,
// whose references go stale once the image manifests are converted, refer to
// https://github.com/containerd/accelerated-container-image/blob/main/cmd/convertor/builder/builder.go.
// Other descriptors and indexes without ignored manifests are returned as is,
// and an index whose manifests are all ignored is rejected.
func DropIgnoredManifests(ctx context.Context, cs content.Store, desc ocispec.Descriptor) (ocispec.Descriptor, error) {
	if !images.IsIndexType(desc.MediaType) {
		return desc, nil
	}

	var index ocispec.Index
	if err := ReadJSON(ctx, cs, desc, &index); err != nil {
		return ocispec.Descriptor{}, errors.Wrap(err, "read index")
	}

	manifests := slices.DeleteFunc(slices.Clone(index.Manifests), IsIgnoredManifest)
	if len(manifests) == len(index.Manifests) {
		return desc, nil
	}

	if len(manifests) == 0 {
		return ocispec.Descriptor{}, errors.New("image index has no manifests to convert, only artifacts, attestations or windows images")
	}

	labels, err := Labels(ctx, cs, desc.Digest)
	if err != nil {
		return ocispec.Descriptor{}, err
	}

	// Renumber the manifest gc references after the removal.
	maps.DeleteFunc(labels, func(key, _ string) bool {
		return strings.HasPrefix(key, "containerd.io/gc.ref.content.m.")
	})
	for i, manifest := range manifests {
		labels[fmt.Sprintf("containerd.io/gc.ref.content.m.%d", i)] = manifest.Digest.String()
	}

	index.Manifests = manifests
	newDesc, err := WriteJSON(ctx, cs, index, desc, labels)
	if err != nil {
		return ocispec.Descriptor{}, errors.Wrap(err, "write index")
	}

	return *newDesc, nil
}

// ReadJSON reads desc from cs and unmarshals it into v.
func ReadJSON(ctx context.Context, cs content.Store, desc ocispec.Descriptor, v any) error {
	b, err := content.ReadBlob(ctx, cs, desc)
	if err != nil {
		return errors.Wrapf(err, "read blob %s", desc.Digest)
	}

	if err := json.Unmarshal(b, v); err != nil {
		return errors.Wrapf(err, "unmarshal %s", desc.Digest)
	}

	return nil
}

// Labels returns the content-store labels of the blob at dgst. The result is
// never nil, so callers can extend it without a nil check.
func Labels(ctx context.Context, cs content.Store, dgst digest.Digest) (map[string]string, error) {
	info, err := cs.Info(ctx, dgst)
	if err != nil {
		return nil, errors.Wrapf(err, "stat content %s", dgst)
	}

	if info.Labels == nil {
		return map[string]string{}, nil
	}

	return info.Labels, nil
}
