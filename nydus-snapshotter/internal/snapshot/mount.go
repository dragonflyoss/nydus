/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/errdefs"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

// mountKind classifies a snapshot for mounting, matching the Snapshot Types
// table on snapshotter.
type mountKind int

const (
	// mountKindUnknown is the invalid zero value.
	mountKindUnknown mountKind = iota

	// mountKindUnpackingNydusDataLayer is an active unpack snapshot labelled
	// with nydus-blob, bind-mounted onto its own fs directory.
	mountKindUnpackingNydusDataLayer

	// mountKindUnpackingNydusBootstrapLayer is an active unpack snapshot
	// labelled with nydus-bootstrap, bind-mounted onto its own fs directory
	// so containerd unpacks image/image.boot and *.blob.meta.
	mountKindUnpackingNydusBootstrapLayer

	// mountKindUnpackingOCILayer is an active unpack snapshot for an OCI
	// layer, mounted writable over its committed OCI parent layers.
	mountKindUnpackingOCILayer

	// mountKindNydusContainer is an active container snapshot above a Nydus
	// Bootstrap Layer, mounted writable over upper OCI layers and nydusd.
	mountKindNydusContainer

	// mountKindNydusReadOnlyView is a read-only view snapshot above a Nydus
	// Bootstrap Layer, mounted read-only over upper OCI layers and nydusd.
	mountKindNydusReadOnlyView

	// mountKindOCIContainer is an active container snapshot with only OCI
	// parent layers, mounted writable over all parent fs directories.
	mountKindOCIContainer

	// mountKindOCIReadOnlyView is a read-only view snapshot with only OCI
	// parent layers, mounted read-only over all parent fs directories.
	mountKindOCIReadOnlyView

	// mountKindUnlabelledNydusChain is a snapshot whose parents contain a
	// Nydus Data Layer without a labelled Nydus Bootstrap Layer (error).
	mountKindUnlabelledNydusChain
)

// String returns the human-readable name of mountKind.
func (m mountKind) String() string {
	switch m {
	case mountKindUnpackingNydusDataLayer:
		return "unpacking_nydus_data_layer"
	case mountKindUnpackingNydusBootstrapLayer:
		return "unpacking_nydus_bootstrap_layer"
	case mountKindUnpackingOCILayer:
		return "unpacking_oci_layer"
	case mountKindNydusContainer:
		return "nydus_container"
	case mountKindNydusReadOnlyView:
		return "nydus_read_only_view"
	case mountKindOCIContainer:
		return "oci_container"
	case mountKindOCIReadOnlyView:
		return "oci_read_only_view"
	case mountKindUnlabelledNydusChain:
		return "unlabelled_nydus_chain"
	default:
		return fmt.Sprintf("unknown(%d)", int(m))
	}
}

// mountSpec describes how a snapshot should be mounted.
type mountSpec struct {
	// kind is the resolved mountKind from the Snapshot Types table.
	kind mountKind

	// lowerDirs are the OCI parent fs directories to stack below this
	// snapshot, immediate parent first. For Nydus snapshots this holds only
	// the OCI layers above bootstrap; for Unpacking Nydus Layers it is nil.
	lowerDirs []string

	// bootstrap is the Nydus Bootstrap Layer when kind is
	// mountKindNydusContainer or mountKindNydusReadOnlyView.
	bootstrap layer

	// unlabelledBlob is the first Nydus Data Layer when kind is
	// mountKindUnlabelledNydusChain.
	unlabelledBlob layer
}

// layer is a parent snapshot with its info.
type layer struct {
	// id is the snapshot ID, the name of its directory.
	id string

	// info is the snapshot info holding its labels.
	info snapshots.Info
}

// resolveActiveMounts resolves the mountSpec of a KindActive snapshot and
// builds its writable mounts. A Nydus image's chain is cut at its Nydus
// Bootstrap Layer: the daemon's mount replaces the bootstrap and data layers.
//
// Example Nydus container with one OCI layer (snapshot 12) over a Nydus base
// image (chainID = "a1b2c3..."), active container snapshot 15:
//
//	overlay
//	  ├─ lowerdir = /var/lib/nydus-snapshotter/snapshots/12/fs:/var/lib/nydus-snapshotter/nydusd/a1b2c3.../mnt
//	  ├─ upperdir = /var/lib/nydus-snapshotter/snapshots/15/fs
//	  └─ workdir  = /var/lib/nydus-snapshotter/snapshots/15/work
//
//	[1] resolveMountSpec ─▶ mountSpec (kind matches Snapshot Types table)
//
//	[2] dispatch by spec.kind:
//	    Unpacking Nydus Data/Bootstrap Layer ─▶ rw bind-mount <root_dir>/snapshots/<id>/fs
//	    Nydus Container                      ─▶ mountNydusImage ─▶ rw overlay([OCI..., nydusd/mnt])
//	    Unlabelled Nydus Chain               ─▶ ErrFailedPrecondition
//	    Unpacking OCI / OCI Container        ─▶ rw overlay over all parent fs dirs
func (s *snapshotter) resolveActiveMounts(ctx context.Context, snap storage.Snapshot, info snapshots.Info) ([]mount.Mount, error) {
	spec, err := s.resolveMountSpec(ctx, snap, info)
	if err != nil {
		return nil, err
	}

	switch spec.kind {
	case mountKindUnpackingNydusDataLayer, mountKindUnpackingNydusBootstrapLayer:
		// Only empty data layers sit below an Unpacking Nydus Layer, so bind
		// its own directory instead of stacking empty lower dirs.
		return s.buildActiveMounts(snap, nil), nil
	case mountKindNydusContainer:
		// Cut the chain at the Nydus Bootstrap Layer and replace it + data
		// layers with nydusd's mountpoint.
		mountpoint, err := s.mountNydusImage(ctx, spec.bootstrap)
		if err != nil {
			return nil, err
		}

		return s.buildActiveMounts(snap, append(spec.lowerDirs, mountpoint)), nil
	case mountKindUnlabelledNydusChain:
		// Nydus Data Layers exist without a labelled Nydus Bootstrap Layer
		// (Image.Unpack, CRI's fallback unpack, image volumes), so the
		// container would start on a rootfs holding only image/image.boot.
		return nil, fmt.Errorf("snapshot %s is a nydus data layer without a labelled bootstrap, remove the image and pull it through CRI again: %w", spec.unlabelledBlob.info.Name, errdefs.ErrFailedPrecondition)
	case mountKindUnpackingOCILayer, mountKindOCIContainer:
		return s.buildActiveMounts(snap, spec.lowerDirs), nil
	default:
		return nil, fmt.Errorf("unexpected active mount kind %s: %w", spec.kind, errdefs.ErrFailedPrecondition)
	}
}

// buildActiveMounts builds the writable mounts for a KindActive snapshot over
// lower dirs, top first.
func (s *snapshotter) buildActiveMounts(snap storage.Snapshot, lowers []string) []mount.Mount {
	if len(lowers) == 0 {
		// No lower dir (bottom layer or Unpacking Nydus Layer): rw bind its own fs dir.
		return []mount.Mount{{
			Type:    "bind",
			Source:  s.snapshotFSDir(snap.ID),
			Options: []string{"rw", "rbind"},
		}}
	}

	options := append([]string{
		"workdir=" + s.snapshotWorkDir(snap.ID),
		"upperdir=" + s.snapshotFSDir(snap.ID),
		"lowerdir=" + strings.Join(lowers, ":"),
	}, s.mountOptions...)
	return []mount.Mount{{
		Type:    "overlay",
		Source:  "overlay",
		Options: options,
	}}
}

// resolveViewMounts resolves the mountSpec of a KindView snapshot and builds
// its read-only mounts. A Nydus image's chain is cut at its Nydus Bootstrap
// Layer: the daemon's mount replaces the bootstrap and data layers.
//
//	[1] resolveMountSpec ─▶ mountSpec (kind matches Snapshot Types table)
//
//	[2] dispatch by spec.kind:
//	    Nydus Read-Only View   ─▶ mountNydusImage ─▶ ro bind/overlay([OCI..., nydusd/mnt])
//	    Unlabelled Nydus Chain ─▶ ErrFailedPrecondition
//	    OCI Read-Only View     ─▶ ro bind/overlay over all parent fs dirs
func (s *snapshotter) resolveViewMounts(ctx context.Context, snap storage.Snapshot, info snapshots.Info) ([]mount.Mount, error) {
	spec, err := s.resolveMountSpec(ctx, snap, info)
	if err != nil {
		return nil, err
	}

	switch spec.kind {
	case mountKindNydusReadOnlyView:
		// Cut the chain at the Nydus Bootstrap Layer and mount read-only over
		// nydusd's mountpoint.
		mountpoint, err := s.mountNydusImage(ctx, spec.bootstrap)
		if err != nil {
			return nil, err
		}

		return s.buildViewMounts(snap, append(spec.lowerDirs, mountpoint)), nil
	case mountKindUnlabelledNydusChain:
		// Nydus Data Layers exist without a labelled Nydus Bootstrap Layer
		// (Image.Unpack, CRI's fallback unpack, image volumes), so the
		// view would see a rootfs holding only image/image.boot.
		return nil, fmt.Errorf("snapshot %s is a nydus data layer without a labelled bootstrap, remove the image and pull it through CRI again: %w", spec.unlabelledBlob.info.Name, errdefs.ErrFailedPrecondition)
	case mountKindOCIReadOnlyView:
		return s.buildViewMounts(snap, spec.lowerDirs), nil
	default:
		return nil, fmt.Errorf("unexpected view mount kind %s: %w", spec.kind, errdefs.ErrFailedPrecondition)
	}
}

// buildViewMounts builds the read-only mounts for a KindView snapshot over
// lower dirs, top first.
func (s *snapshotter) buildViewMounts(snap storage.Snapshot, lowers []string) []mount.Mount {
	switch len(lowers) {
	case 0:
		// No lower dir: ro bind its own fs dir.
		return []mount.Mount{{
			Type:    "bind",
			Source:  s.snapshotFSDir(snap.ID),
			Options: []string{"ro", "rbind"},
		}}
	case 1:
		// Single lower dir (e.g. pure Nydus Read-Only View): overlayfs refuses
		// a single lower dir with no upperdir, so use ro bind.
		return []mount.Mount{{
			Type:    "bind",
			Source:  lowers[0],
			Options: []string{"ro", "rbind"},
		}}
	default:
		// Multiple lower dirs: ro overlay (no upperdir/workdir).
		options := append([]string{
			"lowerdir=" + strings.Join(lowers, ":"),
		}, s.mountOptions...)
		return []mount.Mount{{
			Type:    "overlay",
			Source:  "overlay",
			Options: options,
		}}
	}
}

// mountNydusImage ensures the daemon serving the image of a Nydus Bootstrap
// Layer and returns its mountpoint.
func (s *snapshotter) mountNydusImage(ctx context.Context, bootstrap layer) (string, error) {
	bootstrapLabels := labels(bootstrap.info.Labels)
	if err := bootstrapLabels.validateFSVersion(); err != nil {
		return "", err
	}

	chainID := bootstrapLabels[labelSnapshotRef]
	if chainID == "" {
		return "", fmt.Errorf("bootstrap snapshot %s has no %s label: %w", bootstrap.info.Name, labelSnapshotRef, errdefs.ErrFailedPrecondition)
	}

	ref := bootstrapLabels[snapshotters.TargetRefLabel]
	if ref == "" {
		return "", fmt.Errorf("bootstrap snapshot %s has no %s label, set disable_snapshot_annotations = false in containerd's CRI config and pull the image again: %w", bootstrap.info.Name, snapshotters.TargetRefLabel, errdefs.ErrFailedPrecondition)
	}

	scope, err := bootstrapLabels.prefetchScope()
	if err != nil {
		return "", err
	}

	return s.fileSystem.MountImage(ctx, &nydusfs.Image{
		ChainID:       chainID,
		Ref:           ref,
		SnapshotFSDir: s.snapshotFSDir(bootstrap.id),
		PrefetchScope: scope,
	})
}

// resolveMountSpec determines how snap should be mounted and loads its parent
// chain when needed.
func (s *snapshotter) resolveMountSpec(ctx context.Context, snap storage.Snapshot, info snapshots.Info) (mountSpec, error) {
	isUnpack := snap.Kind == snapshots.KindActive && labels(info.Labels).isUnpackKey(info.Name)
	if isUnpack {
		snapLabels := labels(info.Labels)
		switch {
		case snapLabels.isNydusBlob():
			return mountSpec{kind: mountKindUnpackingNydusDataLayer}, nil
		case snapLabels.isNydusBootstrap():
			return mountSpec{kind: mountKindUnpackingNydusBootstrapLayer}, nil
		}
	}

	// Read the parent chain (immediate parent first) in a separate read
	// transaction: parents cannot change while a child exists, and
	// createSnapshot's write transaction stays short.
	parentLayers := make([]layer, 0, len(snap.ParentIDs))
	parentDirs := make([]string, 0, len(snap.ParentIDs))
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		name := info.Parent
		for _, id := range snap.ParentIDs {
			_, parent, _, err := storage.GetInfo(ctx, name)
			if err != nil {
				return fmt.Errorf("get parent %s: %w", name, err)
			}

			parentLayers = append(parentLayers, layer{id: id, info: parent})
			parentDirs = append(parentDirs, s.snapshotFSDir(id))
			name = parent.Parent
		}

		return nil
	}); err != nil {
		return mountSpec{}, err
	}

	if idx := slices.IndexFunc(parentLayers, func(parent layer) bool {
		return labels(parent.info.Labels).isNydusBootstrap()
	}); idx >= 0 {
		kind := mountKindNydusContainer
		if snap.Kind == snapshots.KindView {
			kind = mountKindNydusReadOnlyView
		}

		return mountSpec{
			kind:      kind,
			lowerDirs: parentDirs[:idx:idx],
			bootstrap: parentLayers[idx],
		}, nil
	}

	if idx := slices.IndexFunc(parentLayers, func(parent layer) bool {
		return labels(parent.info.Labels).isNydusBlob()
	}); idx >= 0 {
		return mountSpec{
			kind:           mountKindUnlabelledNydusChain,
			unlabelledBlob: parentLayers[idx],
		}, nil
	}

	kind := mountKindOCIContainer
	switch {
	case isUnpack:
		kind = mountKindUnpackingOCILayer
	case snap.Kind == snapshots.KindView:
		kind = mountKindOCIReadOnlyView
	}

	return mountSpec{kind: kind, lowerDirs: parentDirs}, nil
}
