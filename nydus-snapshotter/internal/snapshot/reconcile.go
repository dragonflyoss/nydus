/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"cmp"
	"context"
	"time"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

// reconcileInterval is the interval of reconciliation passes besides cleanups,
// which also catches daemons that exited on their own.
const reconcileInterval = time.Minute

// Run reconciles daemons on every cleanup and tick until ctx is done. The
// first pass reconciles what a restart or reboot left behind.
func (s *snapshotter) Run(ctx context.Context) {
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()

	for ctx.Err() == nil {
		// Bound a pass by the interval; what it leaves the next one picks up.
		// A pass that shutdown cut short is no failure.
		reconcileCtx, cancel := context.WithTimeout(ctx, reconcileInterval)
		if err := s.fileSystem.ReconcileDaemons(reconcileCtx, s.listImages); err != nil && ctx.Err() == nil {
			log.G(ctx).WithError(err).Error("reconcile daemons")
		}
		cancel()

		select {
		case <-ctx.Done():
			return
		case <-s.reconcile:
		case <-ticker.C:
		}
	}
}

// listImages returns the state (image reference and whether any active or view
// snapshot still uses it) of every Nydus Bootstrap Layer keyed by chain ID, in
// every namespace. It walks the metastore once, retaining only parent links
// and bootstrap chain IDs rather than full snapshot label maps.
//
//	[1] walk BoltDB metadata.db once
//	    active/view snapshot ─▶ collect info.Parent
//	    Nydus Bootstrap      ─▶ map name ─▶ chainID ("sha256:a1b2...") & TargetRefLabel
//
//	[2] climb parent links from each active/view snapshot
//	    container-active ─▶ oci-upper-layer ─▶ nydus-bootstrap (sha256:a1b2...) ─▶ Used = true
func (s *snapshotter) listImages(ctx context.Context) (map[string]nydusfs.ImageState, error) {
	parentByName := make(map[string]string)
	bootstrapChainByName := make(map[string]string)
	images := make(map[string]nydusfs.ImageState)
	var activeParents []string
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		err := storage.WalkInfo(ctx, func(ctx context.Context, info snapshots.Info) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			if info.Parent != "" {
				parentByName[info.Name] = info.Parent
				if info.Kind != snapshots.KindCommitted {
					activeParents = append(activeParents, info.Parent)
				}
			}

			if labels(info.Labels).isNydusBootstrap() {
				if chainID := info.Labels[labelSnapshotRef]; chainID != "" {
					bootstrapChainByName[info.Name] = chainID

					// WalkInfo visits keys in deterministic byte order; keep
					// the first non-empty image reference seen for a chain ID.
					state := images[chainID]
					state.Ref = cmp.Or(state.Ref, info.Labels[snapshotters.TargetRefLabel])
					images[chainID] = state
				}
			}

			return nil
		})

		if errdefs.IsNotFound(err) {
			return nil
		}

		return err
	}); err != nil {
		return nil, err
	}

	for _, parentName := range activeParents {
		// A parent that is gone maps to the empty string, which ends the chain.
		for name := parentName; name != ""; name = parentByName[name] {
			if chainID, ok := bootstrapChainByName[name]; ok {
				state := images[chainID]
				state.Used = true
				images[chainID] = state
				break
			}
		}
	}

	return images, nil
}
