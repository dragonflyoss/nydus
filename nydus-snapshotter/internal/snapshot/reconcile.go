/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"time"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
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
		if err := s.fileSystem.ReconcileDaemons(reconcileCtx, s.listUsedImages); err != nil && ctx.Err() == nil {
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

// listUsedImages returns the chain IDs of the Nydus Bootstrap Layers below any
// active or view snapshot (Nydus Container or Nydus Read-Only View), in every
// namespace. It walks the metastore once.
func (s *snapshotter) listUsedImages(ctx context.Context) (map[string]struct{}, error) {
	snapshotsByName := make(map[string]snapshots.Info)
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		err := storage.WalkInfo(ctx, func(_ context.Context, info snapshots.Info) error {
			snapshotsByName[info.Name] = info
			return nil
		})

		if errdefs.IsNotFound(err) {
			return nil
		}

		return err
	}); err != nil {
		return nil, err
	}

	usedChainIDs := make(map[string]struct{})
	for _, info := range snapshotsByName {
		if info.Kind == snapshots.KindCommitted {
			continue
		}

		// A parent that is gone is the zero info, which ends the chain.
		for parentName := info.Parent; parentName != ""; parentName = snapshotsByName[parentName].Parent {
			if parent := snapshotsByName[parentName]; labels(parent.Labels).isNydusBootstrap() {
				if chainID := parent.Labels[labelSnapshotRef]; chainID != "" {
					usedChainIDs[chainID] = struct{}{}
				}

				break
			}
		}
	}

	return usedChainIDs, nil
}
