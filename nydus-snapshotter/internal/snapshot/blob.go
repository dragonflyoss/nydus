/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

// ListCommittedBlobs returns the IDs of the blobs referenced by committed
// Nydus Bootstrap Layers.
func (s *snapshotter) ListCommittedBlobs(ctx context.Context) (map[string]struct{}, error) {
	var bootstrapDirs []string
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		err := storage.WalkInfo(ctx, func(ctx context.Context, info snapshots.Info) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			if info.Kind != snapshots.KindCommitted || !labels(info.Labels).isNydusBootstrap() {
				return nil
			}

			snapshotID, _, _, err := storage.GetInfo(ctx, info.Name)
			if err != nil {
				return err
			}

			bootstrapDirs = append(bootstrapDirs, s.snapshotFSDir(snapshotID))
			return nil
		})
		// A fresh metastore has no snapshots bucket yet.
		if errdefs.IsNotFound(err) {
			return nil
		}

		return err
	}); err != nil {
		return nil, err
	}

	blobs := make(map[string]struct{})
	for _, dir := range bootstrapDirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// A Nydus Bootstrap Layer without a readable image dir never starts a
		// daemon, and must not stop GC of every other blob.
		bootstrapLayer, err := nydusfs.NewBootstrapLayer(dir)
		if err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("skip unreadable bootstrap layer")
			continue
		}

		blobIDs, err := bootstrapLayer.Blobs()
		if err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("skip unreadable bootstrap layer")
			continue
		}

		for _, blobID := range blobIDs {
			blobs[blobID] = struct{}{}
		}
	}

	return blobs, nil
}
