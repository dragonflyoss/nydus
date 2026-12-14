/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/errdefs"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

// FindNydusImage returns the nydus image whose committed Nydus Bootstrap Layer
// has one of chainIDs, the chain IDs of an image's layers. The caller sets its
// reference.
func (s *snapshotter) FindNydusImage(ctx context.Context, chainIDs []string) (*nydusfs.Image, error) {
	var image *nydusfs.Image
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		err := storage.WalkInfo(ctx, func(ctx context.Context, info snapshots.Info) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			snapLabels := labels(info.Labels)
			if info.Kind != snapshots.KindCommitted || !snapLabels.isNydusBootstrap() {
				return nil
			}

			chainID := snapLabels[labelSnapshotRef]
			if !slices.Contains(chainIDs, chainID) {
				return nil
			}

			if err := snapLabels.validateFSVersion(); err != nil {
				return err
			}

			snapshotID, _, _, err := storage.GetInfo(ctx, info.Name)
			if err != nil {
				return err
			}

			image = &nydusfs.Image{ChainID: chainID, SnapshotFSDir: s.snapshotFSDir(snapshotID)}
			return fs.SkipAll
		})

		// A fresh metastore has no snapshots bucket yet; fs.SkipAll ends the scan early.
		if errdefs.IsNotFound(err) || errors.Is(err, fs.SkipAll) {
			return nil
		}

		return err
	}); err != nil {
		return nil, err
	}

	if image == nil {
		return nil, fmt.Errorf("no layer of the image is a nydus bootstrap layer this snapshotter unpacked: %w", errdefs.ErrNotFound)
	}

	return image, nil
}
