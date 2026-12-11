/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

const (
	// labelSnapshotRef is the chain ID the unpacker prepares a layer for, a
	// private constant of containerd's unpacker before v2.4.
	labelSnapshotRef = "containerd.io/snapshot.ref"

	// labelNydusBlob marks a Nydus Data Layer, set by nydusify, refer to
	// nydusify/pkg/nydus/constants.go.
	labelNydusBlob = "containerd.io/snapshot/nydus-blob"

	// labelNydusBootstrap marks a Nydus Bootstrap Layer, set by nydusify.
	labelNydusBootstrap = "containerd.io/snapshot/nydus-bootstrap"

	// labelNydusFSVersion is the nydus format of a Nydus Bootstrap Layer.
	labelNydusFSVersion = "containerd.io/snapshot/nydus-fs-version"

	// labelNydusPrefetch overrides the daemon's prefetch scope, set at pull.
	labelNydusPrefetch = "containerd.io/snapshot/nydus-prefetch"

	// labelTrue is the value of a set boolean label.
	labelTrue = "true"
)

// remoteLabels are the labels that make a snapshot a Nydus Layer. They are
// honoured on unpack keys only and dropped from every other key, so neither
// container labels nor the commit of a container snapshot can forge a Nydus
// Layer.
var remoteLabels = []string{labelNydusBlob, labelNydusBootstrap, labelNydusFSVersion, labelNydusPrefetch}

// isUnpackKey reports whether containerd's unpacker created a backend snapshot
// key, see remoteLabels: the unpacker prefixes the key with "extract-" and sets
// labelSnapshotRef. Neither alone proves it, as a client may name its own key
// alike and a pod annotation may set the label; CRI names keys by ID, so a pod
// sets no "extract-" key. containerd's metadata store prefixes keys with
// <namespace>/<id>/.
func isUnpackKey(key string, snapLabels map[string]string) bool {
	if _, ok := snapLabels[labelSnapshotRef]; !ok {
		return false
	}

	if parts := strings.SplitN(key, "/", 3); len(parts) == 3 {
		key = parts[2]
	}

	return strings.HasPrefix(key, snapshots.UnpackKeyPrefix+"-")
}

// labels are the labels of a snapshot.
type labels map[string]string

// isNydusBlob reports whether the labels mark a Nydus Data Layer.
func (l labels) isNydusBlob() bool {
	return l[labelNydusBlob] == labelTrue
}

// isNydusBootstrap reports whether the labels mark a Nydus Bootstrap Layer.
func (l labels) isNydusBootstrap() bool {
	return l[labelNydusBootstrap] == labelTrue
}

// validateFSVersion returns an error unless the labels name the nydus format
// this snapshotter serves.
func (l labels) validateFSVersion() error {
	if version := l[labelNydusFSVersion]; version != nydusfs.Version {
		return fmt.Errorf("nydus image format %s=%q is not supported, convert the image with nydusify v3: %w", labelNydusFSVersion, version, errdefs.ErrNotImplemented)
	}

	return nil
}

// prefetchScope returns the prefetch scope a bootstrap's labels ask for, ""
// for the configured default.
func (l labels) prefetchScope() (string, error) {
	scope, ok := l[labelNydusPrefetch]
	if !ok {
		return "", nil
	}

	if !slices.Contains(config.NydusdPrefetchScopes, scope) {
		return "", fmt.Errorf("label %s=%q, want one of %s: %w", labelNydusPrefetch, scope, strings.Join(config.NydusdPrefetchScopes, ", "), errdefs.ErrInvalidArgument)
	}

	return scope, nil
}

// rootIDPair returns the host uid and gid container root maps to under the
// uid/gid mapping labels of a user namespace, and whether the labels are set.
// The format is containerd's, "<container id>:<host id>:<size>" ranges joined
// by commas.
func (l labels) rootIDPair() (uid, gid int, ok bool, err error) {
	_, hasUID := l[snapshots.LabelSnapshotUIDMapping]
	_, hasGID := l[snapshots.LabelSnapshotGIDMapping]
	if !hasUID && !hasGID {
		return 0, 0, false, nil
	}

	uid, err = l.rootID(snapshots.LabelSnapshotUIDMapping)
	if err != nil {
		return 0, 0, false, err
	}

	gid, err = l.rootID(snapshots.LabelSnapshotGIDMapping)
	if err != nil {
		return 0, 0, false, err
	}

	return uid, gid, true, nil
}

// rootID returns the host ID container root maps to under the
// "<container id>:<host id>:<size>" ranges of label key, 0 when the label is
// empty.
func (l labels) rootID(key string) (int, error) {
	mapping := l[key]
	if mapping == "" {
		return 0, nil
	}

	rootID := -1
	for entry := range strings.SplitSeq(mapping, ",") {
		parts := strings.Split(entry, ":")
		if len(parts) != 3 {
			return 0, fmt.Errorf("label %s: parse id mapping %q: %w", key, entry, errdefs.ErrInvalidArgument)
		}

		var fields [3]uint64
		for i, part := range parts {
			value, err := strconv.ParseUint(part, 10, 32)
			if err != nil || value == math.MaxUint32 {
				return 0, fmt.Errorf("label %s: parse id mapping %q: %w", key, entry, errdefs.ErrInvalidArgument)
			}

			fields[i] = value
		}

		if rootID < 0 && fields[0] == 0 && fields[2] > 0 {
			rootID = int(fields[1])
		}
	}

	if rootID < 0 {
		return 0, fmt.Errorf("label %s: id mapping %q does not map container root: %w", key, mapping, errdefs.ErrInvalidArgument)
	}

	return rootID, nil
}

// dropIDMap removes the uid/gid mapping labels from a snapshot of an unpack
// key, which image annotations could otherwise set on containerd 1.6.
func (l labels) dropIDMap() {
	delete(l, snapshots.LabelSnapshotUIDMapping)
	delete(l, snapshots.LabelSnapshotGIDMapping)
}

// dropRemote removes remoteLabels from a snapshot whose key is not an unpack
// key.
func (l labels) dropRemote() {
	for _, label := range remoteLabels {
		delete(l, label)
	}
}
