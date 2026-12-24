/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/snapshot_mock.go -package mocks -source snapshot.go

// Package snapshot is the containerd remote snapshotter: containerd's overlay
// snapshotter for OCI Layers, plus remote Nydus Layers served by one nydusd
// daemon per image, refer to
// https://github.com/containerd/containerd/blob/v2.2.10/plugins/snapshots/overlay/overlay.go
// and https://github.com/containerd/containerd/blob/main/docs/snapshotters/remote-snapshotter.md.
package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/containerd/v2/plugins/snapshots/overlay/overlayutils"
	"github.com/containerd/continuity/fs"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	bolt "go.etcd.io/bbolt"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

const (
	// snapshotsDirName is the directory of snapshot directories under the
	// root.
	snapshotsDirName = "snapshots"

	// fsDirName is the layer or upper directory of a snapshot.
	fsDirName = "fs"

	// workDirName is the overlayfs work directory of an active snapshot.
	workDirName = "work"

	// metadataFileName is this snapshotter's own bbolt snapshot metadata file
	// under rootDir (separate from containerd's meta.db).
	metadataFileName = "metadata.db"

	// metadataOpenTimeout bounds waiting for another process's lock on the
	// metadata store.
	metadataOpenTimeout = 10 * time.Second

	// metadataNoFreelistSync skips syncing bbolt's freelist on every commit,
	// as containerd's own meta.db does (plugins/metadata/plugin.go): bbolt
	// rebuilds it on open.
	metadataNoFreelistSync = true

	// metadataInitialMmapSize pre-maps metadata.db so concurrent snapshot bursts
	// do not trigger repeated mmap remapping as the file grows.
	metadataInitialMmapSize = 16 << 20
)

// Snapshotter is containerd's Snapshotter and Cleaner, plus daemon
// reconciliation and bootstrap queries for cache GC and preheat.
type Snapshotter interface {
	// Snapshotter is the snapshot API containerd calls.
	snapshots.Snapshotter

	// Cleaner removes the directories of removed snapshots, on containerd's
	// garbage collection.
	snapshots.Cleaner

	// ListCommittedBlobs returns the IDs of the blobs referenced by committed
	// Nydus Bootstrap Layers.
	ListCommittedBlobs(ctx context.Context) (map[string]struct{}, error)

	// FindNydusImage returns the nydus image whose committed Nydus Bootstrap
	// Layer has one of chainIDs, the chain IDs of an image's layers. The caller
	// sets its reference.
	FindNydusImage(ctx context.Context, chainIDs []string) (*nydusfs.Image, error)

	// Run reconciles daemons on every cleanup and tick until ctx is done.
	Run(ctx context.Context)
}

// snapshotter is the Nydus Snapshotter: containerd's overlay snapshotter for
// OCI Layers, plus remote Nydus Layers served by one nydusd daemon per image.
//
// # Snapshot Types
//
// Committed image layers are either an OCI Layer (no nydus-* labels) or a
// Nydus Layer (Nydus Data Layer with nydus-blob="true", or Nydus Bootstrap
// Layer with nydus-bootstrap="true", nydus-fs-version="7", cri.image-ref).
// Active / View snapshots ("Unpacking Nydus Layer" covers both Nydus unpacks):
//
//	┌─────────────────────────────────┬───────────────────────────────────────────────────┬───────────────────────────────────────────────┐
//	│ Type (Entry, Kind)              │ Key / Labels / Parent                             │ Action                                        │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Unpacking Nydus Data Layer      │ key:    "k8s.io/1/extract-101 sha256:1111"        │ mkdir snapshots/<id>/{fs,work} + DB           │
//	│ (Prepare, KindActive)           │ labels: snapshot.ref="sha256:1111", nydus-blob    │ Commit ─▶ ErrAlreadyExists (containerd skips) │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Unpacking Nydus Bootstrap Layer │ key:    "k8s.io/3/extract-303 sha256:3333"        │ mkdir snapshots/<id>/{fs,work} + DB           │
//	│ (Prepare, KindActive)           │ labels: snapshot.ref, nydus-bootstrap, fs-ver="7" │ bind fs ─▶ containerd unpacks ─▶ Commit       │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Unpacking OCI Layer             │ key:    "k8s.io/1/extract-101 sha256:aaa1"        │ mkdir snapshots/<id>/{fs,work} + DB           │
//	│ (Prepare, KindActive)           │ labels: snapshot.ref="sha256:aaa1" (no nydus-*)   │ bind/overlay ─▶ containerd unpacks ─▶ Commit  │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Nydus Container                 │ key:    "k8s.io/4/container-nginx-1"              │ mkdir snapshots/<id>/{fs,work} + DB           │
//	│ (Prepare, KindActive)           │ parent: has nydus-bootstrap (dropRemote on key)   │ nydusd ─▶ rw overlay(nydusd/mnt, fs)          │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Nydus Read-Only View            │ key:    "k8s.io/5/view-nginx-1"                   │ mkdir snapshots/<id>/fs + DB                  │
//	│ (View, KindView)                │ parent: has nydus-bootstrap (dropRemote on key)   │ nydusd ─▶ ro bind(nydusd/mnt)/overlay         │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ OCI Container                   │ key:    "k8s.io/3/container-alpine-1"             │ mkdir snapshots/<id>/{fs,work} + DB           │
//	│ (Prepare, KindActive)           │ parent: OCI Layers only (dropRemote on key)       │ rw overlay(parent fs dirs, upper=fs)          │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ OCI Read-Only View              │ key:    "k8s.io/4/view-alpine-1"                  │ mkdir snapshots/<id>/fs + DB                  │
//	│ (View, KindView)                │ parent: OCI Layers only (dropRemote on key)       │ ro bind (1 lower) or ro overlay               │
//	├─────────────────────────────────┼───────────────────────────────────────────────────┼───────────────────────────────────────────────┤
//	│ Unlabelled Nydus Chain          │ key:    "k8s.io/4/container-bad-1"                │ Remove record ─▶ ErrFailedPrecondition        │
//	│ (error)                         │ parent: nydus-blob, no labelled bootstrap         │ (blocks rootfs with only image.boot)          │
//	└─────────────────────────────────┴───────────────────────────────────────────────────┴───────────────────────────────────────────────┘
//
// # Entrypoints
//
//	containerd ──▶ Prepare / View / Mounts       see Snapshot Types above
//	           ──▶ Commit / Stat / Update / Usage / Walk   metadata.db transactions
//	           ──▶ Remove / Cleanup              delete DB record; rm orphan dirs ─▶ wake reconcile
//	gc         ──▶ ListCommittedBlobs()          blob IDs of committed Nydus Bootstrap Layers
//	preheat    ──▶ FindNydusImage(chainIDs)      locate committed Nydus Bootstrap Layer
//	server     ──▶ Run(ctx) / Close()            reconcile daemons (1m / Cleanup); close metadata.db
//
// # Storage Layout
//
// metadata.db is managed by containerd's core/snapshots/storage.MetaStore
// (separate from containerd's meta.db):
//
//	<root_dir>/
//	├── snapshots/<id>/
//	│   ├── fs/                      layer rootfs, upperdir, or bootstrap image/
//	│   └── work/                    overlayfs workdir (KindActive only)
//	└── metadata.db (bbolt)
//	    └── v1/
//	        ├── snapshots/<key>/     id ─▶ snapshots/<id>/, kind (View|Active|Committed),
//	        │                        parent, createdat, updatedat, inodes, size, labels/
//	        └── parents/             <parentID>\x00<childID> ─▶ "" (blocks Remove with children)
type snapshotter struct {
	// rootDir is the root directory of snapshots and the metadata store.
	rootDir string

	// metaStore is this snapshotter's own bbolt snapshot metadata store at
	// <root_dir>/metadata.db (using containerd's storage.MetaStore library,
	// separate from containerd's meta.db).
	metaStore *storage.MetaStore

	// batcher coalesces concurrent metadata writes into shared bbolt
	// transactions.
	batcher *batcher

	// cleanupMu coordinates snapshot directory creation (RLock) with Cleanup's
	// orphan scan (Lock) so Cleanup never removes a temp dir before Rename.
	cleanupMu sync.RWMutex

	// mountOptions are the overlay mount options detected at start, as
	// containerd's overlay snapshotter does: userxattr and index=off.
	mountOptions []string

	// fileSystem serves the nydus images.
	fileSystem nydusfs.FileSystem

	// reconcile wakes the reconciliation loop; its buffer of one merges
	// wakeups into one pass.
	reconcile chan struct{}
}

// New returns a snapshotter. Snapshots and metadata live under rootDir, as
// with containerd's overlay snapshotter.
func New(rootDir string, fileSystem nydusfs.FileSystem) (Snapshotter, error) {
	if err := os.MkdirAll(filepath.Join(rootDir, snapshotsDirName), 0o700); err != nil {
		return nil, err
	}

	supportsDType, err := fs.SupportsDType(rootDir)
	if err != nil {
		return nil, err
	}

	if !supportsDType {
		return nil, fmt.Errorf("%s does not support d_type. If the backing filesystem is xfs, please reformat with ftype=1 to enable d_type support", rootDir)
	}

	metaStore, err := storage.NewMetaStore(filepath.Join(rootDir, metadataFileName), func(options *bolt.Options) error {
		options.Timeout = metadataOpenTimeout
		options.NoFreelistSync = metadataNoFreelistSync
		options.InitialMmapSize = metadataInitialMmapSize
		return nil
	})
	if err != nil {
		return nil, err
	}

	var mountOptions []string
	userxattr, err := overlayutils.NeedsUserXAttr(rootDir)
	if err != nil {
		log.L.WithError(err).Warnf("cannot detect whether \"userxattr\" option needs to be used, assuming to be %v", userxattr)
	}

	if userxattr {
		mountOptions = append(mountOptions, "userxattr")
	}

	if _, err := os.Stat("/sys/module/overlay/parameters/index"); err == nil {
		mountOptions = append(mountOptions, "index=off")
	}

	return &snapshotter{
		rootDir:      rootDir,
		metaStore:    metaStore,
		batcher:      newBatcher(metaStore),
		mountOptions: mountOptions,
		fileSystem:   fileSystem,
		reconcile:    make(chan struct{}, 1),
	}, nil
}

// Stat returns the info for an active or committed snapshot by name or key.
func (s *snapshotter) Stat(ctx context.Context, key string) (snapshots.Info, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationStat).Inc()
	var info snapshots.Info
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) (err error) {
		_, info, _, err = storage.GetInfo(ctx, key)
		return err
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationStat).Inc()
		return snapshots.Info{}, err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationStat).Observe(float64(time.Since(start).Milliseconds()))
	return info, nil
}

// Update updates the info of a snapshot.
func (s *snapshotter) Update(ctx context.Context, info snapshots.Info, fieldpaths ...string) (snapshots.Info, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationUpdate).Inc()
	var updatedInfo snapshots.Info
	if err := s.batcher.write(ctx, func(ctx context.Context) (err error) {
		updatedInfo, err = storage.UpdateInfo(ctx, info, fieldpaths...)
		return err
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationUpdate).Inc()
		return snapshots.Info{}, err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationUpdate).Observe(float64(time.Since(start).Milliseconds()))
	return updatedInfo, nil
}

// Usage returns the resources taken by a snapshot: the upper directory of an
// active one, the recorded usage of a committed one.
func (s *snapshotter) Usage(ctx context.Context, key string) (snapshots.Usage, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationUsage).Inc()
	var (
		id    string
		info  snapshots.Info
		usage snapshots.Usage
	)
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) (err error) {
		id, info, usage, err = storage.GetInfo(ctx, key)
		return err
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationUsage).Inc()
		return snapshots.Usage{}, err
	}

	if info.Kind == snapshots.KindActive {
		diskUsage, err := fs.DiskUsage(ctx, s.snapshotFSDir(id))
		if err != nil {
			metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationUsage).Inc()
			return snapshots.Usage{}, err
		}

		usage = snapshots.Usage(diskUsage)
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationUsage).Observe(float64(time.Since(start).Milliseconds()))
	return usage, nil
}

// Prepare creates an active snapshot. During pull+unpack, containerd calls
// Prepare BEFORE downloading or unpacking each layer (core/unpack/unpacker.go):
//
//	containerd pull+unpack per layer:
//	  Prepare(key, parent, opts) ─▶ fetch layer tar ─▶ diff.Apply (unpack) ─▶ Commit(chainID, key)
//	     └─ if Prepare returns ErrAlreadyExists & Stat(chainID) succeeds, fetch/Apply/Commit are skipped
//
// Snapshot state transitions:
//
//	Prepare (unpack) ──▶ KindActive ("k8s.io/1/extract-...") ──▶ Commit ──▶ KindCommitted ("sha256:...")
//	Prepare (run)    ──▶ KindActive ("k8s.io/4/container-1") ──▶ Remove (never committed)
//
// # Example 1: Nydus image (nginx:1.27-nydus = 2 Nydus Data Layers + 1 Nydus Bootstrap Layer)
//
//	[Unpacking Nydus Data Layer]  Layer 1 (60MB) ─▶ prepareRemoteSnapshot
//	  Prepare(key="k8s.io/1/extract-101 sha256:1111", parent="",
//	          labels={snapshot.ref:"sha256:1111", nydus-blob:"true"})
//	    ─▶ createSnapshot (snapshots/1/, KindActive) ─▶ Commit ("sha256:1111", KindCommitted)
//	    ─▶ return nil, ErrAlreadyExists ─▶ containerd skips fetch & unpack (0 bytes downloaded)
//
//	[Unpacking Nydus Data Layer]  Layer 2 (120MB) ─▶ prepareRemoteSnapshot
//	  Prepare(key="k8s.io/2/extract-202 sha256:2222", parent="sha256:1111",
//	          labels={snapshot.ref:"sha256:2222", nydus-blob:"true"})
//	    ─▶ empty KindCommitted "sha256:2222" (parent="sha256:1111") ─▶ ErrAlreadyExists (skipped)
//
//	[Unpacking Nydus Bootstrap Layer]  Layer 3 (1.5MB)
//	  Prepare(key="k8s.io/3/extract-303 sha256:3333", parent="sha256:2222",
//	          labels={snapshot.ref:"sha256:3333", nydus-bootstrap:"true", nydus-fs-version:"7"})
//	    ─▶ createSnapshot (snapshots/3/, KindActive) ─▶ bind-mount snapshots/3/fs
//	    ─▶ containerd fetches 1.5MB & unpacks image/image.boot + *.blob.meta
//	    ─▶ Commit ("sha256:3333", KindCommitted Nydus Bootstrap Layer)
//
//	[Nydus Container]  nginx-1
//	  Prepare(key="k8s.io/4/container-nginx-1", parent="sha256:3333", labels={})
//	    ─▶ createSnapshot (snapshots/4/, KindActive)
//	    ─▶ start/reuse nydusd-3333 ─▶ overlay(lower=nydusd/3333/mnt, upper=snapshots/4/fs)
//	       (reads lazy-load into cache/*.blob.data; writes go to snapshots/4/fs)
//
// # Example 2: Plain OCI image (alpine:3.19 = 2 OCI Layers)
//
//	[Unpacking OCI Layer]  Layer 1 (7MB)
//	  Prepare(key="k8s.io/1/extract-101 sha256:aaa1", parent="", labels={snapshot.ref:"sha256:aaa1"})
//	    ─▶ createSnapshot (snapshots/1/, KindActive) ─▶ bind-mount snapshots/1/fs
//	    ─▶ containerd fetches 7MB & unpacks /bin/sh ─▶ Commit ("sha256:aaa1", KindCommitted OCI Layer)
//
//	[Unpacking OCI Layer]  Layer 2 (1MB)
//	  Prepare(key="k8s.io/2/extract-202 sha256:bbb2", parent="sha256:aaa1", labels={snapshot.ref:"sha256:bbb2"})
//	    ─▶ createSnapshot (snapshots/2/, KindActive) ─▶ overlay(lower=snapshots/1/fs, upper=snapshots/2/fs)
//	    ─▶ containerd fetches 1MB & unpacks /etc/app.conf ─▶ Commit ("sha256:bbb2", KindCommitted OCI Layer)
//
//	[OCI Container]  alpine-1
//	  Prepare(key="k8s.io/3/container-alpine-1", parent="sha256:bbb2", labels={})
//	    ─▶ createSnapshot (snapshots/3/, KindActive)
//	    ─▶ overlay(lower=snapshots/2/fs:snapshots/1/fs, upper=snapshots/3/fs) (no nydusd/cache)
func (s *snapshotter) Prepare(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationPrepare).Inc()
	var info snapshots.Info
	for _, opt := range opts {
		if err := opt(&info); err != nil {
			metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare).Inc()
			return nil, err
		}
	}

	// Commit an Unpacking Nydus Data Layer immediately when containerd's
	// unpacker prepares it: isUnpackKey confirms an unpack workspace whose
	// labelSnapshotRef names the target chainID to commit (blocking forged
	// labels on container keys), and isNydusBlob marks a Nydus Data Layer
	// rather than a Nydus Bootstrap Layer or an OCI Layer.
	if labels(info.Labels).isUnpackKey(key) && labels(info.Labels).isNydusBlob() {
		if err := s.prepareRemoteSnapshot(ctx, key, parent, info.Labels[labelSnapshotRef], opts); err != nil {
			// ErrAlreadyExists on an Unpacking Nydus Data Layer is containerd's
			// remote snapshot protocol signalling to skip downloading the layer.
			if errdefs.IsAlreadyExists(err) {
				metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationPrepare).Observe(float64(time.Since(start).Milliseconds()))
				return nil, err
			}

			metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare).Inc()
			return nil, err
		}

		metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationPrepare).Observe(float64(time.Since(start).Milliseconds()))
		return nil, nil
	}

	// Fetch the registry token while containerd downloads the Nydus Bootstrap
	// Layer, which it starts once Prepare returns, so the daemon of the first
	// container starts with one.
	if labels(info.Labels).isUnpackKey(key) && labels(info.Labels).isNydusBootstrap() {
		go s.fileSystem.FetchToken(context.WithoutCancel(ctx), info.Labels[snapshotters.TargetRefLabel])
	}

	snap, createdInfo, err := s.createSnapshot(ctx, snapshots.KindActive, key, parent, opts)
	if err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare).Inc()
		return nil, err
	}

	mounts, err := s.resolveActiveMounts(ctx, snap, createdInfo)
	if err != nil {
		if err := s.batcher.write(context.WithoutCancel(ctx), func(ctx context.Context) error {
			_, _, err := storage.Remove(ctx, key)
			return err
		}); err != nil {
			log.G(ctx).WithError(err).WithField("key", key).Warn("remove snapshot whose mounts failed")
		}

		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare).Inc()
		return nil, err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationPrepare).Observe(float64(time.Since(start).Milliseconds()))
	return mounts, nil
}

// View creates a read-only snapshot (Nydus Read-Only View or OCI Read-Only
// View). A view whose mounts fail (e.g. Unlabelled Nydus Chain) is removed, so
// a retry with the same key does not find it; its directory is left to Cleanup.
func (s *snapshotter) View(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationView).Inc()
	snap, info, err := s.createSnapshot(ctx, snapshots.KindView, key, parent, opts)
	if err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationView).Inc()
		return nil, err
	}

	mounts, err := s.resolveViewMounts(ctx, snap, info)
	if err != nil {
		if err := s.batcher.write(context.WithoutCancel(ctx), func(ctx context.Context) error {
			_, _, err := storage.Remove(ctx, key)
			return err
		}); err != nil {
			log.G(ctx).WithError(err).WithField("key", key).Warn("remove snapshot whose mounts failed")
		}

		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationView).Inc()
		return nil, err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationView).Observe(float64(time.Since(start).Milliseconds()))
	return mounts, nil
}

// Mounts returns the mounts of an active or view snapshot (Nydus Container,
// Nydus Read-Only View, OCI Container, or OCI Read-Only View), starting the
// image's daemon again when it is gone.
func (s *snapshotter) Mounts(ctx context.Context, key string) ([]mount.Mount, error) {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationMounts).Inc()
	var (
		snap storage.Snapshot
		info snapshots.Info
	)
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) (err error) {
		snap, err = storage.GetSnapshot(ctx, key)
		if err != nil {
			return fmt.Errorf("get active mount: %w", err)
		}

		_, info, _, err = storage.GetInfo(ctx, key)
		if err != nil {
			return fmt.Errorf("get snapshot info: %w", err)
		}

		return nil
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationMounts).Inc()
		return nil, err
	}

	switch snap.Kind {
	case snapshots.KindActive:
		mounts, err := s.resolveActiveMounts(ctx, snap, info)
		if err != nil {
			metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationMounts).Inc()
			return nil, err
		}

		metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationMounts).Observe(float64(time.Since(start).Milliseconds()))
		return mounts, nil
	case snapshots.KindView:
		mounts, err := s.resolveViewMounts(ctx, snap, info)
		if err != nil {
			metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationMounts).Inc()
			return nil, err
		}

		metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationMounts).Observe(float64(time.Since(start).Milliseconds()))
		return mounts, nil
	default:
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationMounts).Inc()
		return nil, fmt.Errorf("unexpected snapshot kind %v: %w", snap.Kind, errdefs.ErrFailedPrecondition)
	}
}

// Commit commits an active snapshot (e.g. Unpacking Nydus Bootstrap Layer or
// Unpacking OCI Layer) under name.
func (s *snapshotter) Commit(ctx context.Context, name, key string, opts ...snapshots.Opt) error {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationCommit).Inc()
	var (
		id   string
		info snapshots.Info
	)
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) (err error) {
		id, info, _, err = storage.GetInfo(ctx, key)
		return err
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationCommit).Inc()
		return err
	}

	usage, err := fs.DiskUsage(ctx, s.snapshotFSDir(id))
	if err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationCommit).Inc()
		return err
	}

	if !labels(info.Labels).isUnpackKey(key) {
		opts = append(opts, func(info *snapshots.Info) error {
			labels(info.Labels).dropRemote()
			return nil
		})
	}

	if err := s.batcher.write(ctx, func(ctx context.Context) error {
		if _, err := storage.CommitActive(ctx, key, name, snapshots.Usage(usage), opts...); err != nil {
			return fmt.Errorf("commit snapshot %s: %w", key, err)
		}

		return nil
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationCommit).Inc()
		return err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationCommit).Observe(float64(time.Since(start).Milliseconds()))

	// Record a succeeded Nydus Bootstrap Layer pull when containerd commits
	// its active unpack workspace; info.Created marks Prepare (before fetch):
	//
	//	Prepare(key=".../extract-...", labels={nydus-bootstrap:"true"})  ──▶ info.Created
	//	  ─▶ containerd fetches bootstrap tar & runs diff.Apply (unpack)
	//	  ─▶ Commit(chainID, key) ──▶ KindCommitted                      ──▶ BootstrapPullDuration
	if info.Kind == snapshots.KindActive && labels(info.Labels).isUnpackKey(key) && labels(info.Labels).isNydusBootstrap() {
		metrics.BootstrapPullCount.Inc()
		metrics.BootstrapPullDuration.Observe(float64(time.Since(info.Created).Milliseconds()))
	}

	return nil
}

// Remove abandons a snapshot. Its directories are removed by Cleanup and the
// daemon of its image, once unused, by the reconciliation loop Cleanup wakes:
// containerd calls Remove from its garbage collector under its metadata lock
// and Cleanup after it, so Remove does no slow work and never fails on a
// daemon.
func (s *snapshotter) Remove(ctx context.Context, key string) error {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationRemove).Inc()
	var (
		info    snapshots.Info
		hasInfo bool
	)
	if err := s.batcher.write(ctx, func(ctx context.Context) error {
		info = snapshots.Info{}
		hasInfo = false
		if _, loaded, _, err := storage.GetInfo(ctx, key); err == nil {
			info = loaded
			hasInfo = true
		}

		if _, _, err := storage.Remove(ctx, key); err != nil {
			return fmt.Errorf("remove snapshot %s: %w", key, err)
		}

		return nil
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationRemove).Inc()
		return err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationRemove).Observe(float64(time.Since(start).Milliseconds()))

	// Record a failed Nydus Bootstrap Layer pull when containerd removes an
	// uncommitted active unpack workspace (e.g. fetch 401/5xx/timeout,
	// digest mismatch, unpack error or canceled pull). Image deletion
	// removes KindCommitted ("sha256:...") and container deletion removes a
	// non-unpack key without nydus-bootstrap, so neither matches here:
	//
	//	Prepare(key=".../extract-...", labels={nydus-bootstrap:"true"})
	//	  ─▶ fetch / diff.Apply fails or is canceled before Commit
	//	  ─▶ defer Remove(key) [KindActive] ──▶ BootstrapPullFailureCount
	if hasInfo && info.Kind == snapshots.KindActive && labels(info.Labels).isUnpackKey(key) && labels(info.Labels).isNydusBootstrap() {
		metrics.BootstrapPullCount.Inc()
		metrics.BootstrapPullFailureCount.Inc()
	}

	return nil
}

// Walk walks the snapshots matching the filters.
func (s *snapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, filters ...string) error {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationWalk).Inc()
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
		// A fresh metastore has no snapshots bucket yet.
		if err := storage.WalkInfo(ctx, fn, filters...); err != nil && !errdefs.IsNotFound(err) {
			return err
		}

		return nil
	}); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationWalk).Inc()
		return err
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationWalk).Observe(float64(time.Since(start).Milliseconds()))
	return nil
}

// Cleanup removes the directories of removed snapshots.
//
//	[1] find orphan snapshot dirs under cleanupMu.Lock (blocks concurrent creates)
//	    readdir <root_dir>/snapshots/ \ storage.IDMap (<root_dir>/metadata.db)
//
//	[2] remove orphan dirs on disk
//	    rm -rf  <root_dir>/snapshots/<orphan-id>/
//
//	[3] trigger daemon reconciliation to stop any now-unused daemons
func (s *snapshotter) Cleanup(ctx context.Context) error {
	start := time.Now()
	metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationCleanup).Inc()
	var orphanDirs []string

	// Hold cleanupMu.Lock across the scan so no createSnapshot has a
	// temporary dir on disk, then release before removing directories.
	if err := func() error {
		s.cleanupMu.Lock()
		defer s.cleanupMu.Unlock()

		return s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) error {
			// A fresh metastore has no snapshots bucket yet.
			ids, err := storage.IDMap(ctx)
			if err != nil && !errdefs.IsNotFound(err) {
				return err
			}

			snapshotsDir := s.snapshotsDir()
			entries, err := os.ReadDir(snapshotsDir)
			if err != nil {
				return err
			}

			for _, entry := range entries {
				if _, ok := ids[entry.Name()]; !ok {
					orphanDirs = append(orphanDirs, filepath.Join(snapshotsDir, entry.Name()))
				}
			}

			return nil
		})
	}(); err != nil {
		metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationCleanup).Inc()
		return err
	}

	for _, dir := range orphanDirs {
		if err := os.RemoveAll(dir); err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("remove snapshot directory")
		}
	}

	// Wake the daemon reconciliation loop without blocking.
	select {
	case s.reconcile <- struct{}{}:
	default:
	}

	metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationCleanup).Observe(float64(time.Since(start).Milliseconds()))
	return nil
}

// Close closes the metadata store.
func (s *snapshotter) Close() error {
	return s.metaStore.Close()
}

// prepareRemoteSnapshot handles an Unpacking Nydus Data Layer: commits an empty
// Nydus Data Layer placeholder and reports it as existing, so containerd adopts
// it and skips the download.
//
// Called from Prepare when all three match:
//
//	key = "k8s.io/1/extract-101 sha256:1111"
//	       ────── ─ ───────────────────────
//	         │    │  └─ temp workspace name created by containerd unpacker
//	         │    │     ("extract-" prefix checked by isUnpackKey; gone after Commit)
//	         │    └─ sequence ID assigned by containerd's metadata store
//	         └─ containerd namespace (isolates keys across namespaces)
//
//	parent = ""
//	       committed parent snapshot beneath this layer ("" for the bottom
//	       layer; subsequent layers point to the previous committed layer)
//
//	labels:
//	  "containerd.io/snapshot.ref": "sha256:1111"  (passed as target)
//	       target committed name (chainID) computed by containerd unpacker;
//	       passed early in Prepare so a remote snapshotter can Commit it
//	       directly and return ErrAlreadyExists to skip downloading
//	  "containerd.io/snapshot/nydus-blob": "true"
//	       Nydus Data Layer marker written by nydusify in image manifest
//	       annotations and forwarded by containerd (requires remote snapshot
//	       annotations enabled in containerd's config)
//
// Steps:
//
//	[1] fast-path check (hasRemoteSnapshot)
//	    Stat v1/snapshots/<name> in metadata.db ─▶ ErrAlreadyExists if committed
//	    with matching parent and snapshot.ref (0 write txs, 0 directories)
//
//	[2] create empty directory and commit atomically in one write transaction
//	    prepareSnapshotDir ─▶ tx(CreateSnapshot + CommitActive(Usage{}) + finalizeSnapshotDir)
//	    (directory exists on disk before name becomes visible to concurrent pulls)
//
//	[3] return ErrAlreadyExists so containerd skips downloading the Nydus Data Layer
func (s *snapshotter) prepareRemoteSnapshot(ctx context.Context, key, parent, target string, opts []snapshots.Opt) error {
	name := s.remoteSnapshotName(parent, target)
	if s.hasRemoteSnapshot(ctx, name, parent, target) {
		return fmt.Errorf("target snapshot %q: %w", target, errdefs.ErrAlreadyExists)
	}

	// Strip uid/gid mappings on unpack keys, matching createSnapshot.
	opts = append(slices.Clone(opts), func(info *snapshots.Info) error {
		labels(info.Labels).dropIDMap()
		return nil
	})

	s.cleanupMu.RLock()
	defer s.cleanupMu.RUnlock()

	tempDir, err := s.prepareSnapshotDir(snapshots.KindActive)
	if err != nil {
		return err
	}

	var snapshotDir string
	if err := s.metaStore.WithTransaction(ctx, true, func(ctx context.Context) error {
		snap, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, parent, opts...)
		if err != nil {
			return fmt.Errorf("create snapshot: %w", err)
		}

		_, info, _, err := storage.GetInfo(ctx, key)
		if err != nil {
			return fmt.Errorf("get snapshot info: %w", err)
		}

		if _, err := storage.CommitActive(ctx, key, name, snapshots.Usage{}, opts...); err != nil {
			return fmt.Errorf("commit snapshot %s: %w", key, err)
		}

		if err := s.finalizeSnapshotDir(ctx, tempDir, snap, info); err != nil {
			return err
		}

		tempDir = ""
		snapshotDir = filepath.Join(s.snapshotsDir(), snap.ID)
		return nil
	}); err != nil {
		if tempDir != "" {
			if removeErr := os.RemoveAll(tempDir); removeErr != nil {
				log.G(ctx).WithError(removeErr).Warn("remove temporary snapshot directory")
			}
		}

		if snapshotDir != "" {
			if removeErr := os.RemoveAll(snapshotDir); removeErr != nil {
				log.G(ctx).WithError(removeErr).WithField("path", snapshotDir).Warn("remove snapshot directory whose commit failed")
			}
		}

		if !errdefs.IsAlreadyExists(err) {
			return err
		}

		if !s.hasRemoteSnapshot(ctx, name, parent, target) {
			return fmt.Errorf("commit remote snapshot %q: incompatible snapshot already exists: %w", name, errdefs.ErrFailedPrecondition)
		}

		return fmt.Errorf("target snapshot %q: %w", target, errdefs.ErrAlreadyExists)
	}

	return fmt.Errorf("target snapshot %q: %w", target, errdefs.ErrAlreadyExists)
}

// remoteSnapshotName returns the committed snapshot name for target above
// parent. If parent has containerd's "<namespace>/<id>/" prefix (e.g. an
// unpacked OCI base layer), that prefix is kept on target so each namespace
// matches its own parent in containerd's Walk(snapshot.ref, parent).
//
// For target = "sha256:1111":
//
//	""                       ─▶ "sha256:1111"             pure Nydus (bottom layer)
//	"sha256:0000"            ─▶ "sha256:1111"             pure Nydus (stacked layer)
//	"k8s.io/2/sha256:aaaa"   ─▶ "k8s.io/2/sha256:1111"    OCI + Nydus (k8s.io)
//	"default/7/sha256:aaaa"  ─▶ "default/7/sha256:1111"   OCI + Nydus (default)
func (s *snapshotter) remoteSnapshotName(parent, target string) string {
	if parts := strings.SplitN(parent, "/", 3); len(parts) == 3 {
		return parts[0] + "/" + parts[1] + "/" + target
	}

	return target
}

// hasRemoteSnapshot reports whether name is already a committed snapshot for
// target directly above parent.
func (s *snapshotter) hasRemoteSnapshot(ctx context.Context, name, parent, target string) bool {
	var info snapshots.Info
	if err := s.metaStore.WithTransaction(ctx, false, func(ctx context.Context) (err error) {
		_, info, _, err = storage.GetInfo(ctx, name)
		return err
	}); err != nil {
		return false
	}

	return info.Kind == snapshots.KindCommitted &&
		info.Parent == parent &&
		info.Labels[labelSnapshotRef] == target
}

// createSnapshot creates a snapshot's on-disk directory and its metadata.db
// record in three phases so directory I/O runs concurrently outside the bbolt
// write lock while batcher coalesces concurrent metadata commits:
//
//	cleanupMu.RLock() (concurrent across creates; Cleanup takes cleanupMu.Lock)
//	  [1] mkdir temp dir (snap.ID is unknown until DB insert)
//	      <root_dir>/snapshots/new-XXXXXX/{fs,work}
//	  [2] batched write tx: insert v1/snapshots/<key> ─▶ allocates snap.ID (e.g. "42")
//	  [3] chown <tempDir>/fs and atomic rename ─▶ <root_dir>/snapshots/42/
//	cleanupMu.RUnlock()
//
//	[on error]
//	  phase [2] failed ─▶ bbolt rolled back DB; rm -rf <tempDir>
//	  phase [3] failed ─▶ rm -rf <tempDir>, reclaim <snapshotDir>, storage.Remove(key)
//
// Permissions & ownership (chownFS on <tempDir>/fs):
//
//	mkdir <tempDir>/fs (starts as host 0:0)
//	  ├─ uidmapping / gidmapping labels set (user namespace, e.g. "0:100000:65536")
//	  │    └─ parse container root (0) ─▶ lchown <tempDir>/fs to host 100000:100000
//	  ├─ no mapping labels, but parent exists (len(snap.ParentIDs) > 0)
//	  │    └─ stat <root_dir>/snapshots/<parentID>/fs ─▶ lchown <tempDir>/fs to parent uid:gid
//	  └─ neither mapping labels nor parent
//	       └─ keep default 0:0
func (s *snapshotter) createSnapshot(ctx context.Context, kind snapshots.Kind, key, parent string, opts []snapshots.Opt) (storage.Snapshot, snapshots.Info, error) {
	// Uid/gid mappings are honoured on every key but an unpack key, whose
	// labels containerd 1.6 copies from image annotations; remoteLabels on
	// unpack keys only.
	opts = append(slices.Clone(opts), func(info *snapshots.Info) error {
		if labels(info.Labels).isUnpackKey(key) {
			labels(info.Labels).dropIDMap()
		} else {
			labels(info.Labels).dropRemote()
		}

		return nil
	})

	s.cleanupMu.RLock()
	defer s.cleanupMu.RUnlock()

	// [1] Create temporary directories outside the DB write lock.
	tempDir, err := s.prepareSnapshotDir(kind)
	if err != nil {
		return storage.Snapshot{}, snapshots.Info{}, err
	}

	// [2] Commit metadata in a batched write transaction.
	var (
		snap storage.Snapshot
		info snapshots.Info
	)
	if err := s.batcher.write(ctx, func(ctx context.Context) error {
		var err error
		snap, err = storage.CreateSnapshot(ctx, kind, key, parent, opts...)
		if err != nil {
			return fmt.Errorf("create snapshot: %w", err)
		}

		_, info, _, err = storage.GetInfo(ctx, key)
		if err != nil {
			return fmt.Errorf("get snapshot info: %w", err)
		}

		return nil
	}); err != nil {
		if removeErr := os.RemoveAll(tempDir); removeErr != nil {
			log.G(ctx).WithError(removeErr).Warn("remove temporary snapshot directory")
		}

		return storage.Snapshot{}, snapshots.Info{}, err
	}

	// [3] Set ownership and atomically rename tempDir to snapshots/<snap.ID>.
	if err := s.finalizeSnapshotDir(ctx, tempDir, snap, info); err != nil {
		if removeErr := os.RemoveAll(tempDir); removeErr != nil {
			log.G(ctx).WithError(removeErr).Warn("remove temporary snapshot directory")
		}

		if removeErr := s.batcher.write(context.WithoutCancel(ctx), func(ctx context.Context) error {
			_, _, err := storage.Remove(ctx, key)
			return err
		}); removeErr != nil {
			log.G(ctx).WithError(removeErr).WithField("key", key).Warn("remove snapshot whose directory finalization failed")
		}

		return storage.Snapshot{}, snapshots.Info{}, err
	}

	return snap, info, nil
}

// prepareSnapshotDir creates a temporary snapshot directory with fs/ (and
// work/ for active snapshots) under snapshots/new-XXXXXX, as containerd's
// overlay prepareDirectory does.
func (s *snapshotter) prepareSnapshotDir(kind snapshots.Kind) (string, error) {
	tempDir, err := os.MkdirTemp(s.snapshotsDir(), "new-")
	if err != nil {
		return "", fmt.Errorf("create snapshot directory: %w", err)
	}

	if err := os.Mkdir(filepath.Join(tempDir, fsDirName), 0o755); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", fmt.Errorf("create snapshot directory: %w", err)
	}

	if kind == snapshots.KindActive {
		if err := os.Mkdir(filepath.Join(tempDir, workDirName), 0o711); err != nil {
			_ = os.RemoveAll(tempDir)
			return "", fmt.Errorf("create snapshot directory: %w", err)
		}
	}

	return tempDir, nil
}

// finalizeSnapshotDir sets ownership on tempDir/fs and renames tempDir to
// snapshots/<snap.ID>, reclaiming a colliding target directory as containerd's
// overlay snapshotter does.
func (s *snapshotter) finalizeSnapshotDir(ctx context.Context, tempDir string, snap storage.Snapshot, info snapshots.Info) error {
	if err := s.chownFS(filepath.Join(tempDir, fsDirName), snap, info); err != nil {
		return err
	}

	snapshotDir := filepath.Join(s.snapshotsDir(), snap.ID)
	if err := os.Rename(tempDir, snapshotDir); err != nil {
		err = fmt.Errorf("rename snapshot directory: %w", err)
		if removeErr := os.RemoveAll(snapshotDir); removeErr != nil {
			log.G(ctx).WithError(removeErr).WithField("path", snapshotDir).Error("remove snapshot directory, it may need manual removal")
			// Only err's class reaches containerd, as overlay does.
			err = fmt.Errorf("remove path: %v: %w", removeErr, err) //nolint:errorlint // the cause is named, only the class is wrapped
		}

		return err
	}

	return nil
}

// chownFS gives a new snapshot's fs directory the owner its mount needs: the
// root pair of the uid/gid mapping labels of a user namespace, otherwise the
// owner of the parent's directory.
func (s *snapshotter) chownFS(fsDir string, snap storage.Snapshot, info snapshots.Info) error {
	uid, gid, ok, err := labels(info.Labels).rootIDPair()
	if err != nil {
		return err
	}

	if !ok && len(snap.ParentIDs) > 0 {
		parentInfo, err := os.Stat(s.snapshotFSDir(snap.ParentIDs[0]))
		if err != nil {
			return fmt.Errorf("stat parent: %w", err)
		}

		stat, isStat := parentInfo.Sys().(*syscall.Stat_t)
		if !isStat {
			return errors.New("stat parent: unexpected file info")
		}

		uid, gid, ok = int(stat.Uid), int(stat.Gid), true
	}

	if !ok {
		return nil
	}

	if err := os.Lchown(fsDir, uid, gid); err != nil {
		return fmt.Errorf("chown snapshot directory: %w", err)
	}

	return nil
}

// snapshotsDir returns the directory holding every snapshot directory.
func (s *snapshotter) snapshotsDir() string {
	return filepath.Join(s.rootDir, snapshotsDirName)
}

// snapshotFSDir returns the fs directory of a snapshot.
func (s *snapshotter) snapshotFSDir(id string) string {
	return filepath.Join(s.snapshotsDir(), id, fsDirName)
}

// snapshotWorkDir returns the overlay work directory of a snapshot.
func (s *snapshotter) snapshotWorkDir(id string) string {
	return filepath.Join(s.snapshotsDir(), id, workDirName)
}
