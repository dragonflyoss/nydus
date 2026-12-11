/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/fs_mock.go -source fs.go -package mocks

// Package fs is the remote file system behind the snapshotter: it runs one
// nydus daemon per image as a systemd unit, mounts it and keeps its registry
// credential current.
package fs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// Version is the nydus format this package serves, the value nydusify
	// gives the nydus-fs-version label of a Nydus Bootstrap Layer.
	Version = "7"
)

const (
	// maxConcurrentDaemons is the maximum number of daemons reconciled, probed,
	// scraped or synced at once.
	maxConcurrentDaemons = 8
)

// Image identifies the nydus image a container rootfs is built on.
type Image struct {
	// ChainID is the chain ID of the Nydus Bootstrap Layer, its snapshot.ref.
	ChainID string

	// Ref is the image reference blobs are read from.
	Ref string

	// SnapshotFSDir is the bootstrap snapshot's fs directory, formatted as
	// <root_dir>/snapshots/<snapshot_id>/fs (e.g.
	// /var/lib/nydus-snapshotter/snapshots/42/fs), holding image/image.boot
	// and image/<blob>.blob.meta.
	SnapshotFSDir string

	// PrefetchScope overrides the configured prefetch scope when set.
	PrefetchScope string
}

// ListUsedImagesFunc returns the chain IDs of the images snapshots still use.
type ListUsedImagesFunc func(ctx context.Context) (map[string]struct{}, error)

// FileSystem serves the images of one nydus format version.
type FileSystem interface {
	// Gatherer gathers the metrics of the running daemons.
	prometheus.Gatherer

	// MountImage ensures the daemon serving the image is ready and returns its
	// mountpoint.
	MountImage(ctx context.Context, image *Image) (string, error)

	// ReconcileDaemons stops every daemon whose image is no longer used,
	// forgets daemons that are gone, records daemons that exited while in use,
	// probes active daemons and retries deferred cgroup limits.
	ReconcileDaemons(ctx context.Context, listUsedImages ListUsedImagesFunc) error

	// ListRunningBlobs returns the IDs of the blobs every recorded daemon or
	// active preheat references. It fails while a daemon runs without metadata,
	// because that daemon's blobs are unknown.
	ListRunningBlobs(ctx context.Context) (map[string]struct{}, error)

	// ReloadConfig switches to a reloaded config: its cgroup limits apply now,
	// the rest to daemons started later.
	ReloadConfig(ctx context.Context, cfg *config.Config) error

	// PreheatImage starts the preheat of the image, read with the credential.
	// A pending or running preheat of the same image is left as it is and the
	// credential is not used; a finished one is replaced. When
	// max_concurrent_images preheats are already active, it returns
	// errdefs.ErrResourceExhausted.
	PreheatImage(ctx context.Context, image *Image, credential *PreheatCredential) error

	// StatPreheat returns the preheat of the image of a chain ID.
	StatPreheat(chainID string) (*Preheat, error)

	// Run keeps the registry credentials of the daemons current until ctx is
	// done: with kube_secret it watches the keychain and syncs changed
	// credentials to the daemons reading with them. It returns an error when
	// the keychain cannot watch.
	Run(ctx context.Context) error

	// Close rejects new preheats, cancels active preheats and waits for them
	// to exit.
	Close()
}

// fileSystem is the Nydus v3 FileSystem: it manages one nydusd systemd unit
// per Nydus image (keyed by bootstrap ChainID), mounts each image's rootfs,
// keeps registry credentials fresh, runs image preheats and exports daemon
// metrics.
//
// # Callers & Entrypoints
//
//	snapshotter ──▶ MountImage(image)
//	                  ├─ lock(chainID)
//	                  ├─ already active & healthy ─▶ return mountpoint
//	                  ├─ resolve registry endpoint + credential (keychain)
//	                  ├─ link bootstrap & blob metas into <cache_dir> (under gcLock)
//	                  ├─ write config.yaml on tmpfs & persist metadata (nydusd.db)
//	                  ├─ start systemd unit nydusd-<chainID>.service (under system-nydusd.slice)
//	                  └─ wait ready & probe daemon API ─▶ return <root_dir>/nydusd/<chainID>/mnt
//
//	snapshotter ──▶ ReconcileDaemons(listUsedImages)
//	                  ├─ retry deferred cgroup limits (limits.go)
//	                  ├─ listDaemonUnitStates(systemd) ∪ store.ListDaemons(nydusd.db)
//	                  ├─ parallel reconcile (maxConcurrentDaemons = 8):
//	                  │   ├─ unused or exited ─▶ StopUnit, unmount, rm files, DeleteDaemon
//	                  │   └─ active & in-use  ─▶ probeDaemons (health check, warn once)
//	                  └─ update RunningDaemonGauge / UnresponsiveDaemonGauge
//
//	gc          ──▶ ListRunningBlobs()
//	                  ├─ read blob IDs of every daemon in nydusd.db
//	                  └─ verify no running systemd unit lacks metadata (protect cache GC)
//
//	config.Watch ─▶ ReloadConfig(cfg)
//	                  ├─ swap atomic cfg pointer (new daemons pick up full config)
//	                  └─ apply cgroup limits immediately to slice & running daemons
//
//	preheat.Svc ──▶ PreheatImage(image, credential) / StatPreheat(chainID)
//	                  ├─ enforce max_concurrent_images, deduplicate active image
//	                  ├─ render preheat config on tmpfs, start nydusd-preheat-<chainID>.service
//	                  ├─ poll unit exit & state.json (live blob progress)
//	                  └─ record preheated/failed blobs in nydusd.db, clean tmpfs, retain 24h
//
//	metrics.Srv ──▶ Gather()
//	                  ├─ list daemons from nydusd.db (skip if empty)
//	                  ├─ scrape each daemon socket /metrics in parallel (2s timeout)
//	                  └─ attach chain_id + image labels & merge MetricFamilies
//
//	server      ──▶ Run(ctx) / Close()
//	                  ├─ Run:   if kube_secret enabled, watch K8s Secrets (keychain.Run)
//	                  │         ─▶ workqueue (credentialSyncer) ─▶ PUT /api/v1/backend/auth/basic
//	                  └─ Close: cancel active preheats & wait for them to exit (preheater.close)
//
// # On-Disk & Runtime Layout
//
// Refer to the Paths section of docs/snapshotter.md. The bootstrap and blob
// metas are hard-linked out of the snapshot, so removing a snapshot leaves the
// files the daemon still reads.
//
//	systemd: system-nydusd.slice
//	├── nydusd-<chainID>.service            long-running image daemon
//	└── nydusd-preheat-<chainID>.service    oneshot preheat worker
//
// # Read Path
//
//	container read(/usr/bin/foo)
//	  │  overlay lowerdir = <root_dir>/nydusd/<chainID>/mnt
//	  ▼
//	nydusd (FUSE)
//	  [1] <root_dir>/nydusd/<chainID>/image.boot (bootstrap, metadata only)
//	      inode tree + chunk table ─▶ chunk N of foo is at offset Y of blob X
//	  [2] LocalBlobCache(X).read_at(Y)        (nydus-storage/src/cache/local.rs)
//	      <cache_dir>/<X>.blob.meta  ─▶ Y falls in chunk group G
//	      <cache_dir>/<X>.group.map  ─▶ ready bit of G
//	        ├─ ready     ─▶ pread <cache_dir>/<X>.blob.data at Y
//	        │               (mmap + memcpy once every group is ready)
//	        └─ not ready ─▶ range GET from the registry (fetch_size, 2 MiB)
//	                        ─▶ zstd decode + crc32c check
//	                        ─▶ write <cache_dir>/<X>.blob.data at Y
//	                        ─▶ set ready bit of G in <X>.group.map ─▶ return
//
// <cache_dir> is cfg.CacheDir(), <root_dir>/cache unless storage.dir is set,
// the same dir the daemon config, the blob meta links and cache GC use.
type fileSystem struct {
	// cfg is the current config, swapped on reload.
	cfg atomic.Pointer[config.Config]

	// systemd starts and stops daemon units.
	systemd systemd.Systemd

	// store persists daemons and blobs.
	store store.Store

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// driver mounts images.
	driver driver.Driver

	// newDaemonClient returns a client of a daemon API socket.
	newDaemonClient func(socket string) nydusd.Client

	// daemonLocker serializes mounting and reconciling one image's daemon.
	daemonLocker kmutex.KeyedLocker

	// gcLock is held from linking a daemon's blob metas into the cache until
	// its metadata protects them, so cache GC never evicts a blob the daemon is
	// about to use.
	gcLock sync.Locker

	// preheater runs and tracks image preheats.
	preheater *preheater

	// cgroupLimitsMu serializes applyCgroupLimits, so the limits of the latest
	// config are the ones applied last.
	cgroupLimitsMu sync.Mutex

	// cgroupLimitsDeferred reports limits ReconcileDaemons still has to apply:
	// a slice memory.max deferred until usage drops, or limits that failed.
	cgroupLimitsDeferred atomic.Bool
}

// New returns the Nydus v3 file system. It starts the daemon slice with its
// limits, applies the daemon limits to the daemons already running and cleans
// up any preheats a previous run left behind.
//
//	[1] create persistent & runtime dirs
//	    mkdir -p  <cache_dir>, <root_dir>/nydusd, <runtime_dir>/{nydusd,preheat}
//
//	[2] initialize mount driver & apply cgroup limits
//	    limitSlice    ─▶ StartSlice (system-nydusd.slice)
//	    limitDaemons  ─▶ SetResources on running nydusd-*.service units
//
//	[3] clean stale preheats from a previous run
//	    cleanupStalePreheats ─▶ StopUnit nydusd-preheat-*.service & rm -rf <runtime_dir>/preheat/<chainID>
func New(ctx context.Context, cfg *config.Config, systemd systemd.Systemd, store store.Store, keychain keychain.Keychain, gcLock sync.Locker) (FileSystem, error) {
	for _, dir := range []string{cfg.CacheDir(), cfg.DaemonRootsDir(), cfg.DaemonRuntimesDir(), cfg.PreheatRuntimesDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	mountDriver, err := driver.New(cfg.Nydusd.Driver)
	if err != nil {
		return nil, err
	}

	fs := &fileSystem{
		systemd:         systemd,
		store:           store,
		keychain:        keychain,
		driver:          mountDriver,
		newDaemonClient: nydusd.NewClient,
		daemonLocker:    kmutex.New(),
		gcLock:          gcLock,
	}
	fs.cfg.Store(cfg)
	fs.preheater = newPreheater(&fs.cfg, systemd, store, gcLock)

	deferred, err := fs.limitSlice(ctx, cfg)
	if err != nil {
		return nil, err
	}

	// Daemons that outlived a restart take the limits this start read.
	if err := fs.limitDaemons(ctx, cfg); err != nil {
		log.G(ctx).WithError(err).Warn("apply daemon limits, retrying on release")
		deferred = true
	}
	fs.cgroupLimitsDeferred.Store(deferred)

	// Stop any preheat units a previous run left behind and remove their files.
	fs.cleanupStalePreheats(ctx)
	return fs, nil
}

// MountImage ensures the daemon serving the image is ready and returns its
// mountpoint.
//
//	[1] serialize per-image mount/reconcile
//	    daemonLocker.Lock(<chainID>) (bounded by 2 * mount_timeout)
//
//	[2] wait for any in-flight unit transition
//	    waitForUnitToSettle ─▶ ActiveState == active ─▶ reuseDaemon ─▶ return mnt
//
//	[3] start a new daemon (on failure, roll back with stopDaemon under WithoutCancel)
//	    keychain.Synced() ─▶ ParseReference ─▶ startDaemon
//
//	[4] apply reloaded cgroup limits if config changed mid-start
//	    SetResources ─▶ nydusd-<chainID>.service
func (f *fileSystem) MountImage(ctx context.Context, image *Image) (string, error) {
	id, err := daemonIDFromChainID(image.ChainID)
	if err != nil {
		return "", err
	}

	// Bound the wait and the start: containerd holds its metadata lock across
	// Prepare and View. Two mount timeouts cover waiting for another start or
	// release of the image plus starting this daemon.
	ctx, cancel := context.WithTimeout(ctx, 2*f.cfg.Load().Nydusd.MountTimeout)
	defer cancel()

	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return "", fmt.Errorf("lock daemon %s: %w", id.Unit(), err)
	}
	defer f.daemonLocker.Unlock(string(id))

	cfg := f.cfg.Load()
	daemon := f.newDaemon(cfg, id)
	state, err := f.waitForUnitToSettle(ctx, cfg, daemon.metadata.Unit)
	if err != nil {
		return "", fmt.Errorf("wait for unit %s to settle: %w", daemon.metadata.Unit, err)
	}

	if state == systemd.ActiveStateActive {
		return f.reuseDaemon(ctx, daemon, image)
	}

	// Fail fast before credentials are known, or the daemon could never get
	// them, and before anything of the daemon exists.
	if !f.keychain.Synced() {
		return "", fmt.Errorf("registry credentials are not synced yet: %w", errdefs.ErrUnavailable)
	}

	ref, err := registry.ParseReference(image.Ref)
	if err != nil {
		return "", err
	}

	start := time.Now()
	metrics.DaemonStartCount.Inc()
	if err := f.startDaemon(ctx, cfg, daemon, ref, image); err != nil {
		metrics.DaemonStartFailureCount.Inc()

		// Clean up any half-started daemon or metadata using a fresh deadline
		// in case ctx is already canceled or timed out.
		stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*cfg.Nydusd.MountTimeout)
		defer stopCancel()

		if stopErr := f.stopDaemon(stopCtx, daemon); stopErr != nil {
			log.G(ctx).WithError(stopErr).WithField("unit", daemon.metadata.Unit).Error("stop daemon after failed start")
		}

		return "", err
	}
	metrics.DaemonStartDuration.Observe(time.Since(start).Seconds())

	// A reload that listed the units before this one started missed it.
	if latestCfg := f.cfg.Load(); latestCfg != cfg {
		resources := systemd.Resources{
			MemoryHigh: uint64(latestCfg.Cgroup.Daemon.MemoryHigh),
			CPUs:       latestCfg.Cgroup.Daemon.CPUs,
		}
		if err := f.systemd.SetResources(ctx, daemon.metadata.Unit, resources); err != nil {
			log.G(ctx).WithError(err).WithField("unit", daemon.metadata.Unit).Warn("apply reloaded daemon limits")
		}
	}

	return daemon.metadata.Mountpoint, nil
}

// ReconcileDaemons stops every daemon whose image is no longer used, forgets
// daemons that are gone, records daemons that exited while in use, probes
// active daemons and retries deferred cgroup limits.
//
//	[1] retry any deferred cgroup limits
//	    cgroupLimitsDeferred ─▶ applyCgroupLimits
//
//	[2] collect daemons from systemd units and nydusd.db
//	    ListUnits (nydusd-*.service) ∪ ListDaemons (nydusd.db)
//
//	[3] partition by snapshot usage (used) and unit state
//	    unused               ─▶ stopUnusedDaemon in parallel (lock ─▶ count users again ─▶ stopDaemon)
//	    in use & not running ─▶ recordDaemonExit in parallel (lock ─▶ ActiveState ─▶ mark FailedAt)
//	    in use & active      ─▶ probeDaemons (health check, warn once on hang)
func (f *fileSystem) ReconcileDaemons(ctx context.Context, listUsedImages ListUsedImagesFunc) error {
	// Retry deferred limits: usage may have dropped below a memory.max, and
	// what failed may work now.
	if f.cgroupLimitsDeferred.Load() {
		if err := f.applyCgroupLimits(ctx); err != nil {
			log.G(ctx).WithError(err).Warn("apply deferred limits")
		}
	}

	cfg := f.cfg.Load()
	daemonStates, err := f.listDaemonUnitStates(ctx, cfg)
	if err != nil {
		return err
	}

	// Include recorded daemons whose systemd unit is already gone, e.g. after
	// a reboot or exit, so their files and metadata are still cleaned up.
	storedDaemons, err := f.store.ListDaemons()
	if err != nil {
		return err
	}
	for _, storedDaemon := range storedDaemons {
		if id, err := daemonIDFromChainID(storedDaemon.ChainID); err == nil {
			if _, exists := daemonStates[id]; !exists {
				daemonStates[id] = systemd.ActiveStateInactive
			}
		}
	}

	// Mark the images in use with one walk; only the unused daemons are
	// counted again under their lock.
	usedChainIDs, err := listUsedImages(ctx)
	if err != nil {
		return err
	}

	// A running daemon in use is kept, and probed once it is active.
	var unusedIDs, exitedIDs, activeIDs []daemonID
	runningCount := 0
	for id, state := range daemonStates {
		if state.Running() {
			runningCount++
		}

		_, used := usedChainIDs[id.ChainID()]
		switch {
		case !used:
			unusedIDs = append(unusedIDs, id)
		case !state.Running():
			exitedIDs = append(exitedIDs, id)
		case state == systemd.ActiveStateActive:
			activeIDs = append(activeIDs, id)
		}
	}
	metrics.RunningDaemonGauge.Set(float64(runningCount))

	// Reconcile the candidates in parallel, each under the lock of its image.
	// One that fails keeps its error and does not hold up the others.
	stopErrs := make([]error, len(unusedIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(unusedIDs), func(i int) {
		if err := f.stopUnusedDaemon(ctx, cfg, unusedIDs[i], listUsedImages); err != nil {
			stopErrs[i] = fmt.Errorf("reconcile %s: %w", unusedIDs[i].Unit(), err)
		}
	})

	exitErrs := make([]error, len(exitedIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(exitedIDs), func(i int) {
		if err := f.recordDaemonExit(ctx, cfg, exitedIDs[i]); err != nil {
			exitErrs[i] = fmt.Errorf("reconcile %s: %w", exitedIDs[i].Unit(), err)
		}
	})

	f.probeDaemons(ctx, cfg, activeIDs)

	// A pass that ended early says so; what it left, the next one picks up.
	return errors.Join(slices.Concat(stopErrs, exitErrs, []error{ctx.Err()})...)
}

// ListRunningBlobs returns the IDs of the blobs every recorded daemon or
// active preheat references. It fails while a daemon runs without metadata,
// because that daemon's blobs are unknown.
func (f *fileSystem) ListRunningBlobs(ctx context.Context) (map[string]struct{}, error) {
	// A start records its daemon before its unit and a release deletes the
	// record after the unit, so the records hold the blobs of every daemon
	// this snapshotter started.
	daemons, err := f.store.ListDaemons()
	if err != nil {
		return nil, err
	}

	daemonChainIDs := make(map[string]struct{}, len(daemons))
	blobs := make(map[string]struct{})
	for _, daemon := range daemons {
		daemonChainIDs[daemon.ChainID] = struct{}{}
		for _, blob := range daemon.Blobs {
			blobs[blob] = struct{}{}
		}
	}

	for _, blob := range f.preheater.listRunningBlobs() {
		blobs[blob] = struct{}{}
	}

	// A daemon running without metadata, as after nydusd.db was lost, reads
	// blobs no metadata names. Fail rather than leave them out, so cache GC
	// evicts nothing meanwhile.
	daemonStates, err := f.listDaemonUnitStates(ctx, f.cfg.Load())
	if err != nil {
		return nil, err
	}

	for id, state := range daemonStates {
		if !state.Running() {
			continue
		}

		if _, ok := daemonChainIDs[id.ChainID()]; !ok {
			return nil, fmt.Errorf("daemon %s runs without a record, its blobs are unknown: %w", id.Unit(), errdefs.ErrFailedPrecondition)
		}
	}

	return blobs, nil
}

// PreheatImage starts the preheat of the image, read with the credential. A
// pending or running preheat of the same image is left as it is and the
// credential is not used; a finished one is replaced. When
// max_concurrent_images preheats are already active, it returns
// errdefs.ErrResourceExhausted.
func (f *fileSystem) PreheatImage(ctx context.Context, image *Image, credential *PreheatCredential) error {
	return f.preheater.PreheatImage(ctx, image, credential)
}

// StatPreheat returns the preheat of the image of a chain ID.
func (f *fileSystem) StatPreheat(chainID string) (*Preheat, error) {
	return f.preheater.StatPreheat(chainID)
}

// Run keeps the registry credentials of the daemons current until ctx is done:
// with kube_secret it watches the keychain and syncs changed credentials to
// the daemons reading with them. It returns an error when the keychain cannot
// watch.
//
//	[1] without kube_secret ─▶ return immediately
//
//	[2] with kube_secret
//	    keychain.Run(ctx, syncer.enqueue) ─▶ watch Secret changes
//	    syncer.run(ctx)                   ─▶ sync updated credentials via workqueue
func (f *fileSystem) Run(ctx context.Context) error {
	cfg := f.cfg.Load()
	if !cfg.Keychain.KubeSecret.Enable {
		return nil
	}

	syncer := newCredentialSyncer(f.keychain, f.store, registry.NewHosts(cfg.Registry.ConfigPath), f.newDaemonClient)
	eg, ctx := errgroup.WithContext(ctx)
	eg.Go(func() error { return f.keychain.Run(ctx, syncer.enqueue) })
	eg.Go(func() error {
		syncer.run(ctx)
		return nil
	})

	return eg.Wait()
}

// Close rejects new preheats, cancels active preheats and waits for them to
// exit.
func (f *fileSystem) Close() {
	f.preheater.close()
}

// probeDaemons checks the health of the daemons in use and reports those that
// do not answer. A daemon that does not answer may still serve its containers,
// so it is never stopped here.
func (f *fileSystem) probeDaemons(ctx context.Context, cfg *config.Config, ids []daemonID) {
	daemons := make([]*daemon, 0, len(ids))
	mountpoints := make([]string, 0, len(ids))
	for _, id := range ids {
		daemon := f.newDaemon(cfg, id)
		daemons = append(daemons, daemon)
		mountpoints = append(mountpoints, daemon.metadata.Mountpoint)
	}

	// Read the mount table once for the pass, not once per daemon.
	mounted, err := f.driver.Mounted(mountpoints...)
	if err != nil {
		log.G(ctx).WithError(err).Warn("read daemon mounts")
		return
	}

	var unresponsiveCount atomic.Int64
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(daemons), func(i int) {
		daemon := daemons[i]
		if err := f.checkDaemonHealth(ctx, daemon, mounted); err != nil && ctx.Err() == nil {
			unresponsiveCount.Add(1)
			log.G(ctx).WithError(err).WithField("unit", daemon.metadata.Unit).Warn("daemon does not answer, its containers may hang")
		}
	})

	// A pass that ended tells nothing about the daemons.
	if ctx.Err() != nil {
		return
	}
	metrics.UnresponsiveDaemonGauge.Set(float64(unresponsiveCount.Load()))
}

// stopUnusedDaemon stops the daemon of an image the pass found unused, unless
// a container took the image before the lock was held.
func (f *fileSystem) stopUnusedDaemon(ctx context.Context, cfg *config.Config, id daemonID, listUsedImages ListUsedImagesFunc) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	// Count users under the lock, so a container prepared meanwhile keeps
	// its daemon.
	usedChainIDs, err := listUsedImages(ctx)
	if err != nil {
		return err
	}

	if _, used := usedChainIDs[id.ChainID()]; used {
		return nil
	}

	daemon := f.newDaemon(cfg, id)
	log.G(ctx).WithField("unit", daemon.metadata.Unit).Info("stopping unused daemon")
	return f.stopDaemon(ctx, daemon)
}

// recordDaemonExit records the unexpected exit of a daemon the pass found in
// use, unless it runs again once the lock is held. Users are not counted
// again: an image whose last container went meanwhile is stopped by the next
// pass.
func (f *fileSystem) recordDaemonExit(ctx context.Context, cfg *config.Config, id daemonID) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	daemon := f.newDaemon(cfg, id)
	state, err := f.systemd.ActiveState(ctx, daemon.metadata.Unit)
	if err != nil {
		return err
	}

	if state.Running() {
		return nil
	}

	// Keep the metadata, so the daemon's files are cleaned up once unused.
	// A daemon whose tmpfs runtime dir is gone went with a reboot, which is
	// no crash.
	if _, err := os.Stat(daemon.runtimeDir); err != nil {
		return nil
	}

	// Mark the failure once in persisted metadata so restarts do not double
	// count or re-report it; the next start writes fresh metadata. A daemon
	// without metadata is skipped: with nowhere to mark the failure, every
	// pass would report it again.
	metadata, err := f.store.GetDaemon(daemon.metadata.ChainID)
	if errdefs.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return err
	}

	if !metadata.FailedAt.IsZero() {
		return nil
	}

	metadata.FailedAt = time.Now().UTC()
	if err := f.store.PutDaemon(metadata); err != nil {
		return err
	}

	metrics.DaemonUnexpectedExitCount.Inc()
	log.G(ctx).WithField("unit", metadata.Unit).Warn("daemon exited while in use, its containers must be recreated")
	return nil
}

// listDaemonUnitStates returns the active state of each daemon unit in the
// slice by daemon ID. A unit of the slice that names no daemon, such as a
// preheat unit, is left out.
func (f *fileSystem) listDaemonUnitStates(ctx context.Context, cfg *config.Config) (map[daemonID]systemd.ActiveState, error) {
	units, err := f.systemd.ListUnits(ctx, cfg.Cgroup.Slice, daemonUnitPattern)
	if err != nil {
		return nil, err
	}

	states := make(map[daemonID]systemd.ActiveState, len(units))
	for name, state := range units {
		if id, ok := daemonIDFromUnit(name); ok {
			states[id] = state
		}
	}

	return states, nil
}

// listPreheatUnitStates returns the active state of each preheat unit in the
// slice by daemon ID. A unit of the slice that names no preheat is left out.
func (f *fileSystem) listPreheatUnitStates(ctx context.Context, cfg *config.Config) (map[daemonID]systemd.ActiveState, error) {
	units, err := f.systemd.ListUnits(ctx, cfg.Cgroup.Slice, preheatUnitPattern)
	if err != nil {
		return nil, err
	}

	states := make(map[daemonID]systemd.ActiveState, len(units))
	for name, state := range units {
		if id, ok := daemonIDFromPreheatUnit(name); ok {
			states[id] = state
		}
	}

	return states, nil
}

// cleanupStalePreheats stops any preheat units a previous run left behind and
// removes their runtime directories, including any credentials left on tmpfs.
//
//	[1] scan runtime dir
//	    readdir  <runtime_dir>/preheat/
//
//	[2] stop leftover preheat units
//	    listPreheatUnitStates (nydusd-preheat-*.service) ─▶ StopUnit
//
//	[3] remove runtime dirs (including credentials on tmpfs)
//	    rm -rf   <runtime_dir>/preheat/<chainID>/
func (f *fileSystem) cleanupStalePreheats(ctx context.Context) {
	cfg := f.cfg.Load()
	entries, err := os.ReadDir(cfg.PreheatRuntimesDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}

		log.G(ctx).WithError(err).Warn("read preheat directories")
	} else if len(entries) == 0 {
		return
	}

	states, err := f.listPreheatUnitStates(ctx, cfg)
	if err != nil {
		log.G(ctx).WithError(err).Warn("list stale preheat units")
	}

	for id, state := range states {
		if state.Stopped() {
			continue
		}

		if err := f.systemd.StopUnit(ctx, id.PreheatUnit()); err != nil {
			log.G(ctx).WithError(err).WithField("unit", id.PreheatUnit()).Warn("stop stale preheat unit")
		}
	}

	for _, entry := range entries {
		if _, ok := daemonIDFromHex(entry.Name()); !ok {
			continue
		}

		path := filepath.Join(cfg.PreheatRuntimesDir(), entry.Name())
		if err := os.RemoveAll(path); err != nil {
			log.G(ctx).WithError(err).WithField("path", path).Warn("remove stale preheat directory")
		}
	}
}
