/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/fs_mock.go -source fs.go -package mocks

// Package fs is the remote file system behind the snapshotter: it runs one
// nydus daemon per image via cgroup.Cgroup, monitors readiness and watchdog
// keep-alives over sdnotify, mounts images and keeps registry credentials
// current.
package fs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/sync/errgroup"
	"k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/sdnotify"
)

const (
	// Version is the nydus format this package serves, the value nydusify
	// gives the nydus-fs-version label of a Nydus Bootstrap Layer.
	Version = "7"

	// maxConcurrentDaemons is the maximum number of daemons reconciled,
	// scraped, limited or synced at once.
	maxConcurrentDaemons = 8
)

// Image identifies the nydus image a container rootfs is built on.
type Image struct {
	// ChainID is the chain ID of the Nydus Bootstrap Layer, its snapshot.ref.
	ChainID string

	// Ref is the image reference blobs are read from.
	Ref string

	// SnapshotFSDir is the bootstrap snapshot's fs directory, formatted as
	// <root_dir>/snapshots/<snapshot_id>/fs, holding image/image.boot and
	// image/<blob>.blob.meta.
	SnapshotFSDir string

	// PrefetchScope overrides the configured prefetch scope when set.
	PrefetchScope string
}

// ImageState describes a Nydus Bootstrap Layer's image reference and whether
// any active or view snapshot still uses it.
type ImageState struct {
	// Ref is the image reference.
	Ref string

	// Used reports whether any active or view snapshot still uses the image.
	Used bool
}

// ListImagesFunc returns the state of every Nydus Bootstrap Layer keyed by
// chain ID.
type ListImagesFunc func(ctx context.Context) (map[string]ImageState, error)

// FileSystem serves the images of one nydus format version.
type FileSystem interface {
	// Gatherer gathers node-aggregated metrics across running daemons.
	prometheus.Gatherer

	// GatherDaemons gathers unaggregated per-daemon metrics labelled with
	// chain_id and image.
	GatherDaemons() ([]*dto.MetricFamily, error)

	// MountImage ensures the daemon serving the image is ready and returns its
	// mountpoint.
	MountImage(ctx context.Context, image *Image) (string, error)

	// FetchToken fetches the registry token of an image being pulled, so its
	// daemon starts with one. A failure is only logged, as a daemon without a
	// token fetches its own.
	FetchToken(ctx context.Context, imageRef string)

	// ReconcileDaemons stops every daemon whose image is no longer used,
	// cleans up directories of stopped daemons, records daemons that exited
	// while in use, stops hung daemons past watchdog_timeout, probes active
	// daemons and retries deferred cgroup limits.
	ReconcileDaemons(ctx context.Context, listImages ListImagesFunc) error

	// ApplyConfig switches to a new config: its cgroup limits apply now,
	// the rest to daemons started later.
	ApplyConfig(ctx context.Context, cfg *config.Config) error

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

	// Close stops active preheats and closes notify socket listeners without
	// stopping running daemons.
	Close()
}

// fileSystem is the Nydus v3 FileSystem: it runs one nydus daemon per image
// under cgroup.Cgroup, monitors readiness and watchdog keep-alives through
// sdnotify sockets, keeps registry credentials fresh, runs image preheats and
// exports daemon metrics without a separate state database.
//
// # Callers & Entrypoints
//
//	snapshotter ──▶ FetchToken(imageRef)
//	                  └─ resolve registry endpoint + credential ─▶ tokenCache.Fetch
//
//	snapshotter ──▶ MountImage(image)
//	                  ├─ lock(chainID)
//	                  ├─ already active & healthy ─▶ return mountpoint
//	                  ├─ resolve registry endpoint + credential (keychain)
//	                  ├─ link bootstrap & blob metas into <cache_dir>, touch .gc.lock
//	                  ├─ write config.yaml & bind the notify socket on tmpfs
//	                  ├─ cgroup.Start nydusd-<chainID> (under cgroup.parent)
//	                  └─ wait READY=1 & probe daemon API ─▶ return <root_dir>/nydusd/<chainID>/mnt
//
//	snapshotter ──▶ ReconcileDaemons(listImages)
//	                  ├─ retry deferred cgroup limits (limit.go)
//	                  ├─ cgroup.List(nydusd-) ∪ dirs under <root_dir>/nydusd/
//	                  ├─ parallel reconcile (maxConcurrentDaemons = 8):
//	                  │   ├─ unused          ─▶ cgroup.Stop, unmount, rm files
//	                  │   ├─ in use & exited ─▶ report the exit once, rm the runtime dir
//	                  │   └─ in use & active ─▶ stop hung ones, probe the rest
//	                  └─ update RunningDaemonGauge / UnresponsiveDaemonGauge
//
//	config.Watch ─▶ ApplyConfig(cfg)
//	                  ├─ swap atomic cfg pointer (new daemons pick up full config)
//	                  └─ apply cgroup limits immediately to parent & running daemons
//
//	preheat.Svc ──▶ PreheatImage(image, credential) / StatPreheat(chainID)
//	                  ├─ enforce max_concurrent_images, deduplicate active image
//	                  ├─ render preheat config on tmpfs, cgroup.Start nydusd-preheat-<chainID>
//	                  ├─ poll process exit & state.json (live blob progress)
//	                  └─ clean tmpfs, keep the result 24h and failed logs until the next preheat
//
//	metrics.Srv ──▶ Gather() (/metrics) / GatherDaemons() (/metrics/daemons)
//	                  ├─ scrape each daemon socket /metrics in parallel (singleflight, 2s timeout)
//	                  ├─ Gather:        fold into monotonic node totals (no chain_id/image)
//	                  └─ GatherDaemons: attach chain_id + image labels & merge MetricFamilies
//
//	server      ──▶ Run(ctx) / Close()
//	                  ├─ Run:   if kube_secret enabled, watch K8s Secrets (keychain.Run)
//	                  │         ─▶ workqueue (credentialSyncer) ─▶ PUT /api/v1/backend/auth/basic
//	                  └─ Close: cancel active preheats & wait for them to exit, close notify sockets
//
// # On-Disk & Runtime Layout
//
// Refer to the Paths section of docs/design/snapshotter.md. The bootstrap and blob
// metas are hard-linked out of the snapshot, so removing a snapshot leaves the
// files the daemon still reads.
//
//	cgroup.parent (system-nydusd.slice under systemd, /sys/fs/cgroup/nydusd under cgroupfs)
//	├── nydusd-a1b2c3...            long-running image daemon
//	└── nydusd-preheat-a1b2c3...    oneshot preheat worker
//
// # Read Path
//
//	container read(/usr/bin/foo)
//	  │  overlay lowerdir = /var/lib/nydus-snapshotter/nydusd/a1b2c3.../mnt
//	  ▼
//	nydus (FUSE)
//	  [1] /var/lib/nydus-snapshotter/nydusd/a1b2c3.../image.boot (bootstrap, metadata only)
//	      inode tree + chunk table ─▶ chunk N of foo is at offset Y of blob 9f8e...
//	  [2] LocalBlobCache(9f8e...).read_at(Y)   (nydus-storage/src/cache/local.rs)
//	      /var/lib/nydus-snapshotter/cache/9f8e....blob.meta ─▶ Y falls in chunk group G
//	      /var/lib/nydus-snapshotter/cache/9f8e....group.map ─▶ ready bit of G
//	        ├─ ready     ─▶ pread /var/lib/nydus-snapshotter/cache/9f8e....blob.data at Y
//	        │               (mmap + memcpy once every group is ready)
//	        └─ not ready ─▶ range GET from the registry (fetch_size, 2 MiB)
//	                        ─▶ zstd decode + crc32c check
//	                        ─▶ write /var/lib/nydus-snapshotter/cache/9f8e....blob.data at Y
//	                        ─▶ set ready bit of G in 9f8e....group.map ─▶ return
//
// Cache paths use cfg.CacheDir(), which defaults to /var/lib/nydus-snapshotter/cache
// unless storage.dir is set, shared by the daemon config, blob meta links and cache GC.
type fileSystem struct {
	// cfg is the current config, swapped on reload.
	cfg atomic.Pointer[config.Config]

	// cgroup starts, stops and limits daemon and preheat processes.
	cgroup cgroup.Cgroup

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// driver mounts images.
	driver driver.Driver

	// newDaemonClient returns a client of a daemon API socket.
	newDaemonClient func(socket string) nydusd.Client

	// daemonLocker serializes mounting, reconciling and credential syncing of
	// one image's daemon, keyed by hex daemonID string.
	daemonLocker kmutex.KeyedLocker

	// preheater runs and tracks image preheats.
	preheater *preheater

	// credentialSyncer syncs rotated Kubernetes secrets to running daemons;
	// nil when kube_secret is disabled.
	credentialSyncer *credentialSyncer

	// metricsGatherer scrapes and aggregates daemon metrics for /metrics and
	// /metrics/daemons.
	metricsGatherer *metricsGatherer

	// notifySockets maps daemonID to its active *sdnotify.Socket listener.
	notifySockets sync.Map

	// mountpointCache caches verified daemon mountpoints for mountpointCacheTTL
	// so repeated Prepare and Mounts calls skip systemd, mountinfo and /healthy
	// checks while still synchronized by daemonLocker.
	mountpointCache *cache.Expiring

	// tokenCache keeps the registry tokens daemons start with.
	tokenCache *registry.TokenCache

	// imageRefs maps chainID to imageRef for Prometheus metric labelling,
	// populated on MountImage and refreshed/pruned on ReconcileDaemons.
	imageRefs sync.Map

	// cgroupLimitsMu serializes applyCgroupLimits, so the limits of the latest
	// config are the ones applied last.
	cgroupLimitsMu sync.Mutex

	// cgroupLimitsDeferred reports limits ReconcileDaemons still has to apply:
	// a parent memory.max deferred until usage drops, or limits that failed.
	cgroupLimitsDeferred atomic.Bool
}

// New returns the Nydus v3 file system. It creates required directories,
// configures parent and running daemon cgroup limits, cleans stale preheats
// and re-binds notify sockets for running daemons that outlived a restart.
//
//	[1] create persistent & runtime dirs (mode 0700)
//	    /var/lib/nydus-snapshotter/{cache,nydusd,preheat}
//	    /run/nydus-snapshotter/{nydusd,preheat}
//
//	[2] initialize mount driver & apply cgroup limits
//	    limitParent   ─▶ SetParentResources (system-nydusd.slice or /sys/fs/cgroup/nydusd)
//	    limitDaemons  ─▶ SetResources on running nydusd-* and nydusd-preheat-*
//
//	[3] clean stale preheats & rebind notify sockets for running daemons
//	    preheater.cleanupStale ─▶ cgroup.Stop nydusd-preheat-* & rm -rf /run/nydus-snapshotter/preheat/*
//	    rebindNotifySockets    ─▶ bind /run/nydus-snapshotter/nydusd/a1b2c3.../notify (fresh watchdog grace)
func New(ctx context.Context, cfg *config.Config, cg cgroup.Cgroup, keychain keychain.Keychain) (FileSystem, error) {
	dirs := []string{
		cfg.CacheDir(),
		cfg.DaemonRootsDir(),
		cfg.DaemonRuntimesDir(),
		cfg.PreheatRootsDir(),
		cfg.PreheatRuntimesDir(),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	mountDriver, err := driver.New(cfg.Nydusd.Driver)
	if err != nil {
		return nil, err
	}

	fs := &fileSystem{
		cgroup:          cg,
		keychain:        keychain,
		driver:          mountDriver,
		newDaemonClient: nydusd.New,
		daemonLocker:    kmutex.New(),
		mountpointCache: cache.NewExpiring(),
		tokenCache:      registry.NewTokenCache(),
	}
	fs.cfg.Store(cfg)
	fs.preheater = newPreheater(&fs.cfg, cg)
	fs.metricsGatherer = newMetricsGatherer(&fs.cfg, cg, &fs.imageRefs, fs.newDaemonClient)
	if cfg.Keychain.KubeSecret.Enable {
		fs.credentialSyncer = newCredentialSyncer(&fs.cfg, keychain, cg, fs.daemonLocker, fs.newDaemonClient)
	}

	deferred, err := fs.limitParent(ctx, cfg)
	if err != nil {
		return nil, err
	}

	// Daemons that outlived a restart take the limits this start read.
	if err := fs.limitDaemons(ctx, cfg); err != nil {
		log.G(ctx).WithError(err).Warn("apply daemon limits, retrying on reconcile")
		deferred = true
	}
	fs.cgroupLimitsDeferred.Store(deferred)

	fs.preheater.cleanupStale(ctx)
	fs.rebindNotifySockets(ctx, cfg)
	return fs, nil
}

// MountImage ensures the daemon serving the image is ready and returns its
// mountpoint (e.g. /var/lib/nydus-snapshotter/nydusd/a1b2c3.../mnt).
//
//	[1] serialize per-image mount/reconcile
//	    daemonLocker.Lock("a1b2c3...") (bounded by 2 * mount_timeout)
//	    mountpointCache.Get(id) ─▶ hit ─▶ return .../mnt
//
//	[2] wait for any in-flight transition
//	    waitForDaemonSettled ─▶ State == active ─▶ reuseDaemon ─▶ cache ─▶ return .../mnt
//
//	[3] start a new daemon (on failure, roll back with stopDaemon under WithoutCancel)
//	    keychain.IsSynced() ─▶ ParseReference ─▶ startDaemon ─▶ cache
//
//	[4] apply reloaded cgroup limits if config changed mid-start
//	    SetResources ─▶ nydusd-a1b2c3...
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
		return "", fmt.Errorf("lock daemon %s: %w", id.Name(), err)
	}
	defer f.daemonLocker.Unlock(string(id))

	if mountpoint, ok := f.mountpointCache.Get(id); ok {
		return mountpoint.(string), nil
	}

	cfg := f.cfg.Load()
	daemon := f.newDaemon(cfg, id)
	state, err := f.waitForDaemonSettled(ctx, cfg, daemon.id.Name())
	if err != nil {
		return "", fmt.Errorf("wait for daemon %s to settle: %w", daemon.id.Name(), err)
	}

	if image.Ref != "" {
		f.imageRefs.Store(image.ChainID, image.Ref)
	}

	if state == cgroup.StateActive {
		mountpoint, err := f.reuseDaemon(ctx, daemon)
		if err != nil {
			f.mountpointCache.Delete(id)
			return "", err
		}

		f.mountpointCache.Set(id, mountpoint, mountpointCacheTTL)
		return mountpoint, nil
	}

	// Fail fast before credentials are known, or the daemon could never get
	// them, and before anything of the daemon exists.
	if !f.keychain.IsSynced() {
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

		// Clean up any half-started daemon or files using a fresh deadline in
		// case ctx is already canceled or timed out.
		stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*cgroup.StopTimeout)
		defer stopCancel()

		if stopErr := f.stopDaemon(stopCtx, daemon); stopErr != nil {
			log.G(ctx).WithError(stopErr).WithField("name", daemon.id.Name()).Error("stop daemon after failed start")
		}

		return "", err
	}
	metrics.DaemonStartDuration.Observe(float64(time.Since(start).Milliseconds()))
	f.mountpointCache.Set(id, daemon.mountpoint, mountpointCacheTTL)

	// A reload that listed processes before this one started missed it.
	if latestCfg := f.cfg.Load(); latestCfg != cfg {
		resources := cgroup.NewResources(
			cgroup.WithMemoryHigh(uint64(latestCfg.Cgroup.Daemon.MemoryHigh)),
			cgroup.WithCPUs(latestCfg.Cgroup.Daemon.CPUs),
		)
		if err := f.cgroup.SetResources(ctx, daemon.id.Name(), resources); err != nil {
			f.cgroupLimitsDeferred.Store(true)
			log.G(ctx).WithError(err).WithField("name", daemon.id.Name()).Warn("apply reloaded daemon limits")
		}
	}

	return daemon.mountpoint, nil
}

// ReconcileDaemons stops every daemon whose image is no longer used, cleans
// directories of stopped daemons, records daemons that exited while in use,
// stops hung daemons past watchdog_timeout, probes active daemons and retries
// deferred cgroup limits.
//
//	[1] retry any deferred cgroup limits
//	    cgroupLimitsDeferred ─▶ applyCgroupLimits
//
//	[2] collect daemons from cgroup.List and the daemon dirs
//	    cgroup.List(nydusd-) ∪ readdir <root_dir>/nydusd/
//
//	[3] walk the metastore once
//	    listImages ─▶ image ref by chain ID (imageRefs) & used chain IDs
//
//	[4] partition by snapshot usage (used) and process state
//	    unused               ─▶ stopUnusedDaemon in parallel (lock ─▶ listImages ─▶ stopDaemon)
//	    in use & not running ─▶ stopExitedDaemon in parallel (lock ─▶ State ─▶ remove empty cgroup ─▶ cleanupExitedDaemon)
//	    in use & hung        ─▶ stopHungDaemon in parallel (lock ─▶ watchdog timeout ─▶ cgroup.Stop ─▶ cleanupExitedDaemon)
//	    in use & active      ─▶ probeDaemons (check mount and /healthy, warn on hang)
func (f *fileSystem) ReconcileDaemons(ctx context.Context, listImages ListImagesFunc) error {
	// Retry deferred limits: usage may have dropped below a memory.max, and
	// what failed may work now.
	if f.cgroupLimitsDeferred.Load() {
		if err := f.applyCgroupLimits(ctx); err != nil {
			log.G(ctx).WithError(err).Warn("apply deferred limits")
		}
	}

	cfg := f.cfg.Load()
	daemonStates, err := f.listDaemonStates(ctx)
	if err != nil {
		return err
	}

	// Include persisted daemon directories whose process is already gone (e.g.
	// after a reboot or exit) so their files are still reconciled.
	entries, err := os.ReadDir(cfg.DaemonRootsDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read daemon roots dir %s: %w", cfg.DaemonRootsDir(), err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		if id, ok := daemonIDFromHex(entry.Name()); ok {
			if _, exists := daemonStates[id]; !exists {
				daemonStates[id] = cgroup.StateInactive
			}
		}
	}

	if len(daemonStates) == 0 {
		metrics.RunningDaemonGauge.Set(0)
		metrics.UnresponsiveDaemonGauge.Set(0)
		f.imageRefs.Clear()
		return ctx.Err()
	}

	// Walk the metastore once for image refs and used images.
	images, err := listImages(ctx)
	if err != nil {
		return err
	}

	for chainID, image := range images {
		f.imageRefs.Store(chainID, image.Ref)
	}

	f.imageRefs.Range(func(key, _ any) bool {
		chainID := key.(string)
		if _, exists := images[chainID]; exists {
			return true
		}

		if id, err := daemonIDFromChainID(chainID); err == nil {
			if _, active := daemonStates[id]; active {
				return true
			}
		}

		f.imageRefs.Delete(key)
		return true
	})

	// Partition daemons by usage and process state.
	var unusedIDs, exitedIDs, hungIDs, activeIDs []daemonID
	runningCount := 0
	for id, state := range daemonStates {
		if state.IsRunning() {
			runningCount++
		}

		used := images[id.ChainID()].Used
		switch {
		case !used:
			unusedIDs = append(unusedIDs, id)
		case !state.IsRunning():
			exitedIDs = append(exitedIDs, id)
		case state == cgroup.StateActive:
			if value, ok := f.notifySockets.Load(id); ok && time.Since(value.(*sdnotify.Socket).LastWatchdogAt()) > cfg.Nydusd.WatchdogTimeout {
				hungIDs = append(hungIDs, id)
			} else {
				activeIDs = append(activeIDs, id)
			}
		}
	}
	metrics.RunningDaemonGauge.Set(float64(runningCount))

	// Reconcile unused, exited and hung daemons in parallel.
	unusedErrs := make([]error, len(unusedIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(unusedIDs), func(i int) {
		if err := f.stopUnusedDaemon(ctx, cfg, unusedIDs[i], listImages); err != nil {
			unusedErrs[i] = fmt.Errorf("reconcile %s: %w", unusedIDs[i].Name(), err)
		}
	})

	exitedErrs := make([]error, len(exitedIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(exitedIDs), func(i int) {
		if err := f.stopExitedDaemon(ctx, cfg, exitedIDs[i]); err != nil {
			exitedErrs[i] = fmt.Errorf("reconcile %s: %w", exitedIDs[i].Name(), err)
		}
	})

	hungErrs := make([]error, len(hungIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(hungIDs), func(i int) {
		if err := f.stopHungDaemon(ctx, cfg, hungIDs[i]); err != nil {
			hungErrs[i] = fmt.Errorf("reconcile %s: %w", hungIDs[i].Name(), err)
		}
	})

	if len(activeIDs) == 0 {
		metrics.UnresponsiveDaemonGauge.Set(0)
	} else {
		f.probeDaemons(ctx, cfg, activeIDs)
	}

	// A pass that ended early says so; what it left, the next one picks up.
	return errors.Join(slices.Concat(unusedErrs, exitedErrs, hungErrs, []error{ctx.Err()})...)
}

// ApplyConfig switches to a new config: its cgroup limits apply now, the
// rest to daemons started later.
func (f *fileSystem) ApplyConfig(ctx context.Context, cfg *config.Config) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	f.cfg.Store(cfg)
	return f.applyCgroupLimits(ctx)
}

// PreheatImage starts the preheat of the image, read with the credential.
func (f *fileSystem) PreheatImage(ctx context.Context, image *Image, credential *PreheatCredential) error {
	return f.preheater.PreheatImage(ctx, image, credential)
}

// StatPreheat returns the preheat of the image of a chain ID.
func (f *fileSystem) StatPreheat(chainID string) (*Preheat, error) {
	return f.preheater.StatPreheat(chainID)
}

// Gather returns node-aggregated metrics across running daemons without
// chain_id or image labels.
func (f *fileSystem) Gather() ([]*dto.MetricFamily, error) {
	return f.metricsGatherer.Gather()
}

// GatherDaemons returns unaggregated per-daemon metrics labelled with chain_id
// and image.
func (f *fileSystem) GatherDaemons() ([]*dto.MetricFamily, error) {
	return f.metricsGatherer.GatherDaemons()
}

// Run keeps the registry credentials of the daemons current until ctx is done:
// with kube_secret it watches the keychain and syncs changed credentials to
// the daemons reading with them. It returns an error when the keychain cannot
// watch.
//
//	[1] without kube_secret ─▶ return immediately
//
//	[2] with kube_secret
//	    keychain.Run(ctx, syncer.notify) ─▶ watch Secret changes
//	    syncer.run(ctx)                  ─▶ sync updated credentials via workqueue
func (f *fileSystem) Run(ctx context.Context) error {
	if f.credentialSyncer == nil {
		return nil
	}

	eg, ctx := errgroup.WithContext(ctx)
	eg.Go(func() error { return f.keychain.Run(ctx, f.credentialSyncer.notify) })
	eg.Go(func() error {
		f.credentialSyncer.run(ctx)
		return nil
	})

	return eg.Wait()
}

// Close stops active preheats and closes notify socket listeners without
// removing their paths or stopping running daemons.
func (f *fileSystem) Close() {
	f.preheater.close()
	f.notifySockets.Range(func(key, value any) bool {
		if _, ok := f.notifySockets.LoadAndDelete(key); ok {
			// Close stops the receive goroutine while keeping notify socket paths intact.
			_ = value.(*sdnotify.Socket).Close()
		}

		return true
	})
}

// rebindNotifySockets re-binds notify sockets for daemons already running when
// the snapshotter starts, giving each a fresh watchdog grace period.
func (f *fileSystem) rebindNotifySockets(ctx context.Context, cfg *config.Config) {
	states, err := f.listDaemonStates(ctx)
	if err != nil {
		log.G(ctx).WithError(err).Warn("list running daemons to rebind notify sockets")
		return
	}

	for id, state := range states {
		if !state.IsRunning() {
			continue
		}

		d := f.newDaemon(cfg, id)
		if err := os.MkdirAll(d.runtimeDir, 0o700); err != nil {
			log.G(ctx).WithError(err).WithField("name", id.Name()).Warn("create runtime dir to rebind notify socket")
			continue
		}

		socket, err := sdnotify.Listen(d.notifySocketPath)
		if err != nil {
			log.G(ctx).WithError(err).WithField("name", id.Name()).Warn("rebind notify socket, watchdog disabled for daemon")
			continue
		}

		f.notifySockets.Store(id, socket)
	}
}

// stopHungDaemon stops one hung daemon under its lock and cleans up its
// runtime state, unless its watchdog refreshed once the lock is held.
func (f *fileSystem) stopHungDaemon(ctx context.Context, cfg *config.Config, id daemonID) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	if value, ok := f.notifySockets.Load(id); !ok || time.Since(value.(*sdnotify.Socket).LastWatchdogAt()) <= cfg.Nydusd.WatchdogTimeout {
		return nil
	}

	log.G(ctx).WithFields(log.Fields{"name": id.Name(), "timeout": cfg.Nydusd.WatchdogTimeout}).Error("daemon sent no keep-alive within watchdog timeout, stopping it")
	if err := f.cgroup.Stop(ctx, id.Name()); err != nil {
		return err
	}

	f.cleanupExitedDaemon(ctx, f.newDaemon(cfg, id))
	return nil
}

// stopUnusedDaemon locks id, rechecks snapshot usage to ensure no container
// started using the image meanwhile, and stops and removes the daemon.
func (f *fileSystem) stopUnusedDaemon(ctx context.Context, cfg *config.Config, id daemonID, listImages ListImagesFunc) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	images, err := listImages(ctx)
	if err != nil {
		return err
	}

	if images[id.ChainID()].Used {
		return nil
	}

	daemon := f.newDaemon(cfg, id)
	log.G(ctx).WithField("name", daemon.id.Name()).Info("stopping unused daemon")
	return f.stopDaemon(ctx, daemon)
}

// stopExitedDaemon cleans up the cgroup and runtime state of an exited daemon
// still in use and reports its unexpected exit once, unless it runs again once
// the lock is held.
func (f *fileSystem) stopExitedDaemon(ctx context.Context, cfg *config.Config, id daemonID) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	daemon := f.newDaemon(cfg, id)
	state, err := f.cgroup.State(ctx, daemon.id.Name())
	if err != nil {
		return err
	}

	if state.IsRunning() {
		return nil
	}

	// A missing tmpfs runtime dir means either this exit was already reported
	// or the host rebooted (which is no crash).
	if _, err := os.Stat(daemon.runtimeDir); err != nil {
		return nil
	}

	// Remove any empty child cgroup left behind by an exited daemon under cgroupfs.
	if err := f.cgroup.Stop(ctx, daemon.id.Name()); err != nil {
		log.G(ctx).WithError(err).WithField("name", daemon.id.Name()).Warn("remove exited daemon cgroup")
	}

	f.cleanupExitedDaemon(ctx, daemon)
	return nil
}

// cleanupExitedDaemon closes the notify socket, deletes the tmpfs runtime
// directory (wiping credentials and marking the exit as reported) and
// increments the unexpected exit metric, keeping rootDir and its logs until
// containers are removed.
func (f *fileSystem) cleanupExitedDaemon(ctx context.Context, d *daemon) {
	f.mountpointCache.Delete(d.id)
	if value, ok := f.notifySockets.LoadAndDelete(d.id); ok {
		_ = value.(*sdnotify.Socket).Close()
	}

	for _, path := range []string{d.runtimeDir, d.socketPath} {
		if err := os.RemoveAll(path); err != nil {
			log.G(ctx).WithError(err).WithField("path", path).Warn("remove exited daemon runtime path")
		}
	}

	if f.credentialSyncer != nil {
		f.credentialSyncer.deleteDaemon(d.id)
	}
	metrics.DaemonUnexpectedExitCount.Inc()
	log.G(ctx).WithField("name", d.id.Name()).Warn("daemon exited while in use, its containers must be recreated")
}

// probeDaemons checks the health of the daemons in use and reports those that
// do not answer. A daemon that does not answer may still serve its containers,
// so it is never stopped here.
func (f *fileSystem) probeDaemons(ctx context.Context, cfg *config.Config, ids []daemonID) {
	if ctx.Err() != nil {
		return
	}

	daemons := make([]*daemon, 0, len(ids))
	mountpoints := make([]string, 0, len(ids))
	for _, id := range ids {
		daemon := f.newDaemon(cfg, id)
		daemons = append(daemons, daemon)
		mountpoints = append(mountpoints, daemon.mountpoint)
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
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		if err := f.checkDaemonHealth(probeCtx, daemon, mounted); err != nil {
			f.mountpointCache.Delete(daemon.id)
			unresponsiveCount.Add(1)
			log.G(ctx).WithError(err).WithField("name", daemon.id.Name()).Warn("daemon does not answer, its containers may hang")
		}
	})

	if ctx.Err() != nil {
		return
	}

	metrics.UnresponsiveDaemonGauge.Set(float64(unresponsiveCount.Load()))
}

// listDaemonStates returns the state of each managed daemon process by daemon
// ID, filtering out preheat processes that share the nydusd- prefix.
func (f *fileSystem) listDaemonStates(ctx context.Context) (map[daemonID]cgroup.State, error) {
	listed, err := f.cgroup.List(ctx, daemonNamePrefix)
	if err != nil {
		return nil, err
	}

	states := make(map[daemonID]cgroup.State, len(listed))
	for name, state := range listed {
		if id, ok := daemonIDFromName(name); ok {
			states[id] = state
		}
	}

	return states, nil
}
