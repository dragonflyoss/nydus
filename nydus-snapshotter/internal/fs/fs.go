/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/fs_mock.go -source fs.go -package mocks

// Package fs is the remote file system behind the snapshotter: it manages one
// nydusd systemd unit per Nydus image (keyed by bootstrap ChainID), mounts
// each image's rootfs, keeps registry credentials fresh, runs image preheats
// and exports daemon metrics.
//
// # Callers & Entrypoints
//
//	snapshotter ──▶ MountImage(image)
//	                  ├─ lock(chainID)
//	                  ├─ already active & healthy ─▶ return mountpoint
//	                  ├─ resolve registry endpoint + credential (keychain)
//	                  ├─ link bootstrap & blob metas into <cache_dir> (under gcLock)
//	                  ├─ write config.yaml on tmpfs & persist metadata (nydusd.db)
//	                  ├─ start systemd unit nydusd-<id>.service (under system-nydusd.slice)
//	                  └─ wait ready & probe daemon API ─▶ return <root_dir>/nydusd/<id>/mnt
//
//	snapshotter ──▶ ReconcileDaemons(used)
//	                  ├─ retry deferred cgroup limits (limits.go)
//	                  ├─ listDaemonStates(systemd) ∪ store.ListDaemons(nydusd.db)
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
//	                  ├─ render preheat config on tmpfs, start nydusd-preheat-<id>.service
//	                  ├─ poll unit exit & state.json (live blob progress)
//	                  └─ record preheated/failed blobs in nydusd.db, clean tmpfs, retain 24h
//
//	metrics.Srv ──▶ Gather()
//	                  ├─ list daemons from nydusd.db (skip if empty)
//	                  ├─ scrape each daemon socket /metrics in parallel (2s timeout)
//	                  └─ attach chain_id + image labels & merge MetricFamilies
//
//	server      ──▶ Serve() / Stop()
//	                  ├─ Serve: if kube_secret enabled, watch K8s Secrets (keychain.Run)
//	                  │         ─▶ workqueue (credentialSyncer) ─▶ PUT /api/v1/backend/auth/basic
//	                  └─ Stop:  cancel syncer, stop active preheats (preheater.stop), wg.Wait
//
// # On-Disk & Runtime Layout
//
//	<root_dir>/
//	├── nydusd.db                           persisted daemon & blob metadata (store)
//	├── cache/                              shared blob cache (protected by gcLock)
//	└── nydusd/<id>/
//	    ├── image.boot                      hard-linked bootstrap
//	    └── mnt/                            FUSE mountpoint
//
//	<runtime_dir>/ (tmpfs, credentials never hit disk)
//	├── nydusd/
//	│   ├── <id>.sock                       daemon HTTP API & /metrics unix socket
//	│   └── <id>/config.yaml                rendered daemon config (incl. auth)
//	└── preheat/<id>/
//	    ├── config.yaml                     rendered preheat config (incl. auth)
//	    └── state.json                      live blob download progress
//
//	systemd: system-nydusd.slice
//	├── nydusd-<id>.service                 long-running image daemon
//	└── nydusd-preheat-<id>.service         oneshot preheat worker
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
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/util/kmutex"
)

const (
	// Version is the nydus format this package serves, the value nydusify
	// gives the nydus-fs-version label of a Nydus v3 bootstrap layer.
	Version = "7"
)

const (
	// maxConcurrentDaemons is the maximum number of daemons reconciled, probed,
	// scraped or synced at once.
	maxConcurrentDaemons = 8
)

// Image identifies the nydus image a container rootfs is built on.
type Image struct {
	// ChainID is the chain ID of the bootstrap layer, its snapshot.ref.
	ChainID string

	// Ref is the image reference blobs are read from.
	Ref string

	// SnapshotFSDir is the bootstrap snapshot's fs dir holding image/.
	SnapshotFSDir string

	// PrefetchScope overrides the configured prefetch scope when set.
	PrefetchScope string
}

// UsedFunc returns the chain IDs of the images snapshots still use.
type UsedFunc func(ctx context.Context) (map[string]struct{}, error)

// FileSystem serves the images of one nydus format version.
type FileSystem interface {
	// Gatherer gathers the metrics of the running daemons.
	prometheus.Gatherer

	// MountImage ensures the daemon serving the image is ready and returns its
	// mountpoint.
	MountImage(ctx context.Context, image *Image) (string, error)

	// ReconcileDaemons stops every daemon whose image is no longer used,
	// forgets daemons that are gone, probes active daemons and retries
	// deferred cgroup limits.
	ReconcileDaemons(ctx context.Context, used UsedFunc) error

	// ListRunningBlobs returns the IDs of the blobs every recorded daemon
	// references. It fails while a daemon runs without metadata, because
	// that daemon's blobs are unknown.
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

	// Serve keeps the registry credentials of the daemons current until Stop:
	// with kube_secret it watches the keychain and syncs changed credentials
	// to the daemons reading with them.
	Serve()

	// Stop stops the credential syncer and cancels active preheats, waiting
	// for them to exit.
	Stop()
}

// fileSystem is the Nydus v3 FileSystem: one systemd unit per image, keyed
// by the bootstrap layer's chain ID.
type fileSystem struct {
	// cfg is the current config, swapped on reload.
	cfg atomic.Pointer[config.Config]

	// systemd starts and stops daemon units.
	systemd systemd.Systemd

	// store persists daemons and blobs.
	store store.Store

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// hosts resolves registry endpoints from certs.d.
	hosts *registry.Hosts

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

	// unresponsiveDaemons holds the daemonIDs that failed their last health
	// check, reported once.
	unresponsiveDaemons sync.Map

	// preheater runs and tracks image preheats.
	*preheater

	// cgroupLimitsMu serializes applyCgroupLimits, so the limits of the latest
	// config are the ones applied last.
	cgroupLimitsMu sync.Mutex

	// cgroupLimitsDeferred reports limits ReconcileDaemons still has to apply:
	// a slice memory.max deferred until usage drops, or limits that failed.
	cgroupLimitsDeferred atomic.Bool

	// ctx bounds background workers started by Serve until Stop is called.
	ctx context.Context

	// cancel cancels ctx when Stop is called.
	cancel context.CancelFunc

	// stopMu serializes cancel in Stop with starting workers in Serve.
	stopMu sync.Mutex

	// wg waits for background workers started by Serve.
	wg sync.WaitGroup
}

// New returns the Nydus v3 file system. It starts the daemon slice with its
// limits, applies the daemon limits to the daemons already running and cleans
// up any preheats a previous run left behind.
//
//	[1] create persistent & runtime dirs (0700)
//	    mkdir -p  <cache_dir>, <root_dir>/nydusd, <runtime_dir>/{nydusd,preheat}
//
//	[2] initialize mount driver & apply cgroup limits
//	    limitSlice    ─▶ StartSlice (system-nydusd.slice)
//	    limitDaemons  ─▶ SetResources on running nydusd-*.service units
//
//	[3] clean stale preheats from a previous run
//	    cleanupStale  ─▶ StopUnit nydusd-preheat-*.service & rm -rf <runtime_dir>/preheat/<chainID>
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

	fsCtx, cancel := context.WithCancel(context.Background())
	fs := &fileSystem{
		systemd:         systemd,
		store:           store,
		keychain:        keychain,
		hosts:           registry.NewHosts(cfg.Registry.ConfigPath),
		driver:          mountDriver,
		newDaemonClient: nydusd.NewClient,
		daemonLocker:    kmutex.New(),
		gcLock:          gcLock,
		ctx:             fsCtx,
		cancel:          cancel,
	}
	fs.cfg.Store(cfg)
	fs.preheater = newPreheater(fs, cfg.Preheat.MaxConcurrentImages)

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
	fs.preheater.cleanupStale(ctx)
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
	d := f.newDaemon(cfg, id)
	state, err := f.waitForUnitToSettle(ctx, cfg, d.metadata.Unit)
	if err != nil {
		return "", fmt.Errorf("wait for unit %s to settle: %w", d.metadata.Unit, err)
	}

	if state == systemd.ActiveStateActive {
		return f.reuseDaemon(ctx, d)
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
	if err := f.startDaemon(ctx, cfg, d, ref, image); err != nil {
		metrics.DaemonStartFailureCount.Inc()

		// Clean up any half-started daemon or metadata using a fresh deadline
		// in case ctx is already canceled or timed out.
		stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*cfg.Nydusd.MountTimeout)
		defer stopCancel()

		if stopErr := f.stopDaemon(stopCtx, d); stopErr != nil {
			log.G(ctx).WithError(stopErr).WithField("unit", d.metadata.Unit).Error("stop daemon after failed start")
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
		if err := f.systemd.SetResources(ctx, d.metadata.Unit, resources); err != nil {
			log.G(ctx).WithError(err).WithField("unit", d.metadata.Unit).Warn("apply reloaded daemon limits")
		}
	}

	return d.metadata.Mountpoint, nil
}

// ReconcileDaemons stops every daemon whose image is no longer used, forgets
// daemons that are gone, probes active daemons and retries deferred cgroup
// limits.
//
//	[1] retry any deferred cgroup limits
//	    cgroupLimitsDeferred ─▶ applyCgroupLimits
//
//	[2] collect daemons from systemd units and nydusd.db
//	    ListUnits (nydusd-*.service) ∪ ListDaemons (nydusd.db)
//
//	[3] partition by snapshot usage (used) and unit state
//	    unused or not running ─▶ reconcileDaemon in parallel (lock ─▶ recheck ─▶ stopDaemon)
//	    in use & active       ─▶ probeDaemons (health check, warn once on hang)
func (f *fileSystem) ReconcileDaemons(ctx context.Context, used UsedFunc) error {
	// Retry deferred limits: usage may have dropped below a memory.max, and
	// what failed may work now.
	if f.cgroupLimitsDeferred.Load() {
		if err := f.applyCgroupLimits(ctx); err != nil {
			log.G(ctx).WithError(err).Warn("apply deferred limits")
		}
	}

	cfg := f.cfg.Load()
	daemonStates, err := f.listDaemonStates(ctx, cfg)
	if err != nil {
		return err
	}

	// Include recorded daemons whose systemd unit is already gone, e.g. after
	// a reboot or exit, so their files and metadata are still cleaned up.
	storedDaemons, err := f.store.ListDaemons()
	if err != nil {
		return err
	}
	for _, d := range storedDaemons {
		if id, err := daemonIDFromChainID(d.ChainID); err == nil {
			if _, exists := daemonStates[id]; !exists {
				daemonStates[id] = systemd.ActiveStateInactive
			}
		}
	}

	// Mark the images in use with one walk; only the other daemons are
	// checked again under their lock.
	usedChainIDs, err := used(ctx)
	if err != nil {
		return err
	}

	// A running daemon in use is kept, and probed once it is active. Any
	// other is reconciled.
	var reconcileIDs, activeIDs []daemonID
	runningCount := 0
	for id, state := range daemonStates {
		if state.Running() {
			runningCount++
		}

		_, ok := usedChainIDs[id.ChainID()]
		if !ok || !state.Running() {
			reconcileIDs = append(reconcileIDs, id)
		} else if state == systemd.ActiveStateActive {
			activeIDs = append(activeIDs, id)
		}
	}
	metrics.RunningDaemonGauge.Set(float64(runningCount))

	// Reconcile the candidates in parallel, each under the lock of its image.
	// One that fails keeps its error and does not hold up the others.
	errs := make([]error, len(reconcileIDs))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(reconcileIDs), func(i int) {
		if err := f.reconcileDaemon(ctx, cfg, reconcileIDs[i], used); err != nil {
			errs[i] = fmt.Errorf("reconcile %s: %w", reconcileIDs[i].Unit(), err)
		}
	})

	f.probeDaemons(ctx, cfg, activeIDs)

	// A pass that ended early says so; what it left, the next one picks up.
	return errors.Join(append(errs, ctx.Err())...)
}

// ListRunningBlobs returns the IDs of the blobs every recorded daemon
// references. It fails while a daemon runs without metadata, because that
// daemon's blobs are unknown.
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
	for _, d := range daemons {
		daemonChainIDs[d.ChainID] = struct{}{}
		for _, blob := range d.Blobs {
			blobs[blob] = struct{}{}
		}
	}

	// A daemon running without metadata, as after nydusd.db was lost, reads
	// blobs no metadata names. Fail rather than leave them out, so cache GC
	// evicts nothing meanwhile.
	daemonStates, err := f.listDaemonStates(ctx, f.cfg.Load())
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

// Serve keeps the registry credentials of the daemons current until Stop: with
// kube_secret it watches the keychain and syncs changed credentials to the
// daemons reading with them.
//
//	[1] without kube_secret ─▶ return immediately
//
//	[2] with kube_secret
//	    keychain.Run(ctx, syncer.enqueue) ─▶ watch Secret changes
//	    syncer.run(ctx)                   ─▶ sync updated credentials via workqueue
func (f *fileSystem) Serve() {
	// Only the credentials of kube_secret change behind the snapshotter.
	if !f.cfg.Load().Keychain.KubeSecret.Enable {
		return
	}

	syncer := newCredentialSyncer(f.keychain, f.store, f.newDaemonClient)

	f.stopMu.Lock()
	if f.ctx.Err() != nil {
		f.stopMu.Unlock()
		return
	}
	f.wg.Go(func() { f.keychain.Run(f.ctx, syncer.enqueue) })
	f.wg.Go(func() { syncer.run(f.ctx) })
	f.stopMu.Unlock()

	f.wg.Wait()
}

// Stop stops the credential syncer and cancels active preheats, waiting for
// them to exit.
func (f *fileSystem) Stop() {
	f.stopMu.Lock()
	f.cancel()
	f.stopMu.Unlock()

	f.preheater.stop()
	f.wg.Wait()
}

// probeDaemons checks the health of the daemons in use, reporting each once
// when it stops answering and once when it answers again, and forgets daemons
// that are gone. A daemon that does not answer may still serve its containers,
// so it is never stopped here.
func (f *fileSystem) probeDaemons(ctx context.Context, cfg *config.Config, ids []daemonID) {
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(ids), func(i int) {
		d := f.newDaemon(cfg, ids[i])
		err := f.checkDaemonHealth(ctx, d)
		// A pass that ended tells nothing about the daemon.
		if ctx.Err() != nil {
			return
		}

		logger := log.G(ctx).WithField("unit", d.metadata.Unit)
		if err != nil {
			if _, loaded := f.unresponsiveDaemons.LoadOrStore(d.id, struct{}{}); !loaded {
				logger.WithError(err).Warn("daemon does not answer, its containers may hang")
			}

			return
		}

		if _, loaded := f.unresponsiveDaemons.LoadAndDelete(d.id); loaded {
			logger.Info("daemon answers again")
		}
	})

	unresponsiveCount := 0
	f.unresponsiveDaemons.Range(func(key, _ any) bool {
		id := key.(daemonID)
		if !slices.Contains(ids, id) {
			f.unresponsiveDaemons.Delete(id)
			return true
		}

		unresponsiveCount++
		return true
	})
	metrics.UnresponsiveDaemonGauge.Set(float64(unresponsiveCount))
}

// reconcileDaemon stops the daemon of an image when unused, or records an
// unexpected exit when in use and no longer running.
func (f *fileSystem) reconcileDaemon(ctx context.Context, cfg *config.Config, id daemonID, used UsedFunc) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	// Count users under the lock, so a container prepared meanwhile keeps
	// its daemon.
	usedChainIDs, err := used(ctx)
	if err != nil {
		return err
	}
	_, inUse := usedChainIDs[id.ChainID()]

	d := f.newDaemon(cfg, id)
	state, err := f.systemd.ActiveState(ctx, d.metadata.Unit)
	if err != nil {
		return err
	}

	if inUse && state.Running() {
		return nil
	}

	if inUse {
		// Keep the metadata, so the daemon's files are cleaned up once unused.
		// A daemon whose tmpfs runtime dir is gone went with a reboot, which
		// is no crash.
		if _, err := os.Stat(d.runtimeDir); err != nil {
			return nil
		}

		// Mark the failure once in persisted metadata so restarts do not double
		// count or re-report it; the next start writes fresh metadata.
		metadata, err := f.store.GetDaemon(d.metadata.ChainID)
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

	log.G(ctx).WithField("unit", d.metadata.Unit).Info("stopping unused daemon")
	return f.stopDaemon(ctx, d)
}

// listDaemonStates returns the active state of each daemon in the slice by
// daemon ID. A unit of the slice that names no daemon is left out.
func (f *fileSystem) listDaemonStates(ctx context.Context, cfg *config.Config) (map[daemonID]systemd.ActiveState, error) {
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
