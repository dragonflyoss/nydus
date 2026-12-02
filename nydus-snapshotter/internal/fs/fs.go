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
	"maps"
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
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// Version is the nydus format this package serves, the value nydusify
	// gives the nydus-fs-version label of a Nydus v3 bootstrap layer.
	Version = "7"
)

const (
	// mountTimeoutFactor is how many mount timeouts a Mount may take, its
	// wait for another start or release of the image included. The stop after
	// a failed start may take as many again.
	mountTimeoutFactor = 2

	// daemonConcurrency bounds the daemons released, probed or scraped at
	// once.
	daemonConcurrency = 8
)

// Image identifies the nydus image a container rootfs is built on.
type Image struct {
	// ChainID is the chain ID of the bootstrap layer, its snapshot.ref.
	ChainID string

	// Ref is the image reference blobs are read from.
	Ref string

	// BootstrapDir is the bootstrap snapshot's fs dir holding image/.
	BootstrapDir string

	// PrefetchScope overrides the configured prefetch scope when set.
	PrefetchScope string
}

// UsedFunc returns the chain IDs of the images snapshots still use.
type UsedFunc func(ctx context.Context) (map[string]struct{}, error)

// FileSystem serves the images of one nydus format version.
type FileSystem interface {
	// Gatherer gathers the metrics of the running daemons.
	prometheus.Gatherer

	// Mount ensures the daemon serving the image is ready and returns its
	// mountpoint.
	Mount(ctx context.Context, image *Image) (string, error)

	// Release stops every daemon whose image is no longer used and forgets
	// daemons that are gone.
	Release(ctx context.Context, used UsedFunc) error

	// RunningBlobs returns the IDs of the blobs every recorded daemon
	// references. It fails while a daemon runs without a record, because
	// that daemon's blobs are unknown.
	RunningBlobs(ctx context.Context) (map[string]struct{}, error)

	// Reload switches to a reloaded config: its cgroup limits apply now, the
	// rest to daemons started later.
	Reload(ctx context.Context, cfg *config.Config) error

	// Run keeps the registry credentials of the daemons current and runs the
	// preheats until ctx is done: it watches the keychain and pushes a
	// changed credential to the daemons reading with it.
	Run(ctx context.Context)

	// Preheat starts the preheat of the image, read with the credential. A
	// pending or running preheat of the same image is left as it is and the
	// credential is not used; a finished one is replaced. When
	// max_concurrent_images preheats are already active, it returns
	// errdefs.ErrResourceExhausted.
	Preheat(ctx context.Context, image *Image, credential *PreheatCredential) error

	// StatPreheat returns the preheat of the image of a chain ID.
	StatPreheat(chainID string) (*Preheat, error)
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

	// newClient returns a client of a daemon API socket.
	newClient func(socket string) nydusd.Client

	// daemonLocker serializes the start and release of one image.
	daemonLocker kmutex.KeyedLocker

	// gcLock is held from linking a daemon's blob metas into the cache until
	// its record protects them, so cache GC never evicts a blob the daemon is
	// about to use.
	gcLock sync.Locker

	// unresponsiveDaemonsMu guards unresponsiveDaemons.
	unresponsiveDaemonsMu sync.Mutex

	// unresponsiveDaemons holds the daemons that failed their last health
	// check, reported once.
	unresponsiveDaemons map[daemonID]struct{}

	// preheater runs and tracks image preheats.
	preheater *preheater

	// cgroupLimitsMu serializes applyCgroupLimits, so the limits of the latest
	// config are the ones applied last.
	cgroupLimitsMu sync.Mutex

	// cgroupLimitsDeferred reports limits Release still has to apply: a
	// slice memory.max deferred until usage drops, or limits that failed.
	cgroupLimitsDeferred atomic.Bool
}

// New returns the Nydus v3 file system. It starts the daemon slice with its
// limits, applies the daemon limits to the daemons already running and cleans
// up any preheats a previous run left behind.
func New(ctx context.Context, cfg *config.Config, systemd systemd.Systemd, store store.Store, keychain keychain.Keychain, gcLock sync.Locker) (FileSystem, error) {
	for _, dir := range []string{cfg.CacheDir(), cfg.DaemonRootsDir(), cfg.DaemonRuntimesDir(), cfg.PreheatRuntimesDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	drv, err := driver.New(cfg.Nydusd.Driver)
	if err != nil {
		return nil, err
	}

	fs := &fileSystem{
		systemd:      systemd,
		store:        store,
		keychain:     keychain,
		hosts:        registry.NewHosts(cfg.Registry.ConfigPath),
		driver:       drv,
		newClient:    nydusd.NewClient,
		daemonLocker: kmutex.New(),
		gcLock:       gcLock,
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
	fs.preheater.cleanup(ctx)

	return fs, nil
}

// Mount ensures the daemon serving the image is ready and returns its
// mountpoint.
func (f *fileSystem) Mount(ctx context.Context, image *Image) (string, error) {
	id, err := daemonIDFromChainID(image.ChainID)
	if err != nil {
		return "", err
	}

	// Bound the wait and the start: containerd holds its metadata lock across
	// Prepare and View.
	ctx, cancel := context.WithTimeout(ctx, f.mountTimeout(f.cfg.Load()))
	defer cancel()
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return "", fmt.Errorf("lock daemon %s: %w", id.Unit(), err)
	}
	defer f.daemonLocker.Unlock(string(id))

	cfg := f.cfg.Load()
	daemon := f.daemon(cfg, id)
	state, err := f.settledUnitState(ctx, cfg, daemon.record.Unit)
	if err != nil {
		return "", fmt.Errorf("wait for unit %s to settle: %w", daemon.record.Unit, err)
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
	metrics.DaemonStartsTotal.Inc()
	if err := f.startDaemon(ctx, cfg, daemon, ref, image); err != nil {
		metrics.DaemonStartFailuresTotal.Inc()
		f.abortDaemonStart(ctx, cfg, daemon)
		return "", err
	}
	metrics.DaemonStartDuration.Observe(time.Since(start).Seconds())

	// A reload that listed the units before this one started missed it.
	if latest := f.cfg.Load(); latest != cfg {
		resources := systemd.Resources{
			MemoryHigh: uint64(latest.Cgroup.Daemon.MemoryHigh),
			CPUs:       latest.Cgroup.Daemon.CPUs,
		}
		if err := f.systemd.SetResources(ctx, daemon.record.Unit, resources); err != nil {
			log.G(ctx).WithError(err).WithField("unit", daemon.record.Unit).Warn("apply reloaded daemon limits")
		}
	}

	return daemon.record.Mountpoint, nil
}

// Release stops every daemon whose image is no longer used and forgets
// daemons that are gone.
func (f *fileSystem) Release(ctx context.Context, used UsedFunc) error {
	// Retry deferred limits: usage may have dropped below a memory.max, and
	// what failed may work now.
	if f.cgroupLimitsDeferred.Load() {
		if err := f.applyCgroupLimits(ctx); err != nil {
			log.G(ctx).WithError(err).Warn("apply deferred limits")
		}
	}

	cfg := f.cfg.Load()
	daemons, err := f.daemonUnits(ctx, cfg)
	if err != nil {
		return err
	}

	// Include recorded daemons whose systemd unit is already gone, e.g. after
	// a reboot or exit, so their files and records are still cleaned up.
	records, err := f.store.ListDaemons()
	if err != nil {
		return err
	}
	for _, record := range records {
		if id, err := daemonIDFromChainID(record.ChainID); err == nil {
			if _, exists := daemons[id]; !exists {
				daemons[id] = systemd.ActiveStateInactive
			}
		}
	}

	// Mark the images in use with one walk; only the other daemons are
	// checked again under their lock.
	inUse, err := used(ctx)
	if err != nil {
		return err
	}

	// A running daemon in use is kept, and probed once it is active. Any
	// other is a candidate.
	var candidates, active []daemonID
	running := 0
	for id, state := range daemons {
		if state.Running() {
			running++
		}

		_, ok := inUse[id.ChainID()]
		if !ok || !state.Running() {
			candidates = append(candidates, id)
		} else if state == systemd.ActiveStateActive {
			active = append(active, id)
		}
	}
	metrics.RunningDaemons.Set(float64(running))

	// Release the candidates in parallel, each under the lock of its image.
	// One that fails keeps its error and does not hold up the others.
	errs := make([]error, len(candidates))
	workqueue.ParallelizeUntil(ctx, daemonConcurrency, len(candidates), func(i int) {
		if err := f.releaseDaemon(ctx, cfg, candidates[i], used); err != nil {
			errs[i] = fmt.Errorf("release %s: %w", candidates[i].Unit(), err)
		}
	})

	f.probeDaemons(ctx, cfg, active)

	// A pass that ended early says so; what it left, the next one picks up.
	return errors.Join(append(errs, ctx.Err())...)
}

// RunningBlobs returns the IDs of the blobs every recorded daemon references.
// It fails while a daemon runs without a record, because that daemon's blobs
// are unknown.
func (f *fileSystem) RunningBlobs(ctx context.Context) (map[string]struct{}, error) {
	// A start records its daemon before its unit and a release deletes the
	// record after the unit, so the records hold the blobs of every daemon
	// this snapshotter started.
	records, err := f.store.ListDaemons()
	if err != nil {
		return nil, err
	}

	recorded := make(map[string]struct{}, len(records))
	blobs := make(map[string]struct{})
	for _, record := range records {
		recorded[record.ChainID] = struct{}{}
		for _, blob := range record.Blobs {
			blobs[blob] = struct{}{}
		}
	}

	// A daemon running without a record, as after nydusd.db was lost, reads
	// blobs no record names until its next Mount records it. Fail rather
	// than leave them out, so cache GC evicts nothing meanwhile.
	units, err := f.daemonUnits(ctx, f.cfg.Load())
	if err != nil {
		return nil, err
	}

	for id, state := range units {
		if !state.Running() {
			continue
		}

		if _, ok := recorded[id.ChainID()]; !ok {
			return nil, fmt.Errorf("daemon %s runs without a record, its blobs are unknown: %w", id.Unit(), errdefs.ErrFailedPrecondition)
		}
	}

	return blobs, nil
}

// probeDaemons checks the health of the daemons in use, counts those that do
// not answer and forgets those that are gone.
func (f *fileSystem) probeDaemons(ctx context.Context, cfg *config.Config, ids []daemonID) {
	workqueue.ParallelizeUntil(ctx, daemonConcurrency, len(ids), func(i int) {
		f.probeDaemon(ctx, f.daemon(cfg, ids[i]))
	})

	f.unresponsiveDaemonsMu.Lock()
	defer f.unresponsiveDaemonsMu.Unlock()

	maps.DeleteFunc(f.unresponsiveDaemons, func(id daemonID, _ struct{}) bool {
		return !slices.Contains(ids, id)
	})
	metrics.UnresponsiveDaemons.Set(float64(len(f.unresponsiveDaemons)))
}

// probeDaemon checks that the mount of a daemon is in place and its API
// answers. It reports the daemon when it stops and when it resumes answering.
// A daemon that does not answer may still serve its containers, so it is
// never stopped here.
func (f *fileSystem) probeDaemon(ctx context.Context, daemon *nydusDaemon) {
	err := f.checkDaemonReady(ctx, daemon)

	// A pass that ended tells nothing about the daemon.
	if ctx.Err() != nil {
		return
	}

	logger := log.G(ctx).WithField("unit", daemon.record.Unit)
	if err != nil {
		if f.markUnresponsiveDaemon(daemon.id) {
			logger.WithError(err).Warn("daemon does not answer, its containers may hang")
		}

		return
	}

	if f.clearUnresponsiveDaemon(daemon.id) {
		logger.Info("daemon answers again")
	}
}

// markUnresponsiveDaemon records a daemon as unresponsive and reports whether
// it was newly marked.
func (f *fileSystem) markUnresponsiveDaemon(id daemonID) bool {
	f.unresponsiveDaemonsMu.Lock()
	defer f.unresponsiveDaemonsMu.Unlock()

	if _, reported := f.unresponsiveDaemons[id]; reported {
		return false
	}

	if f.unresponsiveDaemons == nil {
		f.unresponsiveDaemons = make(map[daemonID]struct{})
	}
	f.unresponsiveDaemons[id] = struct{}{}
	return true
}

// clearUnresponsiveDaemon clears a daemon's unresponsive mark and reports
// whether it was previously marked.
func (f *fileSystem) clearUnresponsiveDaemon(id daemonID) bool {
	f.unresponsiveDaemonsMu.Lock()
	defer f.unresponsiveDaemonsMu.Unlock()

	if _, reported := f.unresponsiveDaemons[id]; !reported {
		return false
	}

	delete(f.unresponsiveDaemons, id)
	return true
}

// releaseDaemon stops the daemon of an image when the image is unused.
func (f *fileSystem) releaseDaemon(ctx context.Context, cfg *config.Config, id daemonID, used UsedFunc) error {
	if err := f.daemonLocker.Lock(ctx, string(id)); err != nil {
		return err
	}
	defer f.daemonLocker.Unlock(string(id))

	// Count users under the lock, so a container prepared meanwhile keeps
	// its daemon.
	images, err := used(ctx)
	if err != nil {
		return err
	}
	_, inUse := images[id.ChainID()]

	daemon := f.daemon(cfg, id)
	state, err := f.systemd.ActiveState(ctx, daemon.record.Unit)
	if err != nil {
		return err
	}

	if inUse && state.Running() {
		return nil
	}

	if inUse {
		// Keep the record, so the daemon's files are cleaned up once unused.
		// A daemon whose tmpfs runtime dir is gone went with a reboot, which
		// is no crash.
		if _, err := os.Stat(daemon.runtimeDir); err != nil {
			return nil
		}

		return f.recordDaemonFailure(ctx, daemon)
	}

	log.G(ctx).WithField("unit", daemon.record.Unit).Info("stopping unused daemon")
	return f.stopDaemon(ctx, daemon)
}

// recordDaemonFailure records that a daemon exited while its image was in
// use, and counts and reports it once: a record that tells the failure was
// reported, by this snapshotter or the one before its restart. The next start
// of the daemon writes a new record.
func (f *fileSystem) recordDaemonFailure(ctx context.Context, daemon *nydusDaemon) error {
	record, err := f.store.GetDaemon(daemon.record.ChainID)
	if err != nil {
		return err
	}

	if !record.FailedAt.IsZero() {
		return nil
	}

	record.FailedAt = time.Now().UTC()
	if err := f.store.PutDaemon(record); err != nil {
		return err
	}

	metrics.DaemonUnexpectedExitsTotal.Inc()
	log.G(ctx).WithField("unit", record.Unit).Warn("daemon exited while in use, its containers must be recreated")
	return nil
}

// daemonUnits returns the active state of the daemon units of the slice by
// daemon ID. A unit of the slice that names no daemon is left out.
func (f *fileSystem) daemonUnits(ctx context.Context, cfg *config.Config) (map[daemonID]systemd.ActiveState, error) {
	units, err := f.systemd.ListUnits(ctx, cfg.Cgroup.Slice, daemonUnitPattern)
	if err != nil {
		return nil, err
	}

	daemons := make(map[daemonID]systemd.ActiveState, len(units))
	for name, state := range units {
		if id, ok := daemonIDFromUnit(name); ok {
			daemons[id] = state
		}
	}

	return daemons, nil
}

// mountTimeout returns how long a Mount may take.
func (f *fileSystem) mountTimeout(cfg *config.Config) time.Duration {
	return mountTimeoutFactor * cfg.Nydusd.MountTimeout
}
