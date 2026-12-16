/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

const (
	// listDaemonsTimeout bounds listing running daemons when a Secret changes.
	listDaemonsTimeout = 10 * time.Second
)

// daemonSyncState caches a running daemon's immutable registry reference and the
// sha256 digest of the last credential it accepted or rejected.
type daemonSyncState struct {
	// reference is the resolved registry host and repository of the daemon.
	reference registry.Reference

	// digest is the sha256 of the last credential accepted or rejected, zero
	// before the first sync.
	digest [sha256.Size]byte
}

// credentialSyncer keeps the registry credential of every running daemon
// current: when Secrets change it coalesces notifications on notifyCh, lists
// running daemons onto queue, resolves each daemon's latest credential against
// its cached reference, and calls the daemon API only when the credential
// digest changed.
//
//	K8s Secret burst ─▶ notify() ─▶ notifyCh (buffer 1, coalesced, non-blocking)
//	                                     │
//	                                     ▼ (background goroutine in run)
//	                               enqueueDaemons(ctx)
//	                                 ├─ cgroup.List (running nydusd-*)
//	                                 ├─ prune exited daemons from daemons
//	                                 └─ queue.Add(id)
//	                                       │
//	                                       ▼ (workqueue, maxConcurrentDaemons workers)
//	                                 dequeueDaemon(ctx) ─▶ syncDaemon(ctx, id)
//	                                   ├─ daemonLocker.Lock(id)
//	                                   ├─ loadDaemon (/run/nydus-snapshotter/nydusd/a1b2.../config.yaml)
//	                                   ├─ keychain.Resolve ─▶ same sha256 ─▶ skip
//	                                   └─ PUT /api/v1/backend/auth/basic
//	                                        over /run/nydus-snapshotter/nydusd/a1b2....sock
type credentialSyncer struct {
	// cfg is the current config, swapped on reload.
	cfg *atomic.Pointer[config.Config]

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// cgroup lists running daemons.
	cgroup cgroup.Cgroup

	// daemonLocker serializes credential sync against daemon start/stop.
	daemonLocker kmutex.KeyedLocker

	// newDaemonClient returns a client of a daemon API socket.
	newDaemonClient func(socket string) nydusd.Client

	// notifyCh coalesces Secret change notifications off the informer goroutine.
	notifyCh chan struct{}

	// queue holds the daemon IDs to sync, deduplicated and rate-limited on
	// retry.
	queue workqueue.TypedRateLimitingInterface[daemonID]

	// mu guards daemons.
	mu sync.RWMutex

	// daemons caches each running daemon's reference and last synced digest.
	daemons map[daemonID]daemonSyncState
}

// newCredentialSyncer returns a credentialSyncer that syncs credentials from
// keychain to running daemons.
func newCredentialSyncer(
	cfg *atomic.Pointer[config.Config],
	keychain keychain.Keychain,
	cg cgroup.Cgroup,
	daemonLocker kmutex.KeyedLocker,
	newDaemonClient func(socket string) nydusd.Client,
) *credentialSyncer {
	return &credentialSyncer{
		cfg:             cfg,
		keychain:        keychain,
		cgroup:          cg,
		daemonLocker:    daemonLocker,
		newDaemonClient: newDaemonClient,
		notifyCh:        make(chan struct{}, 1),
		queue:           workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[daemonID]()),
		daemons:         make(map[daemonID]daemonSyncState),
	}
}

// run starts the notification listener and sync workers, blocking until ctx is
// done.
func (c *credentialSyncer) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer c.queue.ShutDown()

	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.notifyCh:
				c.enqueueDaemons(ctx)
			}
		}
	})

	for range maxConcurrentDaemons {
		wg.Go(func() {
			for c.dequeueDaemon(ctx) {
			}
		})
	}

	<-ctx.Done()
}

// notify wakes the background listener without blocking the informer callback;
// Secret bursts coalesce into a single pending signal.
func (c *credentialSyncer) notify() {
	select {
	case c.notifyCh <- struct{}{}:
	default:
	}
}

// enqueueDaemons lists running daemons, deletes exited entries from the cache,
// and adds every running daemon ID to queue.
func (c *credentialSyncer) enqueueDaemons(ctx context.Context) {
	listCtx, cancel := context.WithTimeout(ctx, listDaemonsTimeout)
	defer cancel()

	states, err := c.cgroup.List(listCtx, daemonNamePrefix)
	if err != nil {
		log.G(ctx).WithError(err).Warn("list daemons to sync credentials")
		return
	}

	running := make(map[daemonID]struct{}, len(states))
	for name, state := range states {
		if !state.IsRunning() {
			continue
		}

		if id, ok := daemonIDFromName(name); ok {
			running[id] = struct{}{}
		}
	}

	// Delete cached state of daemons torn down since the last listing.
	c.mu.Lock()
	maps.DeleteFunc(c.daemons, func(id daemonID, _ daemonSyncState) bool {
		_, ok := running[id]
		return !ok
	})
	c.mu.Unlock()

	for id := range running {
		c.queue.Add(id)
	}
}

// dequeueDaemon takes one daemon ID from queue, syncs its credential, and
// requeues it with backoff on retryable errors.
func (c *credentialSyncer) dequeueDaemon(ctx context.Context) bool {
	id, shutdown := c.queue.Get()
	if shutdown {
		return false
	}
	defer c.queue.Done(id)

	if err := c.syncDaemon(ctx, id); err != nil {
		log.G(ctx).WithError(err).WithField("name", id.Name()).Warn("sync credential, retrying")
		c.queue.AddRateLimited(id)
		return true
	}

	c.queue.Forget(id)

	return true
}

// syncDaemon resolves the latest credential of a daemon and updates it over
// the daemon's API socket unless unchanged or already rejected. Only retryable
// failures return a non-nil error.
func (c *credentialSyncer) syncDaemon(ctx context.Context, id daemonID) error {
	cfg := c.cfg.Load()
	lockCtx, cancel := context.WithTimeout(ctx, 2*cfg.Nydusd.MountTimeout)
	defer cancel()

	// Serialize with MountImage / stopDaemon using the same hex daemonID key so
	// a starting daemon finishes before its credential is synced.
	if err := c.daemonLocker.Lock(lockCtx, string(id)); err != nil {
		return err
	}
	defer c.daemonLocker.Unlock(string(id))

	logger := log.G(ctx).WithField("name", id.Name())
	state, ok := c.loadDaemon(logger, cfg, id)
	if !ok {
		return nil
	}

	credential, err := c.keychain.Resolve(ctx, &state.reference)
	if err != nil {
		logger.WithError(err).Error("skip syncing credential")
		return nil
	}

	// Keep the daemon's last credential when none is left, as after a secret
	// delete.
	if credential == "" {
		return nil
	}

	digest := sha256.Sum256([]byte(credential))
	if state.digest == digest {
		return nil
	}

	err = c.newDaemonClient(cfg.DaemonSocketPath(string(id))).UpdateBasicAuth(ctx, credential)
	switch {
	case err == nil:
		metrics.DaemonCredentialSyncCount.Inc()
		c.storeDaemonDigest(id, digest)
		logger.WithField("registry", state.reference.Registry).Info("daemon credential updated")
		return nil
	case errdefs.IsNotImplemented(err):
		logger.WithError(err).Error("daemon does not support credential updates")
		c.storeDaemonDigest(id, digest)
		return nil
	case errdefs.IsInvalidArgument(err):
		// A retry sends the same credential and fails the same way.
		metrics.DaemonCredentialSyncCount.Inc()
		metrics.DaemonCredentialSyncFailureCount.Inc()
		logger.WithError(err).Error("daemon rejected credential")
		c.storeDaemonDigest(id, digest)
		return nil
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		logger.WithError(err).Debug("skip syncing credential to a stopped daemon")
		c.deleteDaemon(id)
		return nil
	default:
		// Without an answer the daemon may hold either credential, so clear
		// what was synced before and retry.
		metrics.DaemonCredentialSyncCount.Inc()
		metrics.DaemonCredentialSyncFailureCount.Inc()
		c.storeDaemonDigest(id, [sha256.Size]byte{})
		return err
	}
}

// loadDaemon returns the cached state of id, or loads and caches its registry
// reference from the daemon's rendered config.yaml on a cold cache.
func (c *credentialSyncer) loadDaemon(logger *log.Entry, cfg *config.Config, id daemonID) (daemonSyncState, bool) {
	c.mu.RLock()
	state := c.daemons[id]
	c.mu.RUnlock()
	if state.reference.Registry != "" {
		return state, true
	}

	configPath := filepath.Join(cfg.DaemonRuntimeDir(string(id)), "config.yaml")
	var nydusConfig config.NydusConfig
	err := nydusConfig.Load(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return daemonSyncState{}, false
	}

	if err != nil {
		logger.WithError(err).Error("skip syncing credential")
		return daemonSyncState{}, false
	}

	parsedURL, err := url.Parse(nydusConfig.Backend.Config.Addr)
	if err != nil || parsedURL.Host == "" || nydusConfig.Backend.Config.Repository == "" {
		logger.WithError(err).Error("skip syncing credential: invalid backend reference in daemon config")
		return daemonSyncState{}, false
	}

	reference := registry.Reference{
		Name:       parsedURL.Host + "/" + nydusConfig.Backend.Config.Repository,
		Registry:   parsedURL.Host,
		Repository: nydusConfig.Backend.Config.Repository,
	}

	c.mu.Lock()
	state = c.daemons[id]
	state.reference = reference
	c.daemons[id] = state
	c.mu.Unlock()

	return state, true
}

// storeDaemonReference caches the immutable registry host and repository of a
// daemon when its config is written.
func (c *credentialSyncer) storeDaemonReference(id daemonID, host, repository string) {
	reference := registry.Reference{
		Name:       host + "/" + repository,
		Registry:   host,
		Repository: repository,
	}

	c.mu.Lock()
	state := c.daemons[id]
	state.reference = reference
	c.daemons[id] = state
	c.mu.Unlock()
}

// storeDaemonDigest updates the last synced credential digest of a cached
// daemon.
func (c *credentialSyncer) storeDaemonDigest(id daemonID, digest [sha256.Size]byte) {
	c.mu.Lock()
	if state, ok := c.daemons[id]; ok {
		state.digest = digest
		c.daemons[id] = state
	}
	c.mu.Unlock()
}

// deleteDaemon removes the cached state of a daemon when it starts or stops.
func (c *credentialSyncer) deleteDaemon(id daemonID) {
	c.mu.Lock()
	delete(c.daemons, id)
	c.mu.Unlock()
}
