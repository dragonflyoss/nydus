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
	"fmt"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
)

// syncedCredential tracks the last credential a daemon accepted or rejected.
type syncedCredential struct {
	// digest is the credential's sha256, so the plaintext credential is not
	// kept in memory.
	digest [sha256.Size]byte

	// createdAt is the daemon's creation time, telling a restarted daemon
	// apart.
	createdAt time.Time
}

// credentialSyncer keeps the registry credential of every running daemon
// current: when a Secret changes it queues all daemons, resolves each
// daemon's latest credential and updates only those whose digest changed.
//
//	K8s Secret change ─▶ keychain.Run ─▶ enqueue()
//	                                       ├─ ListDaemons (<root_dir>/nydusd.db)
//	                                       ├─ prune torn-down daemons from synced
//	                                       └─ queue.Add(chainID) (coalesced)
//	                                             │
//	                                             ▼ (workqueue, maxConcurrentDaemons workers)
//	                                       processNext(ctx)
//	                                             │
//	                                             ▼
//	                                       syncDaemonCredential(ctx, chainID)
//	                                       ├─ GetDaemon ─▶ NotFound: delete synced
//	                                       │            ─▶ starting: retry w/ backoff
//	                                       ├─ keychain.Resolve(ref)
//	                                       │   └─ empty or same (CreatedAt, sha256) ─▶ skip
//	                                       ├─ missing backend_auth_basic capability ─▶ store synced, skip
//	                                       └─ PUT /api/v1/backend/auth/basic ─▶ <runtime_dir>/nydusd/<chainID>.sock
//	                                           ├─ 200 / 404 / 400 / 403 ─▶ store synced, done
//	                                           ├─ ENOENT / ECONNREFUSED ─▶ delete synced, skip
//	                                           └─ other error           ─▶ delete synced, retry w/ backoff
type credentialSyncer struct {
	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// store lists and loads daemons.
	store store.Store

	// newDaemonClient returns a client of a daemon API socket.
	newDaemonClient func(socket string) nydusd.Client

	// queue holds the chain IDs of daemons to sync, deduplicated and
	// rate-limited on retry.
	queue workqueue.TypedRateLimitingInterface[string]

	// synced maps chain ID to the last syncedCredential each daemon accepted
	// or rejected, so unchanged credentials are skipped.
	synced *sync.Map
}

// newCredentialSyncer returns a credentialSyncer that syncs credentials from
// keychain to daemons in store.
func newCredentialSyncer(keychain keychain.Keychain, store store.Store, newDaemonClient func(socket string) nydusd.Client) *credentialSyncer {
	return &credentialSyncer{
		keychain:        keychain,
		store:           store,
		newDaemonClient: newDaemonClient,
		queue:           workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		synced:          &sync.Map{},
	}
}

// enqueue queues every daemon in store instead of maintaining a reverse index
// from secrets to images: a daemon whose credential is unchanged costs one
// lookup and no API call.
//
//	[1] list daemons from <root_dir>/nydusd.db
//	[2] prune torn-down daemons from c.synced
//	[3] add each chain ID to workqueue (coalesced)
func (c *credentialSyncer) enqueue() {
	daemons, err := c.store.ListDaemons()
	if err != nil {
		log.L.WithError(err).Warn("list daemons to sync credentials")
		return
	}

	// Forget what was synced to daemons torn down since.
	c.synced.Range(func(key, _ any) bool {
		chainID := key.(string)
		if !slices.ContainsFunc(daemons, func(d *store.Daemon) bool { return d.ChainID == chainID }) {
			c.synced.Delete(chainID)
		}

		return true
	})

	for _, d := range daemons {
		c.queue.Add(d.ChainID)
	}
}

// run starts the sync workers and blocks until ctx is done.
func (c *credentialSyncer) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer c.queue.ShutDown()

	for range maxConcurrentDaemons {
		wg.Go(func() {
			for c.processNext(ctx) {
			}
		})
	}

	<-ctx.Done()
}

// processNext pops one daemon from the queue, syncs its credential and
// requeues it with backoff on retryable errors.
func (c *credentialSyncer) processNext(ctx context.Context) bool {
	chainID, shutdown := c.queue.Get()
	if shutdown {
		return false
	}
	defer c.queue.Done(chainID)

	if err := c.syncDaemonCredential(ctx, chainID); err != nil {
		log.G(ctx).WithError(err).WithField("chain_id", chainID).Warn("sync credential, retrying")
		c.queue.AddRateLimited(chainID)
		return true
	}

	c.queue.Forget(chainID)
	return true
}

// syncDaemonCredential resolves the latest credential of a daemon and updates
// it over the daemon's API socket, unless unchanged or already rejected. Only
// retryable failures return a non-nil error.
//
//	[1] load daemon from <root_dir>/nydusd.db
//	    NotFound        ─▶ delete c.synced, return nil
//	    State==starting ─▶ return err (requeue with backoff)
//
//	[2] resolve latest credential & deduplicate by (CreatedAt, sha256)
//	    empty or unchanged ─▶ return nil (skip API call)
//
//	[3] skip daemons known to lack backend_auth_basic capability
//
//	[4] PUT /api/v1/backend/auth/basic ─▶ <runtime_dir>/nydusd/<chainID>.sock
//	    200 / 404 / 400 / 403 ─▶ store c.synced, return nil
//	    ENOENT / ECONNREFUSED ─▶ delete c.synced, return nil (daemon stopped)
//	    other error           ─▶ delete c.synced, return err (retry)
func (c *credentialSyncer) syncDaemonCredential(ctx context.Context, chainID string) error {
	d, err := c.store.GetDaemon(chainID)
	if errdefs.IsNotFound(err) {
		c.synced.Delete(chainID)
		return nil
	}

	if err != nil {
		return err
	}

	// A daemon still starting resolved its credential before this change, so
	// retry until its start completes.
	if d.State == store.DaemonStateStarting {
		return fmt.Errorf("daemon %s is still starting", d.Unit)
	}

	logger := log.G(ctx).WithField("unit", d.Unit)
	ref, err := registry.ParseReference(d.ImageRef)
	if err != nil {
		logger.WithError(err).Error("skip syncing credential")
		return nil
	}

	credential, err := c.keychain.Resolve(ctx, ref)
	if err != nil {
		logger.WithError(err).Error("skip syncing credential")
		return nil
	}

	// Keep the daemon's last credential when none is left, as after a
	// secret delete.
	if credential == "" {
		return nil
	}

	current := syncedCredential{
		createdAt: d.CreatedAt,
		digest:    sha256.Sum256([]byte(credential)),
	}
	if v, ok := c.synced.Load(chainID); ok {
		last := v.(syncedCredential)
		if last.digest == current.digest && last.createdAt.Equal(current.createdAt) {
			return nil
		}
	}

	// Sync only to a daemon that serves the call, which it lists as a
	// capability. When the daemon has not reached running state, capabilities
	// are unknown so the daemon is asked.
	if d.State == store.DaemonStateRunning && !slices.Contains(d.Capabilities, nydusd.CapabilityBackendAuthBasic) {
		logger.Debug("skip syncing credential to a daemon without the capability")
		c.synced.Store(chainID, current)
		return nil
	}

	err = c.newDaemonClient(d.SocketPath).UpdateBasicAuth(ctx, credential)
	switch {
	case err == nil:
		metrics.DaemonCredentialSyncCount.Inc()
		c.synced.Store(chainID, current)
		return nil
	case errdefs.IsNotImplemented(err):
		logger.WithError(err).Error("daemon does not support credential updates")
		c.synced.Store(chainID, current)
		return nil
	case errdefs.IsInvalidArgument(err), errdefs.IsPermissionDenied(err):
		// A retry sends the same credential and fails the same way.
		metrics.DaemonCredentialSyncCount.Inc()
		metrics.DaemonCredentialSyncFailureCount.Inc()
		logger.WithError(err).Error("daemon rejected credential")
		c.synced.Store(chainID, current)
		return nil
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		logger.WithError(err).Debug("skip syncing credential to a stopped daemon")
		c.synced.Delete(chainID)
		return nil
	default:
		// Without an answer the daemon may hold either credential, so forget
		// what was synced before and retry.
		metrics.DaemonCredentialSyncCount.Inc()
		metrics.DaemonCredentialSyncFailureCount.Inc()
		c.synced.Delete(chainID)
		return err
	}
}
