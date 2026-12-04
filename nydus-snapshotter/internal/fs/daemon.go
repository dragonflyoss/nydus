/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// unitPollInterval is the interval of unit state polling.
	unitPollInterval = 100 * time.Millisecond

	// oomScoreAdjust keeps daemons away from the OOM killer, as
	// containerd.service does.
	oomScoreAdjust = -999

	// limitNOFILE is the open file limit of a daemon, the same as the
	// snapshotter's own unit. nydus holds a file per blob and per FUSE handle
	// and, unlike a Go program, does not raise its own soft limit.
	limitNOFILE = 1048576
)

// daemon holds the paths and identity of a daemon serving an image.
//
//	<root_dir>/nydusd/<chainID>/             rootDir (persistent)
//	├── image.boot                           metadata.BootstrapPath
//	└── mnt/                                 metadata.Mountpoint
//
//	<runtime_dir>/nydusd/                    tmpfs (credentials never hit disk)
//	├── <chainID>.sock                       metadata.SocketPath
//	└── <chainID>/                           runtimeDir
//	    └── config.yaml                      configPath
type daemon struct {
	// metadata is the daemon's persisted metadata.
	metadata *store.Daemon

	// rootDir is the daemon's persistent directory, holding its bootstrap
	// and its mountpoint.
	rootDir string

	// runtimeDir is the daemon's tmpfs directory, holding its config.
	runtimeDir string

	// configPath is the daemon's rendered config file.
	configPath string

	// logLevel is the daemon's log level.
	logLevel string

	// id identifies the daemon.
	id daemonID
}

// newDaemon returns the paths and identity of the daemon serving an image.
func (f *fileSystem) newDaemon(cfg *config.Config, id daemonID) *daemon {
	return &daemon{
		metadata: &store.Daemon{
			ChainID:       id.ChainID(),
			Driver:        f.driver.Name(),
			BootstrapPath: filepath.Join(cfg.DaemonRootDir(string(id)), bootstrapFile),
			Mountpoint:    filepath.Join(cfg.DaemonRootDir(string(id)), "mnt"),
			SocketPath:    cfg.DaemonSocketPath(string(id)),
			Unit:          id.Unit(),
		},
		rootDir:    cfg.DaemonRootDir(string(id)),
		runtimeDir: cfg.DaemonRuntimeDir(string(id)),
		configPath: filepath.Join(cfg.DaemonRuntimeDir(string(id)), "config.yaml"),
		logLevel:   cfg.Nydusd.Log.Level,
		id:         id,
	}
}

// startDaemon prepares the daemon's files, renders its config and starts its
// unit, whose start job ends once the daemon reports ready.
//
//	[1] prepare files & seed cache
//	    prepareDaemon      ─▶ link image.boot & .blob.meta, PutDaemon (State=starting)
//
//	[2] render config & start systemd unit (Type=notify)
//	    writeDaemonConfig  ─▶ <runtime_dir>/nydusd/<chainID>/config.yaml
//	    StartTransientUnit ─▶ nydusd-<chainID>.service (waits for READY=1)
//
//	[3] verify mount & inspect API v1
//	    checkDaemonHealth  ─▶ Mounted(mnt) & GET /metrics
//	    GetDaemon          ─▶ GET /api/v1/daemon (version, capabilities)
//
//	[4] persist running metadata & blob usage
//	    <root_dir>/nydusd.db ◀─ PutDaemon (State=running, Version, Capabilities)
//	    <root_dir>/nydusd.db ◀─ UpdateBlobs (UsageCount++, UpdatedAt=now)
func (f *fileSystem) startDaemon(ctx context.Context, cfg *config.Config, d *daemon, ref *registry.Reference, image *Image) error {
	if err := f.prepareDaemon(cfg, d, ref, image); err != nil {
		return err
	}

	if err := f.writeDaemonConfig(ctx, cfg, d, ref, image.PrefetchScope); err != nil {
		return err
	}

	unit, err := f.buildDaemonUnit(cfg, d, ref)
	if err != nil {
		return err
	}

	// The unit is Type=notify: its start job ends once the daemon sent
	// READY=1, or fails when the daemon exits or the start timeout passes.
	if err := f.systemd.StartTransientUnit(ctx, unit); err != nil {
		return fmt.Errorf("%w, see journalctl -u %s", err, d.metadata.Unit)
	}

	// Check once what ready stands for, so a daemon that reported it without
	// its mount or its API fails here and not under a container.
	if err := f.checkDaemonHealth(ctx, d); err != nil {
		return fmt.Errorf("daemon %s reported ready but is not: %w", d.metadata.Unit, err)
	}

	daemonResp, err := f.newDaemonClient(d.metadata.SocketPath).GetDaemon(ctx)
	if errdefs.IsNotImplemented(err) {
		// Only the class reaches containerd: the daemon is not one this
		// snapshotter can manage, which no retry cures.
		return fmt.Errorf("daemon %s serves no API v1, nydus and nydus-snapshotter must be of one release: %v: %w", d.metadata.Unit, err, errdefs.ErrFailedPrecondition) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	if err != nil {
		return fmt.Errorf("get daemon %s: %w", d.metadata.Unit, err)
	}

	d.metadata.State = store.DaemonStateRunning
	d.metadata.Version = daemonResp.Version
	d.metadata.Capabilities = daemonResp.Capabilities
	log.G(ctx).WithFields(log.Fields{"unit": d.metadata.Unit, "version": daemonResp.Version, "git_commit": daemonResp.GitCommit, "capabilities": daemonResp.Capabilities}).Info("got daemon")
	if err := f.store.PutDaemon(d.metadata); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	now := time.Now().UTC()
	if err := f.store.UpdateBlobs(d.metadata.Blobs, func(blob *store.Blob) {
		blob.UsageCount++
		blob.UpdatedAt = now
	}); err != nil {
		log.G(ctx).WithError(err).WithField("unit", d.metadata.Unit).Warn("update blob usage")
	}

	return nil
}

// stopDaemon stops a daemon, detaches what its mount left behind and removes
// its files and metadata. The daemon unmounts on SIGTERM itself. Its logs stay
// in the journal.
//
//	[1] stop unit & detach mount
//	    StopUnit       nydusd-<chainID>.service
//	    umount (lazy)  <root_dir>/nydusd/<chainID>/mnt
//
//	[2] refresh blob timestamps (for cache GC TTL)
//	    <root_dir>/nydusd.db ◀─ UpdateBlobs (UpdatedAt = now)
//
//	[3] remove daemon files (shared <root_dir>/cache/ is left for GC)
//	    rm -rf         <root_dir>/nydusd/<chainID>/        (image.boot, mnt/)
//	    rm -rf         <runtime_dir>/nydusd/<chainID>/     (config.yaml)
//	    rm -rf         <runtime_dir>/nydusd/<chainID>.sock
//
//	[4] delete daemon metadata
//	    <root_dir>/nydusd.db ◀─ DeleteDaemon (<chainID>)
func (f *fileSystem) stopDaemon(ctx context.Context, d *daemon) error {
	if err := f.systemd.StopUnit(ctx, d.metadata.Unit); err != nil {
		return err
	}

	if err := f.driver.Unmount(d.metadata.Mountpoint); err != nil {
		return err
	}

	// Update when the blobs were last used; a daemon without metadata has no
	// blobs to update.
	metadata, err := f.store.GetDaemon(d.metadata.ChainID)
	if err != nil && !errdefs.IsNotFound(err) {
		log.G(ctx).WithError(err).WithField("unit", d.metadata.Unit).Warn("get daemon to update blob usage")
	}

	if metadata != nil {
		now := time.Now().UTC()
		if err := f.store.UpdateBlobs(metadata.Blobs, func(blob *store.Blob) {
			blob.UpdatedAt = now
		}); err != nil {
			log.G(ctx).WithError(err).WithField("unit", d.metadata.Unit).Warn("update blob usage")
		}
	}

	for _, path := range []string{d.rootDir, d.runtimeDir, d.metadata.SocketPath} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	return f.store.DeleteDaemon(d.metadata.ChainID)
}

// reuseDaemon returns the mountpoint of a running daemon once it answers. One
// that does not answer may still serve containers, so it is reported
// unavailable and never stopped here; ReconcileDaemons stops it once unused.
func (f *fileSystem) reuseDaemon(ctx context.Context, d *daemon) (string, error) {
	if err := f.checkDaemonHealth(ctx, d); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("check daemon %s: %w", d.metadata.Unit, ctx.Err())
		}

		// Only the class reaches containerd: a hung API's timeout would
		// otherwise resolve to DeadlineExceeded.
		return "", fmt.Errorf("daemon %s is not ready: %v: %w", d.metadata.Unit, err, errdefs.ErrUnavailable) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	return d.metadata.Mountpoint, nil
}

// prepareDaemon cleans up what a dead daemon left behind, links the bootstrap,
// seeds the cache and persists the daemon metadata.
//
//	[1] clean stale state
//	    umount (lazy)  <root_dir>/nydusd/<chainID>/mnt
//	    remove         <runtime_dir>/nydusd/<chainID>.sock
//
//	[2] create dirs (0700)
//	    mkdir -p       <root_dir>/nydusd/<chainID>/
//	    mkdir -p       <root_dir>/nydusd/<chainID>/mnt/
//	    mkdir -p       <runtime_dir>/nydusd/<chainID>/
//
//	[3] link bootstrap (replace existing) & scan blobs
//	    <root_dir>/snapshots/<id>/fs/image/
//	    ├── image.boot        ─▶ link ─▶ <root_dir>/nydusd/<chainID>/image.boot
//	    └── <blob>.blob.meta  ─▶ read ─▶ metadata.Blobs
//
//	[4] seed cache & persist metadata under gcLock (so GC never evicts the blobs)
//	    <root_dir>/snapshots/<id>/fs/image/<blob>.blob.meta
//	      ─▶ link (keep existing) ─▶ <root_dir>/cache/<blob>.blob.meta
//	    <root_dir>/nydusd.db      ◀─ PutDaemon (State=starting, Blobs, ImageRef)
func (f *fileSystem) prepareDaemon(cfg *config.Config, d *daemon, ref *registry.Reference, image *Image) error {
	if err := f.driver.Unmount(d.metadata.Mountpoint); err != nil {
		return err
	}

	if err := os.Remove(d.metadata.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale api socket: %w", err)
	}

	for _, dir := range []string{d.rootDir, d.metadata.Mountpoint, d.runtimeDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}

	// Link the bootstrap so removing it from one containerd namespace cannot
	// pull it from under a daemon serving another.
	layer, err := NewBootstrapLayer(image.SnapshotFSDir)
	if err != nil {
		return err
	}

	if err := layer.linkBootstrapTo(d.metadata.BootstrapPath); err != nil {
		return err
	}

	blobs, err := layer.Blobs()
	if err != nil {
		return err
	}

	d.metadata.State = store.DaemonStateStarting
	d.metadata.ImageRef = ref.Name
	d.metadata.Blobs = blobs
	d.metadata.CreatedAt = time.Now().UTC()

	// Hold off cache GC until the metadata protects the blobs; a running
	// daemon's blobs are protected by its metadata alone.
	f.gcLock.Lock()
	defer f.gcLock.Unlock()

	if err := layer.linkBlobMetasTo(cfg.CacheDir(), d.metadata.Blobs); err != nil {
		return err
	}

	// Save the daemon metadata before resolving its credential, so a secret
	// change from now on reaches the daemon.
	if err := f.store.PutDaemon(d.metadata); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	return nil
}

// waitForUnitToSettle polls the unit until its active state is neither
// activating nor deactivating.
func (f *fileSystem) waitForUnitToSettle(ctx context.Context, cfg *config.Config, unit string) (systemd.ActiveState, error) {
	var state systemd.ActiveState
	err := wait.PollUntilContextTimeout(ctx, unitPollInterval, cfg.Nydusd.MountTimeout, true, func(ctx context.Context) (bool, error) {
		activeState, err := f.systemd.ActiveState(ctx, unit)
		if err != nil {
			return false, err
		}

		state = activeState
		return state != systemd.ActiveStateActivating && state != systemd.ActiveStateDeactivating, nil
	})

	return state, err
}

// writeDaemonConfig resolves the registry endpoint and credential of ref and
// writes the daemon's nydus config into its runtime dir.
//
//	certs.d/<host>/hosts.toml ─▶ endpoint (Addr, SkipVerify, CACerts)
//	keychain                  ─▶ credential
//	                                 │
//	                                 ▼ (written on tmpfs)
//	<runtime_dir>/nydusd/<chainID>/config.yaml
//	  ◀─ rendered NydusConfig (Addr, Repository, Auth, TLS, Prefetch)
func (f *fileSystem) writeDaemonConfig(ctx context.Context, cfg *config.Config, d *daemon, ref *registry.Reference, prefetchScope string) error {
	endpoint, err := f.hosts.Resolve(ref.Registry)
	if err != nil {
		return err
	}

	credential, err := f.keychain.Resolve(ctx, ref)
	if err != nil {
		return fmt.Errorf("resolve credential of %s: %w", ref.Name, err)
	}

	nydusConfig := config.NewNydusConfig(cfg)
	nydusConfig.Backend.Config.Addr = endpoint.Addr
	nydusConfig.Backend.Config.Repository = ref.Repository
	nydusConfig.Backend.Config.Auth = credential
	if endpoint.SkipVerify || len(endpoint.CACerts) > 0 {
		nydusConfig.Backend.Config.HTTP.TLS = &config.NydusTLSConfig{
			SkipVerify: endpoint.SkipVerify,
			CACerts:    endpoint.CACerts,
		}
	}

	if prefetchScope != "" {
		nydusConfig.Prefetch.Scope = prefetchScope
	}

	return nydusConfig.Save(d.configPath)
}

// buildDaemonUnit returns the transient unit running a daemon.
//
//	cfg.Nydusd.Binary ─▶ EvalSymlinks ─▶ /opt/nydus-snapshotter/versions/<ver>/nydus
//	                                       (pinned so upgrades do not swap a running unit)
func (f *fileSystem) buildDaemonUnit(cfg *config.Config, d *daemon, ref *registry.Reference) (*systemd.Unit, error) {
	// Resolve the version the binary links to, so the unit names the binary
	// it runs and an upgrade switching the link meanwhile cannot change it.
	binary, err := filepath.EvalSymlinks(cfg.Nydusd.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve nydus binary: %w", err)
	}

	return &systemd.Unit{
		Name:        d.metadata.Unit,
		Description: "nydus daemon of " + ref.Name,
		Slice:       cfg.Cgroup.Slice,
		ExecStart: append([]string{binary}, f.driver.Args(driver.Options{
			BootstrapPath: d.metadata.BootstrapPath,
			ConfigPath:    d.configPath,
			Mountpoint:    d.metadata.Mountpoint,
			SocketPath:    d.metadata.SocketPath,
			LogLevel:      d.logLevel,
			FSName:        "nydus-" + d.id.Short(),
		})...),
		Before:           []string{"containerd.service", "kubelet.service"},
		Notify:           true,
		TimeoutStart:     cfg.Nydusd.MountTimeout,
		Watchdog:         cfg.Nydusd.WatchdogTimeout,
		TimeoutStop:      cfg.Nydusd.MountTimeout,
		OOMScoreAdjust:   oomScoreAdjust,
		LimitNOFILE:      limitNOFILE,
		SyslogIdentifier: "nydusd",
		LogExtraFields:   []string{"NYDUS_CHAIN_ID=" + d.metadata.ChainID},
		Resources: systemd.Resources{
			MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
			CPUs:       cfg.Cgroup.Daemon.CPUs,
		},
	}, nil
}

// checkDaemonHealth returns nil when the daemon's mount is in place and its
// API answers.
func (f *fileSystem) checkDaemonHealth(ctx context.Context, d *daemon) error {
	mounted, err := f.driver.Mounted(d.metadata.Mountpoint)
	if err != nil {
		return err
	}

	if !mounted {
		return fmt.Errorf("%s is not mounted", d.metadata.Mountpoint)
	}

	return f.newDaemonClient(d.metadata.SocketPath).CheckHealth(ctx)
}
