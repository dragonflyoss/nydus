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

	"github.com/containerd/continuity"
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
	// pollInterval is the interval of unit state polling.
	pollInterval = 100 * time.Millisecond

	// oomScoreAdjust keeps daemons away from the OOM killer, as
	// containerd.service does.
	oomScoreAdjust = -999

	// limitNOFILE is the open file limit of a daemon, the same as the
	// snapshotter's own unit. nydus holds a file per blob and per FUSE handle
	// and, unlike a Go program, does not raise its own soft limit.
	limitNOFILE = 1048576
)

// nydusDaemon holds the paths and identity of a daemon serving an image.
type nydusDaemon struct {
	// record is the daemon's record.
	record *store.Daemon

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

// daemon returns the paths of the daemon serving an image.
func (f *fileSystem) daemon(cfg *config.Config, id daemonID) *nydusDaemon {
	rootDir := cfg.DaemonRootDir(string(id))
	runtimeDir := cfg.DaemonRuntimeDir(string(id))
	return &nydusDaemon{
		record: &store.Daemon{
			ChainID:       id.ChainID(),
			Driver:        f.driver.Name(),
			BootstrapPath: filepath.Join(rootDir, bootstrapFile),
			Mountpoint:    filepath.Join(rootDir, "mnt"),
			SocketPath:    cfg.DaemonSocketPath(string(id)),
			Unit:          id.Unit(),
		},
		rootDir:    rootDir,
		runtimeDir: runtimeDir,
		configPath: filepath.Join(runtimeDir, "config.yaml"),
		logLevel:   cfg.Nydusd.Log.Level,
		id:         id,
	}
}

// reuseDaemon returns the mountpoint of a running daemon once it answers. One
// that does not answer may still serve containers, so it is reported
// unavailable and never stopped here; Release stops it once unused.
func (f *fileSystem) reuseDaemon(ctx context.Context, daemon *nydusDaemon, image *Image) (string, error) {
	if err := f.checkDaemonReady(ctx, daemon); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("check daemon %s: %w", daemon.record.Unit, ctx.Err())
		}

		// Only the class reaches containerd: a hung API's timeout would
		// otherwise resolve to DeadlineExceeded.
		return "", fmt.Errorf("daemon %s is not ready: %v: %w", daemon.record.Unit, err, errdefs.ErrUnavailable) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	if err := f.recordRunningDaemon(ctx, daemon.record, image); err != nil {
		return "", err
	}

	return daemon.record.Mountpoint, nil
}

// startDaemon prepares the daemon's files, renders its config and starts its
// unit, whose startDaemon job ends once the daemon reports ready.
func (f *fileSystem) startDaemon(ctx context.Context, cfg *config.Config, daemon *nydusDaemon, ref *registry.Reference, image *Image) error {
	if err := f.prepareDaemon(cfg, daemon, ref, image); err != nil {
		return err
	}

	if err := f.writeDaemonConfig(ctx, cfg, daemon, ref, image.PrefetchScope); err != nil {
		return err
	}

	unit, err := f.daemonUnit(cfg, daemon, ref)
	if err != nil {
		return err
	}

	// The unit is Type=notify: its start job ends once the daemon sent
	// READY=1, or fails when the daemon exits or the start timeout passes.
	if err := f.systemd.StartTransientUnit(ctx, unit); err != nil {
		return fmt.Errorf("%w, see journalctl -u %s", err, daemon.record.Unit)
	}

	// Check once what ready stands for, so a daemon that reported it without
	// its mount or its API fails here and not under a container.
	if err := f.checkDaemonReady(ctx, daemon); err != nil {
		return fmt.Errorf("daemon %s reported ready but is not: %w", daemon.record.Unit, err)
	}

	if err := f.identifyDaemon(ctx, daemon.record); err != nil {
		return err
	}

	if err := f.store.PutDaemon(daemon.record); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	if err := f.recordBlobUsage(daemon.record.Blobs); err != nil {
		log.G(ctx).WithError(err).Warn("record blob usage")
	}

	return nil
}

// prepareDaemon cleans up what a dead daemon left behind, links the bootstrap,
// seeds the cache and records the daemon.
func (f *fileSystem) prepareDaemon(cfg *config.Config, daemon *nydusDaemon, ref *registry.Reference, image *Image) error {
	if err := f.driver.Unmount(daemon.record.Mountpoint); err != nil {
		return err
	}

	if err := os.Remove(daemon.record.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale api socket: %w", err)
	}

	for _, dir := range []string{daemon.rootDir, daemon.record.Mountpoint, daemon.runtimeDir} {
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

	if err := layer.linkDaemonBootstrap(daemon.record.BootstrapPath); err != nil {
		return err
	}

	blobs, err := layer.Blobs()
	if err != nil {
		return err
	}

	daemon.record.ImageRef = ref.Name
	daemon.record.Blobs = blobs
	daemon.record.CreatedAt = time.Now()

	// Hold off cache GC until the record protects the blobs; a running
	// daemon's blobs are protected by its record alone.
	if f.gcLock != nil {
		f.gcLock.Lock()
		defer f.gcLock.Unlock()
	}

	if err := layer.linkCacheBlobMetas(cfg.CacheDir(), daemon.record.Blobs); err != nil {
		return err
	}

	// Record the daemon before resolving its credential, so a secret change
	// from now on reaches the daemon.
	if err := f.store.PutDaemon(daemon.record); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	return nil
}

// writeDaemonConfig resolves the registry endpoint and credential of ref and
// writes the daemon's nydus config into its runtime dir.
func (f *fileSystem) writeDaemonConfig(ctx context.Context, cfg *config.Config, daemon *nydusDaemon, ref *registry.Reference, prefetchScope string) error {
	endpoint, err := f.hosts.Resolve(ref.Registry)
	if err != nil {
		return err
	}

	credential, err := f.keychain.Resolve(ctx, ref)
	if err != nil {
		return fmt.Errorf("resolve credential of %s: %w", ref.Name, err)
	}

	nydusConfig := config.NewNydusConfig(cfg)
	nydusConfig.Backend.Config.Auth = credential
	if prefetchScope != "" {
		nydusConfig.Prefetch.Scope = prefetchScope
	}

	return f.writeNydusConfig(nydusConfig, ref, endpoint, daemon.runtimeDir, daemon.configPath)
}

// writeNydusConfig fills in the image's registry endpoint and TLS settings,
// bundling multiple CA certificates into dir when needed, and saves the config
// to path.
func (f *fileSystem) writeNydusConfig(nydusConfig *config.NydusConfig, ref *registry.Reference, endpoint *registry.Endpoint, dir, path string) error {
	caCert, err := f.caBundle(endpoint.CACerts, dir)
	if err != nil {
		return err
	}

	nydusConfig.Backend.Config.Addr = endpoint.Addr
	nydusConfig.Backend.Config.Repository = ref.Repository
	if endpoint.SkipVerify || caCert != "" {
		nydusConfig.Backend.Config.HTTP.TLS = &config.NydusTLSConfig{
			SkipVerify: endpoint.SkipVerify,
			CACert:     caCert,
		}
	}

	return nydusConfig.Save(path)
}

// caBundle returns the one CA file nydus trusts: none, the only one, or a
// bundle of several written into dir.
func (f *fileSystem) caBundle(caCerts []string, dir string) (string, error) {
	switch len(caCerts) {
	case 0:
		return "", nil
	case 1:
		return caCerts[0], nil
	}

	var bundle []byte
	for _, caCert := range caCerts {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			return "", fmt.Errorf("read ca %s: %w", caCert, err)
		}

		bundle = append(append(bundle, pem...), '\n')
	}

	path := filepath.Join(dir, "ca.pem")
	if err := continuity.AtomicWriteFile(path, bundle, 0o644); err != nil {
		return "", err
	}

	return path, nil
}

// daemonUnit returns the transient unit running a daemon.
func (f *fileSystem) daemonUnit(cfg *config.Config, daemon *nydusDaemon, ref *registry.Reference) (*systemd.Unit, error) {
	// Resolve the version the binary links to, so the unit names the binary
	// it runs and an upgrade switching the link meanwhile cannot change it.
	binary, err := filepath.EvalSymlinks(cfg.Nydusd.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve nydus binary: %w", err)
	}

	return &systemd.Unit{
		Name:        daemon.record.Unit,
		Description: "nydus daemon of " + ref.Name,
		Slice:       cfg.Cgroup.Slice,
		ExecStart: append([]string{binary}, f.driver.Args(driver.Options{
			BootstrapPath: daemon.record.BootstrapPath,
			ConfigPath:    daemon.configPath,
			Mountpoint:    daemon.record.Mountpoint,
			SocketPath:    daemon.record.SocketPath,
			LogLevel:      daemon.logLevel,
			FSName:        "nydus-" + daemon.id.Short(),
		})...),
		Before:           []string{"containerd.service", "kubelet.service"},
		Notify:           true,
		TimeoutStart:     cfg.Nydusd.MountTimeout,
		Watchdog:         cfg.Nydusd.WatchdogTimeout,
		TimeoutStop:      cfg.Nydusd.MountTimeout,
		OOMScoreAdjust:   oomScoreAdjust,
		LimitNOFILE:      limitNOFILE,
		SyslogIdentifier: "nydusd",
		LogExtraFields:   []string{"NYDUS_CHAIN_ID=" + daemon.record.ChainID},
		Resources: systemd.Resources{
			MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
			CPUs:       cfg.Cgroup.Daemon.CPUs,
		},
	}, nil
}

// checkDaemonReady returns nil when the daemon's mount is in place and its
// API answers.
func (f *fileSystem) checkDaemonReady(ctx context.Context, daemon *nydusDaemon) error {
	mounted, err := f.driver.Mounted(daemon.record.Mountpoint)
	if err != nil {
		return err
	}

	if !mounted {
		return fmt.Errorf("%s is not mounted", daemon.record.Mountpoint)
	}

	return f.newClient(daemon.record.SocketPath).Ready(ctx)
}

// settledUnitState returns the unit's active state once it is neither
// activating nor deactivating.
func (f *fileSystem) settledUnitState(ctx context.Context, cfg *config.Config, unit string) (systemd.ActiveState, error) {
	var state systemd.ActiveState
	err := wait.PollUntilContextTimeout(ctx, pollInterval, cfg.Nydusd.MountTimeout, true, func(ctx context.Context) (bool, error) {
		current, err := f.systemd.ActiveState(ctx, unit)
		if err != nil {
			return false, err
		}

		state = current
		return state != systemd.ActiveStateActivating && state != systemd.ActiveStateDeactivating, nil
	})

	return state, err
}

// identifyDaemon asks a daemon for its version and capabilities and fills
// them into its record. Optional calls are gated on the capabilities where
// they are made; only a daemon that does not serve this API version is
// refused.
func (f *fileSystem) identifyDaemon(ctx context.Context, record *store.Daemon) error {
	info, err := f.newClient(record.SocketPath).Info(ctx)
	if errdefs.IsNotImplemented(err) {
		// Only the class reaches containerd: the daemon is not one this
		// snapshotter can manage, which no retry cures.
		return fmt.Errorf("daemon %s serves no API v1, nydus and nydus-snapshotter must be of one release: %v: %w", record.Unit, err, errdefs.ErrFailedPrecondition) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	if err != nil {
		return fmt.Errorf("identify daemon %s: %w", record.Unit, err)
	}

	record.Version = info.Version
	record.Capabilities = info.Capabilities
	log.G(ctx).WithFields(log.Fields{"unit": record.Unit, "version": info.Version, "git_commit": info.GitCommit, "capabilities": info.Capabilities}).Info("identified daemon")
	return nil
}

// recordRunningDaemon records a running daemon found without its record, as
// after nydusd.db was lost, or with a record that predates its version.
func (f *fileSystem) recordRunningDaemon(ctx context.Context, record *store.Daemon, image *Image) error {
	recorded, err := f.store.GetDaemon(record.ChainID)
	if err == nil && recorded.Version != "" {
		return nil
	}

	if err != nil && !errdefs.IsNotFound(err) {
		return err
	}

	ref, err := registry.ParseReference(image.Ref)
	if err != nil {
		return err
	}

	layer, err := NewBootstrapLayer(image.SnapshotFSDir)
	if err != nil {
		return err
	}

	blobs, err := layer.Blobs()
	if err != nil {
		return err
	}

	record.ImageRef = ref.Name
	record.Blobs = blobs
	record.CreatedAt = time.Now()

	if err := f.identifyDaemon(ctx, record); err != nil {
		return err
	}

	return f.store.PutDaemon(record)
}

// abortDaemonStart cleans up after a failed start, so no half started daemon or
// record is left behind.
func (f *fileSystem) abortDaemonStart(ctx context.Context, cfg *config.Config, daemon *nydusDaemon) {
	// The request may be done by now, so the stop runs on a deadline of its
	// own.
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.mountTimeout(cfg))
	defer cancel()
	if err := f.stopDaemon(stopCtx, daemon); err != nil {
		log.G(ctx).WithError(err).WithField("unit", daemon.record.Unit).Error("stop daemon after failed start")
	}
}

// stopDaemon stops a daemon, detaches what its mount left behind and removes
// its files and record. The daemon unmounts on SIGTERM itself. Its logs stay
// in the journal.
func (f *fileSystem) stopDaemon(ctx context.Context, daemon *nydusDaemon) error {
	if err := f.systemd.StopUnit(ctx, daemon.record.Unit); err != nil {
		return err
	}

	if err := f.driver.Unmount(daemon.record.Mountpoint); err != nil {
		return err
	}

	// Record when the blobs were last used; a daemon without a record has
	// no blobs to record.
	record, err := f.store.GetDaemon(daemon.record.ChainID)
	if err != nil && !errdefs.IsNotFound(err) {
		log.G(ctx).WithError(err).Warn("get daemon to record blob usage")
	}

	if record != nil {
		if err := f.touchBlobs(record.Blobs); err != nil {
			log.G(ctx).WithError(err).Warn("record blob usage")
		}
	}

	for _, path := range []string{daemon.rootDir, daemon.runtimeDir, daemon.record.SocketPath} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	return f.store.DeleteDaemon(daemon.record.ChainID)
}

// recordBlobUsage records that a daemon referencing the blobs started: one
// more use, and now as the time they were last used.
func (f *fileSystem) recordBlobUsage(ids []string) error {
	now := time.Now().UTC()
	return f.store.UpdateBlobs(ids, func(blob *store.Blob) {
		blob.UsageCount++
		blob.UpdatedAt = now
	})
}

// touchBlobs records now as the time the blobs were last used.
func (f *fileSystem) touchBlobs(ids []string) error {
	now := time.Now().UTC()
	return f.store.UpdateBlobs(ids, func(blob *store.Blob) {
		blob.UpdatedAt = now
	})
}
