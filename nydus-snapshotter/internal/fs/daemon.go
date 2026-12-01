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

// Daemon is what a driver needs to know about the daemon it mounts for.
type Daemon struct {
	// Record is the daemon's record.
	Record *store.Daemon

	// RootDir is the daemon's persistent directory, holding its bootstrap
	// and its mountpoint.
	RootDir string

	// RuntimeDir is the daemon's tmpfs directory, holding its config.
	RuntimeDir string

	// ConfigPath is the daemon's rendered config file.
	ConfigPath string

	// LogLevel is the daemon's log level.
	LogLevel string

	// id identifies the daemon.
	id daemonID
}

// daemon returns the paths of the daemon serving an image.
func (f *fileSystem) daemon(cfg *config.Config, id daemonID) *Daemon {
	rootDir, runtimeDir := cfg.DaemonRootDir(string(id)), cfg.DaemonRuntimeDir(string(id))
	return &Daemon{
		Record: &store.Daemon{
			ChainID:       id.ChainID(),
			Driver:        f.driver.Name(),
			BootstrapPath: filepath.Join(rootDir, bootstrapFile),
			Mountpoint:    filepath.Join(rootDir, "mnt"),
			SocketPath:    cfg.DaemonSocketPath(string(id)),
			Unit:          id.Unit(),
		},
		RootDir:    rootDir,
		RuntimeDir: runtimeDir,
		ConfigPath: filepath.Join(runtimeDir, "config.yaml"),
		LogLevel:   cfg.Nydusd.Log.Level,
		id:         id,
	}
}

// reuseDaemon returns the mountpoint of a running daemon once it answers. One
// that does not answer may still serve containers, so it is reported
// unavailable and never stopped here; Release stops it once unused.
func (f *fileSystem) reuseDaemon(ctx context.Context, daemon *Daemon, image *Image) (string, error) {
	if err := f.checkDaemonReady(ctx, daemon); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("check daemon %s: %w", daemon.Record.Unit, ctxErr)
		}

		// Only the class reaches containerd: a hung API's timeout would
		// otherwise resolve to DeadlineExceeded.
		return "", fmt.Errorf("daemon %s is not ready: %v: %w", daemon.Record.Unit, err, errdefs.ErrUnavailable) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	if err := f.recordRunningDaemon(ctx, daemon.Record, image); err != nil {
		return "", err
	}

	return daemon.Record.Mountpoint, nil
}

// startDaemon prepares the daemon's files, renders its config and starts its
// unit, whose startDaemon job ends once the daemon reports ready.
func (f *fileSystem) startDaemon(ctx context.Context, cfg *config.Config, daemon *Daemon, ref *registry.Reference, image *Image) error {
	// Hold off cache GC until the record protects the blobs; a running
	// daemon's blobs are protected by its record alone.
	f.startLock.Lock()
	err := f.prepareDaemon(cfg, daemon, ref, image)
	f.startLock.Unlock()
	if err != nil {
		return err
	}

	if err := f.renderDaemonConfig(ctx, cfg, daemon, ref, image.PrefetchScope); err != nil {
		return err
	}

	unit, err := f.daemonUnit(cfg, daemon, ref)
	if err != nil {
		return err
	}

	// The unit is Type=notify: its start job ends once the daemon sent
	// READY=1, or fails when the daemon exits or the start timeout passes.
	if err := f.systemd.StartTransientUnit(ctx, unit); err != nil {
		return fmt.Errorf("%w, see journalctl -u %s", err, daemon.Record.Unit)
	}

	// Check once what ready stands for, so a daemon that reported it without
	// its mount or its API fails here and not under a container.
	if err := f.checkDaemonReady(ctx, daemon); err != nil {
		return fmt.Errorf("daemon %s reported ready but is not: %w", daemon.Record.Unit, err)
	}

	if err := f.identifyDaemon(ctx, daemon.Record); err != nil {
		return err
	}

	if err := f.store.PutDaemon(daemon.Record); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	if err := f.recordBlobUsage(daemon.Record.Blobs); err != nil {
		log.G(ctx).WithError(err).Warn("record blob usage")
	}

	return nil
}

// prepareDaemon cleans up what a dead daemon left behind, links the bootstrap,
// seeds the cache and records the daemon.
func (f *fileSystem) prepareDaemon(cfg *config.Config, daemon *Daemon, ref *registry.Reference, image *Image) error {
	if err := f.driver.Unmount(daemon); err != nil {
		return err
	}

	if err := os.Remove(daemon.Record.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale api socket: %w", err)
	}

	for _, dir := range []string{daemon.RootDir, daemon.Record.Mountpoint, daemon.RuntimeDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}

	// Link the bootstrap so removing it from one containerd namespace cannot
	// pull it from under a daemon serving another.
	layer := NewBootstrapLayer(image.BootstrapDir)
	if err := layer.linkBootstrap(daemon.Record.BootstrapPath); err != nil {
		return err
	}

	if err := layer.describeImage(daemon.Record, ref); err != nil {
		return err
	}

	if err := layer.seedCache(cfg.CacheDir(), daemon.Record.Blobs); err != nil {
		return err
	}

	// Record the daemon before resolving its credential, so a secret change
	// from now on reaches the daemon.
	if err := f.store.PutDaemon(daemon.Record); err != nil {
		return fmt.Errorf("record daemon: %w", err)
	}

	return nil
}

// daemonUnit returns the transient unit running a daemon.
func (f *fileSystem) daemonUnit(cfg *config.Config, daemon *Daemon, ref *registry.Reference) (*systemd.Unit, error) {
	// Resolve the version the binary links to, so the unit names the binary
	// it runs and an upgrade switching the link meanwhile cannot change it.
	binary, err := filepath.EvalSymlinks(cfg.Nydusd.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve nydus binary: %w", err)
	}

	return &systemd.Unit{
		Name:             daemon.Record.Unit,
		Description:      "nydus daemon of " + ref.Name,
		Slice:            cfg.Cgroup.Slice,
		ExecStart:        append([]string{binary}, f.driver.Args(daemon)...),
		Before:           []string{"containerd.service", "kubelet.service"},
		Notify:           true,
		TimeoutStart:     cfg.Nydusd.MountTimeout,
		Watchdog:         cfg.Nydusd.WatchdogTimeout,
		TimeoutStop:      cfg.Nydusd.MountTimeout,
		OOMScoreAdjust:   oomScoreAdjust,
		LimitNOFILE:      limitNOFILE,
		SyslogIdentifier: "nydusd",
		LogExtraFields:   []string{"NYDUS_CHAIN_ID=" + daemon.Record.ChainID},
		Resources:        f.daemonResources(cfg),
	}, nil
}

// checkDaemonReady returns nil when the daemon's mount is in place and its
// API answers.
func (f *fileSystem) checkDaemonReady(ctx context.Context, daemon *Daemon) error {
	mounted, err := f.driver.Mounted(daemon)
	if err != nil {
		return err
	}

	if !mounted {
		return fmt.Errorf("%s is not mounted", daemon.Record.Mountpoint)
	}

	return f.newClient(daemon.Record.SocketPath).Ready(ctx)
}

// settledUnitState returns the unit's active state once it is neither
// activating nor deactivating.
func (f *fileSystem) settledUnitState(ctx context.Context, cfg *config.Config, unit string) (systemd.ActiveState, error) {
	var state systemd.ActiveState
	err := wait.PollUntilContextTimeout(ctx, pollInterval, cfg.Nydusd.MountTimeout, true, func(ctx context.Context) (bool, error) {
		var err error
		state, err = f.systemd.ActiveState(ctx, unit)
		return state != systemd.ActiveStateActivating && state != systemd.ActiveStateDeactivating, err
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

	record.Version, record.Capabilities = info.Version, info.Capabilities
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

	if err := NewBootstrapLayer(image.BootstrapDir).describeImage(record, ref); err != nil {
		return err
	}

	if err := f.identifyDaemon(ctx, record); err != nil {
		return err
	}

	return f.store.PutDaemon(record)
}

// abortDaemonStart cleans up after a failed start, so no half started daemon or
// record is left behind.
func (f *fileSystem) abortDaemonStart(ctx context.Context, cfg *config.Config, daemon *Daemon) {
	// The request may be done by now, so the stop runs on a deadline of its
	// own.
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.mountTimeout(cfg))
	defer cancel()
	if err := f.stopDaemon(stopCtx, daemon); err != nil {
		log.G(ctx).WithError(err).WithField("unit", daemon.Record.Unit).Error("stop daemon after failed start")
	}
}

// stopDaemon stops a daemon, detaches what its mount left behind and removes
// its files and record. The daemon unmounts on SIGTERM itself. Its logs stay
// in the journal.
func (f *fileSystem) stopDaemon(ctx context.Context, daemon *Daemon) error {
	if err := f.systemd.StopUnit(ctx, daemon.Record.Unit); err != nil {
		return err
	}

	if err := f.driver.Unmount(daemon); err != nil {
		return err
	}

	// Record when the blobs were last used; a daemon without a record has
	// no blobs to record.
	record, err := f.store.GetDaemon(daemon.Record.ChainID)
	if err != nil && !errdefs.IsNotFound(err) {
		log.G(ctx).WithError(err).Warn("get daemon to record blob usage")
	}

	if record != nil {
		if err := f.touchBlobs(record.Blobs); err != nil {
			log.G(ctx).WithError(err).Warn("record blob usage")
		}
	}

	for _, path := range []string{daemon.RootDir, daemon.RuntimeDir, daemon.Record.SocketPath} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	return f.store.DeleteDaemon(daemon.Record.ChainID)
}

// recordBlobUsage records that a daemon referencing the blobs started: one
// more use, and now as the time they were last used.
func (f *fileSystem) recordBlobUsage(ids []string) error {
	f.blobsMu.Lock()
	defer f.blobsMu.Unlock()

	blobs, err := f.loadBlobs(ids)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, blob := range blobs {
		blob.UsageCount++
		blob.UpdatedAt = now
	}

	return f.store.PutBlobs(blobs)
}

// touchBlobs records now as the time the blobs were last used.
func (f *fileSystem) touchBlobs(ids []string) error {
	f.blobsMu.Lock()
	defer f.blobsMu.Unlock()

	blobs, err := f.loadBlobs(ids)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, blob := range blobs {
		blob.UpdatedAt = now
	}

	return f.store.PutBlobs(blobs)
}

// loadBlobs returns the blob of each ID, a new one for an ID without a
// record. The caller holds blobsMu until it has put them.
func (f *fileSystem) loadBlobs(ids []string) ([]*store.Blob, error) {
	now := time.Now().UTC()
	blobs := make([]*store.Blob, 0, len(ids))
	for _, id := range ids {
		blob, err := f.store.GetBlob(id)
		if err != nil {
			if !errdefs.IsNotFound(err) {
				return nil, err
			}

			blob = &store.Blob{ID: id, CreatedAt: now}
		}

		blobs = append(blobs, blob)
	}

	return blobs, nil
}
