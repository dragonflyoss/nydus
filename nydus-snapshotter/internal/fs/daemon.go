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

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/sdnotify"
)

const (
	// readyPollInterval is the interval of process state polling while waiting
	// for startup or transitions to settle.
	readyPollInterval = 100 * time.Millisecond

	// mountpointCacheTTL is how long a verified daemon mountpoint stays cached
	// before MountImage re-checks systemd, mountinfo and /healthy.
	mountpointCacheTTL = 30 * time.Second

	// fetchTokenTimeout bounds fetching the registry token of an image.
	fetchTokenTimeout = 10 * time.Second

	// oomScoreAdjust keeps daemons away from the OOM killer, as
	// containerd.service does.
	oomScoreAdjust = -999
)

// daemon holds the derived paths and identity of the daemon serving an image.
type daemon struct {
	// id identifies the daemon.
	id daemonID

	// rootDir is <root_dir>/nydusd/<id>, whose presence records the daemon.
	rootDir string

	// runtimeDir is <runtime_dir>/nydusd/<id> on tmpfs.
	runtimeDir string

	// configPath is <runtimeDir>/config.yaml.
	configPath string

	// socketPath is <runtime_dir>/nydusd/<id>.sock.
	socketPath string

	// notifySocketPath is <runtimeDir>/notify.
	notifySocketPath string

	// bootstrapPath is <rootDir>/image.boot.
	bootstrapPath string

	// mountpoint is <rootDir>/mnt.
	mountpoint string

	// exportDir is <rootDir>/export, the FUSE export directory of the fileio
	// driver, which serves the flattened image file mounted at mountpoint.
	exportDir string

	// logDir is <rootDir>/log.
	logDir string

	// logLevel is the daemon's log level.
	logLevel string
}

// newDaemon returns the derived paths and identity of the daemon serving an
// image.
func (f *fileSystem) newDaemon(cfg *config.Config, id daemonID) *daemon {
	rootDir := cfg.DaemonRootDir(string(id))
	runtimeDir := cfg.DaemonRuntimeDir(string(id))
	return &daemon{
		id:               id,
		rootDir:          rootDir,
		runtimeDir:       runtimeDir,
		configPath:       filepath.Join(runtimeDir, "config.yaml"),
		socketPath:       cfg.DaemonSocketPath(string(id)),
		notifySocketPath: cfg.DaemonNotifySocketPath(string(id)),
		bootstrapPath:    filepath.Join(rootDir, bootstrapFile),
		mountpoint:       filepath.Join(rootDir, "mnt"),
		exportDir:        filepath.Join(rootDir, "export"),
		logDir:           cfg.DaemonLogDir(string(id)),
		logLevel:         cfg.Nydusd.Log.Level,
	}
}

// startDaemon prepares the daemon's files, renders its config, binds its
// notify socket, starts it through cgroup.Start and waits for READY=1.
//
// Example paths (chainID = "a1b2c3...", root_dir = "/var/lib/nydus-snapshotter",
// runtime_dir = "/run/nydus-snapshotter"):
//
//	[1] prepare persistent dir & seed shared blob cache
//	    link  snapshots/<id>/fs/image/image.boot      ─▶ /var/lib/nydus-snapshotter/nydusd/a1b2c3.../image.boot
//	    link  snapshots/<id>/fs/image/<blob>.blob.meta ─▶ /var/lib/nydus-snapshotter/cache/<blob>.blob.meta
//	    touch /var/lib/nydus-snapshotter/cache/<blob>.gc.lock
//
//	[2] render config, bind notify socket & start the process
//	    writeDaemonConfig  ─▶ /run/nydus-snapshotter/nydusd/a1b2c3.../config.yaml (tmpfs, holds auth)
//	    sdnotify.Listen    ─▶ /run/nydus-snapshotter/nydusd/a1b2c3.../notify (0600)
//	    cgroup.Start       ─▶ nydusd-a1b2c3... (NOTIFY_SOCKET, WATCHDOG_USEC)
//	    waitForDaemonReady ─▶ READY=1, or fail on early exit / mount_timeout
//
//	[3] verify mount & inspect API v1
//	    driver.Mounted ─▶ /var/lib/nydus-snapshotter/nydusd/a1b2c3.../mnt
//	    GetDaemon      ─▶ GET /api/v1/daemon over /run/nydus-snapshotter/nydusd/a1b2c3....sock
func (f *fileSystem) startDaemon(ctx context.Context, cfg *config.Config, d *daemon, ref *registry.Reference, image *Image) error {
	if err := f.prepareDaemon(cfg, d, image); err != nil {
		return err
	}

	if f.credentialSyncer != nil {
		f.credentialSyncer.deleteDaemon(d.id)
	}
	if err := f.writeDaemonConfig(ctx, cfg, d, ref, image.PrefetchScope); err != nil {
		return err
	}

	socket, err := sdnotify.Listen(d.notifySocketPath)
	if err != nil {
		return err
	}

	// Track the socket at once, so stopDaemon closes it after a failed start.
	if prev, loaded := f.notifySockets.Swap(d.id, socket); loaded {
		// The new socket owns the path, so only the stale descriptor is closed.
		_ = prev.(*sdnotify.Socket).Close()
	}

	process, err := f.newDaemonProcess(cfg, d)
	if err != nil {
		return err
	}

	if err := f.cgroup.Start(ctx, process); err != nil {
		return fmt.Errorf("%w, see %s", err, d.logDir)
	}

	if err := f.waitForDaemonReady(ctx, cfg, d, socket); err != nil {
		return err
	}

	// Check once what ready stands for, so a daemon that reported it without
	// its mount or its API fails here and not under a container. GetDaemon
	// checks both API liveness and API v1 compatibility in one round trip.
	mounted, err := f.driver.Mounted(d.mountpoint)
	if err != nil {
		return err
	}

	if _, ok := mounted[d.mountpoint]; !ok {
		return fmt.Errorf("daemon %s reported ready but is not: %s is not mounted", d.id.Name(), d.mountpoint)
	}

	daemonResp, err := f.newDaemonClient(d.socketPath).GetDaemon(ctx)
	if errdefs.IsNotImplemented(err) {
		// Only the class reaches containerd: the daemon is not one this
		// snapshotter can manage, which no retry cures.
		return fmt.Errorf("daemon %s serves no API v1, nydus and nydus-snapshotter must be of one release: %v: %w", d.id.Name(), err, errdefs.ErrFailedPrecondition) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	if err != nil {
		return fmt.Errorf("get daemon %s: %w", d.id.Name(), err)
	}

	log.G(ctx).WithFields(log.Fields{"name": d.id.Name(), "version": daemonResp.Version, "git_commit": daemonResp.GitCommit}).Info("got daemon")

	return nil
}

// stopDaemon stops a daemon, closes its notify socket, detaches its mount and
// removes its files with rootDir last so a crash mid-stop leaves the record
// for the next reconcile.
//
// Example paths (chainID = "a1b2c3..."):
//
//	[1] stop the process, then close notify socket & detach mount
//	    cgroup.Stop    nydusd-a1b2c3... (SIGTERM, then SIGKILL)
//	    notify.Close   /run/nydus-snapshotter/nydusd/a1b2c3.../notify (after exit so STOPPING=1 lands)
//	    umount (lazy)  /var/lib/nydus-snapshotter/nydusd/a1b2c3.../mnt
//
//	[2] remove daemon files (shared /var/lib/nydus-snapshotter/cache is left for GC)
//	    rm -rf         /run/nydus-snapshotter/nydusd/a1b2c3.../     (config.yaml, notify)
//	    rm -rf         /run/nydus-snapshotter/nydusd/a1b2c3....sock
//	    rm -rf         /var/lib/nydus-snapshotter/nydusd/a1b2c3.../ (image.boot, mnt/, log/)
func (f *fileSystem) stopDaemon(ctx context.Context, d *daemon) error {
	f.mountpointCache.Delete(d.id)
	if err := f.cgroup.Stop(ctx, d.id.Name()); err != nil {
		return err
	}

	if value, ok := f.notifySockets.LoadAndDelete(d.id); ok {
		_ = value.(*sdnotify.Socket).Close()
	}

	if err := f.driver.Unmount(d.mountpoint); err != nil {
		return err
	}

	for _, path := range []string{d.runtimeDir, d.socketPath, d.rootDir} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	if f.credentialSyncer != nil {
		f.credentialSyncer.deleteDaemon(d.id)
	}

	return nil
}

// reuseDaemon returns the mountpoint of a running daemon once its mount and
// /healthy endpoint answer. One that does not answer may still serve
// containers, so it is reported unavailable and never stopped here.
func (f *fileSystem) reuseDaemon(ctx context.Context, d *daemon) (string, error) {
	mounted, err := f.driver.Mounted(d.mountpoint)
	if err != nil {
		return "", err
	}

	if err := f.checkDaemonHealth(ctx, d, mounted); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("check daemon %s: %w", d.id.Name(), ctx.Err())
		}

		// Only the class reaches containerd: a hung API's timeout would
		// otherwise resolve to DeadlineExceeded.
		return "", fmt.Errorf("daemon %s is not ready: %v: %w", d.id.Name(), err, errdefs.ErrUnavailable) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	return d.mountpoint, nil
}

// prepareDaemon cleans up what a dead daemon left behind, creates its
// directories, links the bootstrap and links and touches its blob metas.
//
//	[1] clean stale state
//	    umount (lazy)  <root_dir>/nydusd/<chainID>/mnt
//	    remove         <runtime_dir>/nydusd/<chainID>.sock
//
//	[2] create dirs
//	    mkdir -p       <root_dir>/nydusd/<chainID>/{mnt,log}/
//	    mkdir -p       <runtime_dir>/nydusd/<chainID>/
//
//	[3] link bootstrap (replace existing) & scan blobs
//	    <root_dir>/snapshots/<id>/fs/image/
//	    ├── image.boot        ─▶ link ─▶ <root_dir>/nydusd/<chainID>/image.boot
//	    └── <blob>.blob.meta  ─▶ list names ─▶ blob IDs
//
//	[4] prepare blob metas & refresh .gc.lock mtime until the daemon holds its GC locks
//	    <root_dir>/snapshots/<id>/fs/image/<blob>.blob.meta
//	      ─▶ link (keep existing) ─▶ <cache_dir>/<blob>.blob.meta
//	    <cache_dir>/<blob>.gc.lock ─▶ touch mtime
func (f *fileSystem) prepareDaemon(cfg *config.Config, d *daemon, image *Image) error {
	if err := f.driver.Unmount(d.mountpoint); err != nil {
		return err
	}

	if err := os.Remove(d.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale api socket: %w", err)
	}

	for _, dir := range []string{d.rootDir, d.mountpoint, d.exportDir, d.logDir, d.runtimeDir} {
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

	if err := layer.linkBootstrapTo(d.bootstrapPath); err != nil {
		return err
	}

	return layer.prepareBlobMetas(cfg.CacheDir())
}

// waitForDaemonSettled polls the daemon state until it is neither activating
// nor deactivating.
func (f *fileSystem) waitForDaemonSettled(ctx context.Context, cfg *config.Config, name string) (cgroup.State, error) {
	var state cgroup.State
	err := wait.PollUntilContextTimeout(ctx, readyPollInterval, cfg.Nydusd.MountTimeout, true, func(ctx context.Context) (bool, error) {
		current, err := f.cgroup.State(ctx, name)
		if err != nil {
			return false, err
		}

		state = current
		return state != cgroup.StateActivating && state != cgroup.StateDeactivating, nil
	})

	return state, err
}

// waitForDaemonReady waits for READY=1 on socket, failing immediately if the
// process exits before reporting ready or when MountTimeout expires.
func (f *fileSystem) waitForDaemonReady(ctx context.Context, cfg *config.Config, d *daemon, socket *sdnotify.Socket) error {
	timer := time.NewTimer(cfg.Nydusd.MountTimeout)
	defer timer.Stop()

	ticker := time.NewTicker(readyPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-socket.Ready():
			return nil
		case <-timer.C:
			return fmt.Errorf("daemon %s not ready within %s, see %s", d.id.Name(), cfg.Nydusd.MountTimeout, d.logDir)
		case <-ctx.Done():
			return fmt.Errorf("wait for daemon %s ready: %w", d.id.Name(), ctx.Err())
		case <-ticker.C:
			state, err := f.cgroup.State(ctx, d.id.Name())
			if err != nil {
				continue
			}

			if state.IsStopped() {
				// Re-check ready in case READY=1 arrived concurrently.
				select {
				case <-socket.Ready():
					return nil
				default:
				}

				return fmt.Errorf("daemon %s exited before ready, see %s", d.id.Name(), d.logDir)
			}
		}
	}
}

// writeDaemonConfig resolves the registry endpoint and credential of ref and
// writes the daemon's nydus config into its runtime dir.
//
//	certs.d/<host>/hosts.toml ─▶ endpoint (Addr, SkipVerify, CACerts)
//	keychain                  ─▶ credential
//	tokenCache                ─▶ token, if cached
//	                                 │
//	                                 ▼ (written on tmpfs)
//	<runtime_dir>/nydusd/<chainID>/config.yaml
//	  ◀─ rendered NydusConfig (Addr, Repository, Auth, RegistryToken, TLS, Prefetch)
func (f *fileSystem) writeDaemonConfig(ctx context.Context, cfg *config.Config, d *daemon, ref *registry.Reference, prefetchScope string) error {
	endpoint, credential, err := f.resolveRegistry(ctx, cfg, ref)
	if err != nil {
		return err
	}

	options := []config.NydusConfigOption{config.WithAuth(credential)}
	if prefetchScope != "" {
		options = append(options, config.WithPrefetchScope(prefetchScope))
	}

	// Without a cached token the daemon fetches its own.
	if token, ok := f.tokenCache.Load(endpoint, ref.Repository, credential); ok {
		options = append(options, config.WithRegistryToken(token))
	}

	nydusConfig := cfg.NewNydusConfig(endpoint.Addr, ref.Repository, endpoint.SkipVerify, endpoint.CACerts, options...)
	if err := nydusConfig.Save(d.configPath); err != nil {
		return err
	}

	if f.credentialSyncer != nil {
		f.credentialSyncer.storeDaemonReference(d.id, endpoint.Host(), ref.Repository)
	}

	return nil
}

// resolveRegistry returns the registry endpoint of ref and the credential for it.
func (f *fileSystem) resolveRegistry(ctx context.Context, cfg *config.Config, ref *registry.Reference) (*registry.Endpoint, string, error) {
	endpoint, err := registry.NewHosts(cfg.Registry.ConfigPath).Resolve(ref.Registry)
	if err != nil {
		return nil, "", err
	}

	// Resolve credentials against the endpoint host rather than the original
	// image registry, matching containerd's docker authorizer, so credentials
	// for a redirected server are found and original registry credentials are
	// not sent to another host.
	credential, err := f.keychain.Resolve(ctx, &registry.Reference{
		Name:       ref.Name,
		Registry:   endpoint.Host(),
		Repository: ref.Repository,
	})
	if err != nil {
		return nil, "", fmt.Errorf("resolve credential of %s: %w", ref.Name, err)
	}

	return endpoint, credential, nil
}

// FetchToken fetches the registry token of imageRef for its daemon. A failure
// is only logged, as the daemon then fetches its own.
func (f *fileSystem) FetchToken(ctx context.Context, imageRef string) {
	ctx, cancel := context.WithTimeout(ctx, fetchTokenTimeout)
	defer cancel()

	logger := log.G(ctx).WithField("image", imageRef)
	ref, err := registry.ParseReference(imageRef)
	if err != nil {
		logger.WithError(err).Info("parse image reference")
		return
	}

	endpoint, credential, err := f.resolveRegistry(ctx, f.cfg.Load(), ref)
	if err != nil {
		logger.WithError(err).Info("resolve registry")
		return
	}

	if err := f.tokenCache.Fetch(ctx, endpoint, ref.Repository, credential); err != nil {
		logger.WithError(err).Info("fetch registry token")
	}
}

// newDaemonProcess returns the cgroup.Process spec for starting a daemon.
//
//	cfg.Nydusd.Binary ─▶ EvalSymlinks ─▶ /opt/nydus-snapshotter/versions/<ver>/nydus
//	                                       (pinned so upgrades do not swap a running daemon)
func (f *fileSystem) newDaemonProcess(cfg *config.Config, d *daemon) (*cgroup.Process, error) {
	binary, err := cfg.ResolveNydusBinary()
	if err != nil {
		return nil, err
	}

	args := append([]string{binary}, f.driver.Args(driver.Options{
		BootstrapPath:     d.bootstrapPath,
		ConfigPath:        d.configPath,
		Mountpoint:        d.mountpoint,
		SocketPath:        d.socketPath,
		LogLevel:          d.logLevel,
		LogDir:            d.logDir,
		FSName:            "nydus-" + d.id.Short(),
		ExportDir:         d.exportDir,
		EROFSMountOptions: cfg.Nydusd.ErofsMountOptions,
	})...)

	return cgroup.NewProcess(
		d.id.Name(),
		args,
		cgroup.NewResources(
			cgroup.WithMemoryHigh(uint64(cfg.Cgroup.Daemon.MemoryHigh)),
			cgroup.WithCPUs(cfg.Cgroup.Daemon.CPUs),
		),
		cgroup.WithEnv(
			"NOTIFY_SOCKET="+d.notifySocketPath,
			fmt.Sprintf("WATCHDOG_USEC=%d", cfg.Nydusd.WatchdogTimeout.Microseconds()),
		),
		cgroup.WithOOMScoreAdjust(oomScoreAdjust),
	), nil
}

// checkDaemonHealth returns nil when the daemon's mountpoint is among mounted
// and its API answers.
func (f *fileSystem) checkDaemonHealth(ctx context.Context, d *daemon, mounted map[string]struct{}) error {
	if _, ok := mounted[d.mountpoint]; !ok {
		return fmt.Errorf("%s is not mounted", d.mountpoint)
	}

	return f.newDaemonClient(d.socketPath).CheckHealth(ctx)
}
