/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package server runs the snapshotter: the gRPC services containerd calls,
// the metrics server and the background loops behind them.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/v2/contrib/snapshotservice"
	"github.com/containerd/containerd/v2/defaults"
	"github.com/containerd/log"
	sddaemon "github.com/coreos/go-systemd/v22/daemon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"k8s.io/apimachinery/pkg/util/wait"

	nydussnapshotterv1 "d7y.io/api/v2/pkg/apis/nydussnapshotter/v1"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/cgroupfs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/systemd"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/gc"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/preheat"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/snapshot"
)

const (
	// gracefulStopTimeout is how long in-flight gRPC calls may finish on
	// stop before they are cancelled. Stop still waits for their handlers to
	// return, so no handler runs once the stores close.
	gracefulStopTimeout = 10 * time.Second

	// socketDialTimeout bounds probing an existing socket for a live server.
	socketDialTimeout = time.Second

	// credentialSyncPollInterval is how often the registry credentials are
	// checked for their first sync.
	credentialSyncPollInterval = 100 * time.Millisecond
)

// Server wires the snapshotter together and serves it to containerd over gRPC
// as a proxy plugin.
//
// # Services
//
// Serve runs the following long-running servers and background loops until ctx
// is done:
//
//	grpcServer.Serve        unix socket <grpc.addr> (default /run/nydus-snapshotter/nydus-snapshotter.sock)
//	                        ├─ Snapshots         containerd snapshotter proxy plugin API
//	                        ├─ NydusSnapshotter  image preheat API (PreheatImage, StatPreheatImage)
//	                        └─ Health            gRPC health check (NOT_SERVING ─▶ SERVING once credentials sync)
//	metricsServer.Serve     HTTP <metrics.addr> (optional); serves Prometheus /metrics (snapshotter + live daemons)
//	snapshotter.Run         reconciles daemons (stop unused, clean exited, stop hung, probe running, retry cgroup limits)
//	                        triggered at start, on every Cleanup, and every 1m
//	gc.Run                  evicts orphan, TTL-expired, and LRU blobs from cache/ on gc.interval
//	fileSystem.Run          watches K8s Secrets (keychain.Run) and pushes updated credentials to running daemons
//	                        (active only when keychain.kube_secret.enable is true)
//	cfg.Watch               polls config.yaml every 10s (survives ConfigMap symlink swaps) and hot-reloads
//	                        cgroup and nydusd.config via fileSystem.ApplyConfig
//	keychain.IsSynced       polled every 100ms; the gRPC health status flips to SERVING once it is true
//
// # On-Disk Layout
//
// Refer to the Paths section of docs/design/snapshotter.md.
type Server struct {
	// cfg is the config the server started with. A reloaded config reaches
	// the file system only.
	cfg *config.Config

	// cgroup runs and limits daemon and preheat processes in child cgroups.
	cgroup cgroup.Cgroup

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// fileSystem is the Nydus v3 file system.
	fileSystem fs.FileSystem

	// snapshotter is the containerd snapshotter.
	snapshotter snapshot.Snapshotter

	// gc evicts unused blobs from the cache.
	gc *gc.GC

	// resolver resolves preheat image references via containerd.
	resolver preheat.Resolver

	// grpcServer serves the snapshotter to containerd.
	grpcServer *grpc.Server

	// healthServer answers the gRPC health checking protocol on the same
	// socket.
	//
	//	Check answers ─▶ the snapshotter is alive
	//	NOT_SERVING   ─▶ credentials are not synced yet, or the snapshotter stops
	//	SERVING       ─▶ ready
	healthServer *health.Server

	// metricsServer serves /metrics; nil when disabled.
	metricsServer *metrics.Server
}

// New creates a new snapshotter server. Nothing runs until Serve.
//
//	[1] create persistent & runtime root dirs
//	    mkdir -p  <root_dir>, <runtime_dir>
//
//	[2] wire components
//	    newCgroup              ─▶ systemd (D-Bus) or cgroupfs (cgroup v2), failing fast
//	    keychain & fs.New      ─▶ mkdir cache/nydusd/preheat, apply parent/daemon limits, adopt running daemons
//	    <root_dir>/metadata.db ─▶ snapshot.New
//	    gc.New                 ─▶ evicts blobs no committed snapshot references and no process locks
//	    <containerd.addr>      ─▶ preheat.NewResolver
//
//	[3] prepare HTTP metrics & gRPC servers (health starts NOT_SERVING)
//	    RegisterSnapshotsServer, RegisterNydusSnapshotterServer, RegisterHealthServer
func New(ctx context.Context, cfg *config.Config) (*Server, error) {
	// Initialize the root and runtime directories.
	for _, dir := range []string{cfg.RootDir, cfg.RuntimeDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	s := &Server{cfg: cfg}

	// Initialize the cgroup.
	var err error
	s.cgroup, err = s.newCgroup(ctx)
	if err != nil {
		return nil, fmt.Errorf("init cgroup: %w", err)
	}

	// Initialize the keychain.
	s.keychain = keychain.New(cfg)

	// Initialize the file system.
	fileSystem, err := fs.New(ctx, cfg, s.cgroup, s.keychain)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("init nydus file system: %w", err)
	}
	s.fileSystem = fileSystem

	// Initialize the snapshotter.
	snap, err := snapshot.New(cfg.RootDir, s.fileSystem)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("init snapshotter: %w", err)
	}
	s.snapshotter = snap

	// Initialize the GC.
	s.gc = gc.New(cfg, s.snapshotter.ListCommittedBlobs)

	// Initialize the preheat resolver.
	resolver, err := preheat.NewResolver(cfg.Containerd.Addr, s.snapshotter)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.resolver = resolver

	// Initialize the metrics server if metrics is enabled.
	if cfg.Metrics.Addr != "" {
		metricsServer, err := metrics.NewServer(cfg.Metrics.Addr, s.fileSystem)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.metricsServer = metricsServer
	}

	// Initialize the health server, which answers NOT_SERVING until the
	// registry credentials are synced.
	s.healthServer = health.NewServer()
	s.healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_NOT_SERVING)

	// Initialize the gRPC server. It matches containerd's proxy client
	// limits, and lets Stop wait for in-flight handlers before closing.
	s.grpcServer = grpc.NewServer(
		grpc.MaxRecvMsgSize(defaults.DefaultMaxRecvMsgSize),
		grpc.MaxSendMsgSize(defaults.DefaultMaxSendMsgSize),
		grpc.WaitForHandlers(true),
	)
	snapshotsapi.RegisterSnapshotsServer(s.grpcServer, snapshotservice.FromSnapshotter(s.snapshotter))
	nydussnapshotterv1.RegisterNydusSnapshotterServer(s.grpcServer, preheat.NewServer(s.resolver, s.fileSystem))
	grpc_health_v1.RegisterHealthServer(s.grpcServer, s.healthServer)

	return s, nil
}

// Serve starts the snapshotter server and blocks until ctx is done, a fatal
// serve error occurs or the file system cannot run, then gracefully shuts
// down. Daemons and their mounts keep running.
//
//	[1] bind gRPC unix socket
//	    listen    <grpc.addr> (default /run/nydus-snapshotter/nydus-snapshotter.sock)
//
//	[2] launch background tasks & notify systemd ready
//	    snapshotter.Run, gc.Run, fileSystem.Run, cfg.Watch, health SERVING, metricsServer.Serve
//	    SdNotify  READY=1
//
//	[3] serve gRPC until ctx.Done() or serve error, then graceful shutdown
//	    cancel ─▶ SdNotify STOPPING=1 ─▶ gRPC GracefulStop ─▶ metricsServer.Close ─▶ wg.Wait ─▶ Close()
func (s *Server) Serve(ctx context.Context) error {
	defer s.Close()

	if ctx.Err() != nil {
		return nil
	}

	listener, err := s.newGRPCListener()
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg     sync.WaitGroup
		runErr error
	)
	wg.Go(func() { s.snapshotter.Run(ctx) })
	wg.Go(func() { s.gc.Run(ctx) })
	wg.Go(func() {
		// A file system that cannot run stops the server.
		if runErr = s.fileSystem.Run(ctx); runErr != nil {
			cancel()
		}
	})
	wg.Go(func() { s.cfg.Watch(ctx, s.fileSystem.ApplyConfig) })

	// Serve the health status, which is SERVING once the registry
	// credentials are synced.
	wg.Go(func() {
		if err := wait.PollUntilContextCancel(ctx, credentialSyncPollInterval, true, func(context.Context) (bool, error) {
			return s.keychain.IsSynced(), nil
		}); err != nil {
			return
		}

		s.healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	})

	// Serve the metrics server.
	if s.metricsServer != nil {
		wg.Go(func() {
			if err := s.metricsServer.Serve(); err != nil {
				log.G(ctx).WithError(err).Error("serve metrics")
			}
		})
	}

	// Notify systemd. The listener is bound, so containerd's calls queue
	// until the gRPC server accepts them.
	if _, err := sddaemon.SdNotify(false, sddaemon.SdNotifyReady); err != nil {
		log.G(ctx).WithError(err).Warn("notify systemd ready")
	}

	// Serve the gRPC server until ctx is done or Serve fails.
	done := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(done)

		log.G(ctx).Info("stopping nydus-snapshotter")
		if _, err := sddaemon.SdNotify(false, sddaemon.SdNotifyStopping); err != nil {
			log.G(ctx).WithError(err).Warn("notify systemd stopping")
		}

		// Health checks answer NOT_SERVING while in-flight calls drain.
		s.healthServer.Shutdown()

		stopped := make(chan struct{})
		go func() {
			s.grpcServer.GracefulStop()
			close(stopped)
		}()

		timer := time.NewTimer(gracefulStopTimeout)
		defer timer.Stop()

		select {
		case <-stopped:
		case <-timer.C:
			s.grpcServer.Stop()
			<-stopped
		}
	})

	log.G(ctx).WithField("address", s.cfg.GRPC.Addr).Info("serving snapshotter")
	err = s.grpcServer.Serve(listener)

	// A Serve that fails on its own leaves the handlers of open connections
	// running, so stop the server gracefully before closing resources.
	cancel()
	<-done

	if errors.Is(err, grpc.ErrServerStopped) {
		err = nil
	}

	// Stop the metrics server and background tasks before Close tears down
	// preheats, snapshotter and client connections.
	if s.metricsServer != nil {
		s.metricsServer.Close()
	}

	wg.Wait()

	return errors.Join(err, runErr)
}

// Close closes the server's owned resources. It is idempotent and called
// automatically when Serve returns.
func (s *Server) Close() {
	if s.fileSystem != nil {
		s.fileSystem.Close()
	}

	if s.snapshotter != nil {
		if err := s.snapshotter.Close(); err != nil {
			log.L.WithError(err).Warn("close snapshotter")
		}
	}

	if s.resolver != nil {
		if err := s.resolver.Close(); err != nil {
			log.L.WithError(err).Warn("close preheat resolver")
		}
	}

	if s.metricsServer != nil {
		s.metricsServer.Close()
	}

	s.cgroup.Close()
}

// newCgroup returns the cgroup.Cgroup named by cfg.Cgroup.Manager, running
// child cgroups under cfg.Cgroup.Parent. It fails fast when the host lacks the
// required init system or kernel support.
func (s *Server) newCgroup(ctx context.Context) (cgroup.Cgroup, error) {
	switch s.cfg.Cgroup.Manager {
	case config.CgroupManagerSystemd:
		return systemd.New(ctx, s.cfg.Cgroup.Parent)
	case config.CgroupManagerCgroupfs:
		return cgroupfs.New(s.cfg.Cgroup.Parent)
	default:
		return nil, fmt.Errorf("unsupported cgroup manager %q", s.cfg.Cgroup.Manager)
	}
}

// newGRPCListener returns the listener of the gRPC server, a socket bound at
// grpc.addr.
func (s *Server) newGRPCListener() (net.Listener, error) {
	addr := s.cfg.GRPC.Addr
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}

	// Remove a stale socket, never one another snapshotter still serves.
	if conn, err := net.DialTimeout("unix", addr, socketDialTimeout); err == nil {
		conn.Close()
		return nil, fmt.Errorf("socket %s is served by another process", addr)
	}

	if err := os.Remove(addr); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}

	listener, err := net.Listen("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	if err := os.Chmod(addr, 0o600); err != nil {
		listener.Close()
		return nil, fmt.Errorf("chmod %s: %w", addr, err)
	}

	return listener, nil
}
