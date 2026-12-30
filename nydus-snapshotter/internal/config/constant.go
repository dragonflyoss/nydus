/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"time"

	"github.com/alecthomas/units"
	"github.com/containerd/containerd/v2/defaults"
)

const (
	// DriverFUSE is the FUSE mount driver.
	DriverFUSE = "fuse"

	// DriverFileio is the EROFS file-backed mount driver (nydus fileio).
	DriverFileio = "fileio"

	// DriverFanotify is the EROFS fanotify pre-content mount driver (nydus
	// fanotify).
	DriverFanotify = "fanotify"
)

const (
	// DefaultPath is the default config file path.
	DefaultPath = "/etc/nydus-snapshotter/config.yaml"

	// DefaultWatchInterval is how often the snapshotter and the installer poll
	// the config file for changes by default.
	DefaultWatchInterval = 10 * time.Second

	// DefaultRootDir is the default directory of persistent data: snapshots,
	// the cache and daemon directories.
	DefaultRootDir = "/var/lib/nydus-snapshotter"

	// DefaultRuntimeDir is the default directory of transient data, on tmpfs:
	// daemon API sockets and rendered configs, which carry credentials and
	// must not reach disk.
	DefaultRuntimeDir = "/run/nydus-snapshotter"

	// DefaultGRPCAddr is the default gRPC socket containerd connects to.
	DefaultGRPCAddr = "/run/nydus-snapshotter/nydus-snapshotter.sock"

	// DefaultLogLevel is the default log level.
	DefaultLogLevel = "info"

	// DefaultMetricsAddr is the default metrics address.
	DefaultMetricsAddr = "127.0.0.1:4010"

	// DefaultContainerdAddr is containerd's own default socket.
	DefaultContainerdAddr = defaults.DefaultAddress

	// DefaultRegistryConfigPath is the default certs.d directory.
	DefaultRegistryConfigPath = "/etc/nydus-snapshotter/certs.d"

	// DefaultAuthKubeconfig is the default kubeconfig, which the installer
	// keeps in sync. The service account token lies beside it, so it lives
	// on tmpfs.
	DefaultAuthKubeconfig = "/run/nydus-snapshotter/kubernetes/kubeconfig"
)

const (
	// DefaultNydusdBinary is the default nydus binary, which the installer
	// links to the version it installed.
	DefaultNydusdBinary = "/opt/nydus-snapshotter/bin/current/nydus"

	// DefaultNydusdLogLevel is the default log level of a daemon.
	DefaultNydusdLogLevel = "info"

	// DefaultNydusdWatchdogTimeout is the default watchdog timeout of a
	// daemon: how long the snapshotter waits without WATCHDOG=1 before
	// stopping it.
	DefaultNydusdWatchdogTimeout = 3 * time.Minute

	// DefaultNydusdMountTimeout bounds a daemon start and a mount wait.
	DefaultNydusdMountTimeout = 10 * time.Second
)

const (
	// DefaultNydusdRuntimeDir is nydus's default runtime directory.
	DefaultNydusdRuntimeDir = "/run/nydus"

	// DefaultNydusdHTTPRequestTimeout is nydus's default timeout of a request
	// to the origin registry, its body included.
	DefaultNydusdHTTPRequestTimeout = time.Minute

	// DefaultNydusdHTTPRequestReadTimeout is nydus's default read timeout of
	// a request to the origin registry.
	DefaultNydusdHTTPRequestReadTimeout = 5 * time.Second

	// DefaultNydusdHTTPMaxRetries is nydus's default retry count of a request
	// to the origin registry.
	DefaultNydusdHTTPMaxRetries = 3

	// DefaultNydusdDragonflyRequestTimeout is nydus's default timeout of each
	// attempt of a request through seed peers, its body included, refer to
	// the Dragonfly section of docs/design/nydus.md.
	DefaultNydusdDragonflyRequestTimeout = time.Minute

	// DefaultNydusdDragonflyRequestReadTimeout is nydus's default wait of an
	// on-demand read for a seed peer.
	DefaultNydusdDragonflyRequestReadTimeout = 5 * time.Second

	// DefaultNydusdDragonflyMaxRetries is nydus's default retry count of an
	// on-demand read through seed peers.
	DefaultNydusdDragonflyMaxRetries = 1

	// DefaultNydusdFallbackRequestTimeout is nydus's default timeout of a
	// request the fallback sends to the origin, its body included.
	DefaultNydusdFallbackRequestTimeout = time.Minute

	// DefaultNydusdFallbackRequestReadTimeout is nydus's default read timeout
	// of a request the fallback sends to the origin.
	DefaultNydusdFallbackRequestReadTimeout = 5 * time.Second

	// DefaultNydusdFallbackMaxRetries is nydus's default retry count of a
	// request the fallback sends to the origin.
	DefaultNydusdFallbackMaxRetries = 0

	// DefaultNydusdFallbackRateLimit is nydus's default rate of the origin
	// requests on-demand reads fall back to, in requests per second.
	DefaultNydusdFallbackRateLimit = 1

	// DefaultNydusdStorageFetchSize is nydus's default compressed bytes one
	// on-demand read covers, 2 MiB.
	DefaultNydusdStorageFetchSize = 2 << 20

	// DefaultNydusdPrefetchConcurrentBlobCount is nydus's default number of
	// blobs prefetched at once.
	DefaultNydusdPrefetchConcurrentBlobCount = 4

	// DefaultNydusdPrefetchConcurrentRequestCount is nydus's default number of
	// concurrent backend read requests per blob during prefetch.
	DefaultNydusdPrefetchConcurrentRequestCount = 4

	// DefaultNydusdPrefetchRequestTimeout is nydus's default timeout of
	// prefetching one whole blob.
	DefaultNydusdPrefetchRequestTimeout = time.Hour

	// DefaultNydusdPrefetchRetryInterval is nydus's default wait before a
	// failed prefetch read is sent once more.
	DefaultNydusdPrefetchRetryInterval = 6 * time.Hour

	// DefaultNydusdPrefetchDelay is nydus's default delay of the prefetch after
	// the mount.
	DefaultNydusdPrefetchDelay = 10 * time.Second

	// DefaultNydusdPrefetchScope is the default prefetch scope of a daemon.
	DefaultNydusdPrefetchScope = "auto"
)

// NydusdPrefetchScopes are the prefetch scopes of a daemon.
var NydusdPrefetchScopes = []string{"none", "ondemand", "all", "auto"}

const (
	// CgroupManagerSystemd runs each daemon as a transient systemd service.
	CgroupManagerSystemd = "systemd"

	// CgroupManagerCgroupfs runs each daemon directly in a cgroup v2 directory.
	CgroupManagerCgroupfs = "cgroupfs"

	// DefaultCgroupManager is the default cgroup manager.
	DefaultCgroupManager = CgroupManagerSystemd

	// DefaultCgroupParent is the default parent cgroup (a systemd slice),
	// which holds the daemons' total budget.
	DefaultCgroupParent = "system-nydusd.slice"

	// DefaultCgroupMemoryMax is the default memory.max of all daemons.
	DefaultCgroupMemoryMax = 8 * units.GiB

	// DefaultCgroupMemoryHigh is the default memory.high of all daemons.
	DefaultCgroupMemoryHigh = 6 * units.GiB

	// DefaultCgroupCPUs is the default CPU limit of all daemons, four CPUs.
	DefaultCgroupCPUs = 4.0

	// DefaultCgroupDaemonMemoryHigh is the default memory.high of one daemon.
	DefaultCgroupDaemonMemoryHigh = units.GiB

	// DefaultCgroupDaemonCPUs is the default CPU limit of one daemon, one CPU.
	// nydus sizes its thread pools by the CPUs it may use, so a daemon without
	// a limit starts a thread per CPU of the node.
	DefaultCgroupDaemonCPUs = 1.0
)

const (
	// DefaultGCInterval is the default cache GC interval.
	DefaultGCInterval = 15 * time.Minute

	// DefaultGCBlobTTL is the default cache TTL of an unused blob.
	DefaultGCBlobTTL = 30 * 24 * time.Hour

	// DefaultGCDiskHighThresholdPercent starts disk usage eviction.
	DefaultGCDiskHighThresholdPercent = 80

	// DefaultGCDiskLowThresholdPercent stops disk usage eviction.
	DefaultGCDiskLowThresholdPercent = 60
)

const (
	// DefaultPreheatMaxConcurrentImages is the number of images preheated at
	// once by default.
	DefaultPreheatMaxConcurrentImages = 1
)

const (
	// DefaultInstallerServiceAccountPath is where Kubernetes mounts the
	// service account token and CA of a Pod.
	DefaultInstallerServiceAccountPath = "/var/run/secrets/kubernetes.io/serviceaccount"

	// DefaultInstallerSyncInterval is how often the installer syncs, well
	// within the hour a projected token lives.
	DefaultInstallerSyncInterval = time.Minute
)

const (
	// CacheBlobDataSuffix names a blob's sparse decoded data in the cache.
	CacheBlobDataSuffix = ".blob.data"

	// CacheBlobMetaSuffix names a blob's chunk table, in the cache and in the
	// image dir of a Nydus Bootstrap Layer.
	CacheBlobMetaSuffix = ".blob.meta"

	// CacheGroupMapSuffix names a blob's chunk group bitmap in the cache.
	CacheGroupMapSuffix = ".group.map"

	// CachePrefetchLockSuffix names the lock a daemon holds while prefetching a
	// blob in the cache.
	CachePrefetchLockSuffix = ".prefetch.lock"

	// CacheGCLockSuffix names the lock a process holds shared on a blob while
	// it has the image open, and cache GC holds exclusive while evicting it.
	CacheGCLockSuffix = ".gc.lock"

	// CacheTempMetaPrefix prefixes the temporary file of a blob meta being
	// written into the cache, which GC sweeps once a crash left it behind.
	CacheTempMetaPrefix = ".blob-meta-"

	// CacheTempGroupMapPrefix prefixes the temporary file of a group map being
	// published into the cache, which GC sweeps once a crash left it behind.
	CacheTempGroupMapPrefix = ".group-map-"
)
