/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package metrics holds the snapshotter's Prometheus collectors and serves
// them.
package metrics

import (
	"runtime"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/version"
)

const (
	// namespace is the Prometheus metric namespace.
	namespace = "nydus"

	// subsystem is the Prometheus metric subsystem.
	subsystem = "snapshotter"
)

const (
	// labelEvictionReason is the cache eviction reason label.
	labelEvictionReason = "reason"

	// labelOperation is the API operation label.
	labelOperation = "operation"

	// labelGitVersion is the git version label.
	labelGitVersion = "git_version"

	// labelGitCommit is the git commit label.
	labelGitCommit = "git_commit"

	// labelPlatform is the target OS/arch platform label.
	labelPlatform = "platform"

	// labelBuildTime is the UTC build time label.
	labelBuildTime = "build_time"

	// EvictionReasonOrphan is the reason for evicting a blob no bootstrap
	// references.
	EvictionReasonOrphan = "orphan"

	// EvictionReasonTTL is the reason for evicting a blob unused for longer
	// than the TTL.
	EvictionReasonTTL = "ttl"

	// EvictionReasonDiskUsage is the reason for evicting a least recently used
	// blob over the disk high threshold.
	EvictionReasonDiskUsage = "disk_usage"

	// SnapshotOperationStat is the containerd Stat snapshotter operation.
	SnapshotOperationStat = "stat"

	// SnapshotOperationUpdate is the containerd Update snapshotter operation.
	SnapshotOperationUpdate = "update"

	// SnapshotOperationUsage is the containerd Usage snapshotter operation.
	SnapshotOperationUsage = "usage"

	// SnapshotOperationMounts is the containerd Mounts snapshotter operation.
	SnapshotOperationMounts = "mounts"

	// SnapshotOperationPrepare is the containerd Prepare snapshotter operation.
	SnapshotOperationPrepare = "prepare"

	// SnapshotOperationView is the containerd View snapshotter operation.
	SnapshotOperationView = "view"

	// SnapshotOperationCommit is the containerd Commit snapshotter operation.
	SnapshotOperationCommit = "commit"

	// SnapshotOperationRemove is the containerd Remove snapshotter operation.
	SnapshotOperationRemove = "remove"

	// SnapshotOperationWalk is the containerd Walk snapshotter operation.
	SnapshotOperationWalk = "walk"

	// SnapshotOperationCleanup is the containerd Cleanup cleaner operation.
	SnapshotOperationCleanup = "cleanup"

	// PreheatOperationPreheatImage is the PreheatImage gRPC operation.
	PreheatOperationPreheatImage = "preheat_image"

	// PreheatOperationStatPreheatImage is the StatPreheatImage gRPC operation.
	PreheatOperationStatPreheatImage = "stat_preheat_image"
)

var (
	// VersionGauge exposes the version info of the snapshotter as constant
	// labels with a value of 1, matching dragonflyoss/client's version metric.
	VersionGauge = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "version",
		Help:      "Version info of the service.",
		ConstLabels: prometheus.Labels{
			labelGitVersion: version.GitVersion,
			labelGitCommit:  version.GitCommit,
			labelPlatform:   runtime.GOOS + "/" + runtime.GOARCH,
			labelBuildTime:  version.BuildTime,
		},
	}, func() float64 { return 1 })

	// SnapshotOperationDuration observes the duration of succeeded containerd
	// snapshotter operations.
	SnapshotOperationDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "snapshot_operation_duration_milliseconds",
		Help:      "Histogram of the duration of containerd snapshotter operations.",
		Buckets:   prometheus.ExponentialBuckets(1, 2, 16),
	}, []string{labelOperation})

	// SnapshotOperationCount counts containerd snapshotter operations, the
	// denominator of SnapshotOperationFailureCount.
	SnapshotOperationCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "snapshot_operation_total",
		Help:      "Counter of the number of containerd snapshotter operations.",
	}, []string{labelOperation})

	// SnapshotOperationFailureCount counts failed containerd snapshotter
	// operations.
	SnapshotOperationFailureCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "snapshot_operation_failure_total",
		Help:      "Counter of the number of failed containerd snapshotter operations.",
	}, []string{labelOperation})

	// BootstrapPullDuration observes the time between containerd preparing a
	// nydus bootstrap layer snapshot and committing it after download and
	// extraction.
	BootstrapPullDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "bootstrap_pull_duration_milliseconds",
		Help:      "Histogram of the time for containerd to download and unpack a nydus bootstrap layer.",
		Buckets:   prometheus.ExponentialBuckets(50, 2, 12),
	})

	// BootstrapPullCount counts finished nydus bootstrap layer pulls, the
	// denominator of BootstrapPullFailureCount.
	BootstrapPullCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "bootstrap_pull_total",
		Help:      "Counter of the number of finished nydus bootstrap layer pulls.",
	})

	// BootstrapPullFailureCount counts nydus bootstrap layer pulls removed
	// before commit.
	BootstrapPullFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "bootstrap_pull_failure_total",
		Help:      "Counter of the number of failed nydus bootstrap layer pulls.",
	})

	// FetchTokenDuration observes the duration of succeeded registry token
	// fetches.
	FetchTokenDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "fetch_token_duration_milliseconds",
		Help:      "Histogram of the duration of registry token fetches.",
		Buckets:   prometheus.ExponentialBuckets(1, 2, 15),
	})

	// FetchTokenCount counts registry token fetches, the denominator of
	// FetchTokenFailureCount.
	FetchTokenCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "fetch_token_total",
		Help:      "Counter of the number of registry token fetches.",
	})

	// FetchTokenFailureCount counts failed registry token fetches.
	FetchTokenFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "fetch_token_failure_total",
		Help:      "Counter of the number of failed registry token fetches.",
	})

	// DaemonStartDuration observes how long a daemon takes to become ready.
	DaemonStartDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_start_duration_milliseconds",
		Help:      "Histogram of the time for a nydus daemon to start and become ready.",
		Buckets:   prometheus.ExponentialBuckets(50, 2, 10),
	})

	// DaemonStartCount counts attempted daemon starts, the denominator of
	// DaemonStartFailureCount.
	DaemonStartCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_start_total",
		Help:      "Counter of the number of attempted nydus daemon starts.",
	})

	// DaemonStartFailureCount counts daemons that failed to start.
	DaemonStartFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_start_failure_total",
		Help:      "Counter of the number of failed nydus daemon starts.",
	})

	// DaemonUnexpectedExitCount counts daemons that exited while snapshots
	// still used them.
	DaemonUnexpectedExitCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_unexpected_exit_total",
		Help:      "Counter of the number of nydus daemons found exited while still in use.",
	})

	// RunningDaemonGauge is the number of running daemons.
	RunningDaemonGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "running_daemons",
		Help:      "Gauge of the number of running nydus daemons.",
	})

	// UnresponsiveDaemonGauge is the number of running daemons whose mount is
	// gone or whose API did not answer the last health check.
	UnresponsiveDaemonGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "unresponsive_daemons",
		Help:      "Gauge of the number of running nydus daemons that failed the last health check.",
	})

	// DaemonCredentialSyncCount counts daemon credential syncs, the
	// denominator of DaemonCredentialSyncFailureCount.
	DaemonCredentialSyncCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_credential_sync_total",
		Help:      "Counter of the number of credential syncs to nydus daemons.",
	})

	// DaemonCredentialSyncFailureCount counts failed daemon credential syncs.
	DaemonCredentialSyncFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_credential_sync_failure_total",
		Help:      "Counter of the number of failed credential syncs to nydus daemons.",
	})

	// PreheatRequestDuration observes the duration of succeeded preheat gRPC
	// requests.
	PreheatRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_request_duration_milliseconds",
		Help:      "Histogram of the duration of preheat gRPC requests.",
		Buckets:   prometheus.ExponentialBuckets(1, 2, 14),
	}, []string{labelOperation})

	// PreheatRequestCount counts preheat gRPC requests, the denominator of
	// PreheatRequestFailureCount.
	PreheatRequestCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_request_total",
		Help:      "Counter of the number of preheat gRPC requests.",
	}, []string{labelOperation})

	// PreheatRequestFailureCount counts failed preheat gRPC requests.
	PreheatRequestFailureCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_request_failure_total",
		Help:      "Counter of the number of failed preheat gRPC requests.",
	}, []string{labelOperation})

	// PreheatDuration observes the duration of succeeded image preheats.
	PreheatDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_duration_milliseconds",
		Help:      "Histogram of the duration of image preheats.",
		Buckets:   prometheus.ExponentialBuckets(500, 2, 14),
	})

	// PreheatCount counts finished image preheats, the denominator of
	// PreheatFailureCount.
	PreheatCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_total",
		Help:      "Counter of the number of finished image preheats.",
	})

	// PreheatFailureCount counts failed image preheats.
	PreheatFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "preheat_failure_total",
		Help:      "Counter of the number of failed image preheats.",
	})

	// RunningPreheatGauge is the number of preheats downloading blobs.
	RunningPreheatGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "running_preheats",
		Help:      "Gauge of the number of running image preheats.",
	})

	// CacheBytesGauge is the total size in bytes of blobs in the cache
	// directory as of the last GC round.
	CacheBytesGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_bytes",
		Help:      "Gauge of the number of bytes in the blob cache.",
	})

	// CacheGCDuration observes the duration of succeeded blob cache garbage
	// collection rounds.
	CacheGCDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_gc_duration_milliseconds",
		Help:      "Histogram of the duration of blob cache garbage collection rounds.",
		Buckets:   prometheus.ExponentialBuckets(10, 2, 14),
	})

	// CacheGCCount counts blob cache garbage collection rounds, the
	// denominator of CacheGCFailureCount.
	CacheGCCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_gc_total",
		Help:      "Counter of the number of blob cache garbage collection rounds.",
	})

	// CacheGCFailureCount counts failed blob cache garbage collection rounds.
	CacheGCFailureCount = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_gc_failure_total",
		Help:      "Counter of the number of failed blob cache garbage collection rounds.",
	})

	// CacheEvictedBytesCount counts bytes evicted from the blob cache by
	// reason: ttl, disk_usage or orphan.
	CacheEvictedBytesCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_evicted_bytes_total",
		Help:      "Counter of the number of bytes evicted from the blob cache.",
	}, []string{labelEvictionReason})
)
