/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package metrics holds the snapshotter's Prometheus collectors and serves
// them.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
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

	// EvictionReasonOrphan is the reason for evicting a blob no bootstrap
	// references.
	EvictionReasonOrphan = "orphan"

	// EvictionReasonTTL is the reason for evicting a blob unused for longer
	// than the TTL.
	EvictionReasonTTL = "ttl"

	// EvictionReasonDiskUsage is the reason for evicting a least recently used
	// blob over the disk high threshold.
	EvictionReasonDiskUsage = "disk_usage"
)

var (
	// DaemonStartDuration observes how long a daemon takes to become ready.
	DaemonStartDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "daemon_start_duration_seconds",
		Help:      "Histogram of the time for a nydus daemon to start and become ready.",
		Buckets:   prometheus.ExponentialBuckets(0.05, 2, 10),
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

	// CacheEvictedBytesCount counts bytes evicted from the blob cache by
	// reason: ttl, disk_usage or orphan.
	CacheEvictedBytesCount = newCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: subsystem,
		Name:      "cache_evicted_bytes_total",
		Help:      "Counter of the number of bytes evicted from the blob cache.",
	}, labelEvictionReason, EvictionReasonTTL, EvictionReasonDiskUsage, EvictionReasonOrphan)
)

// newCounterVec returns a registered counter vector of one label whose known
// values start at 0, so a series that has not counted yet reads 0 and not
// absent.
func newCounterVec(opts prometheus.CounterOpts, label string, values ...string) *prometheus.CounterVec {
	counter := promauto.NewCounterVec(opts, []string{label})
	for _, value := range values {
		counter.WithLabelValues(value)
	}

	return counter
}
