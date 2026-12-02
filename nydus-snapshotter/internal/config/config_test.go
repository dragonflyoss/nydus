/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alecthomas/units"
	"github.com/stretchr/testify/assert"
)

var mockSchedulerEndpoint = "http://scheduler:8002"

func TestNew(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, cfg *Config)
	}{
		{
			name: "defaults validate",
			expect: func(t *testing.T, cfg *Config) {
				assert := assert.New(t)
				assert.NoError(cfg.Validate())
			},
		},
		{
			name: "shipped config states the defaults",
			expect: func(t *testing.T, cfg *Config) {
				assert := assert.New(t)
				shipped := New()
				assert.NoError(shipped.Load("../../deploy/nydus-snapshotter/config.yaml"))
				cfg.path = shipped.Path()
				assert.Equal(cfg, shipped)
			},
		},
		{
			name: "every call returns a config of its own",
			expect: func(t *testing.T, cfg *Config) {
				assert := assert.New(t)
				cfg.RootDir = "/var/lib/other"
				assert.Equal(DefaultRootDir, New().RootDir)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, New())
		})
	}
}

func TestConfig_Load(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		expect func(t *testing.T, cfg *Config, err error)
	}{
		{
			name: "load full config",
			path: "testdata/config.yaml",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("debug", cfg.Log.Level)
				assert.True(cfg.Keychain.KubeSecret.Enable)
				assert.Equal("app=cr-credential", cfg.Keychain.KubeSecret.LabelSelector)
				assert.Equal(20*time.Second, cfg.Nydusd.MountTimeout)
				assert.Equal("/run/nydus-other", cfg.Nydusd.Config.RuntimeDir)
				assert.Equal(NydusStorageConfig{Dir: "/data/nydus-cache", SkipVerifyChecksums: true, FetchSize: 4 << 20}, cfg.Nydusd.Config.Storage)
				assert.Equal("/data/nydus-cache", cfg.CacheDir())
				assert.Equal(NydusPrefetchConfig{ConcurrentBlobCount: 4, RequestTimeout: 2 * time.Hour, RetryInterval: 3 * time.Hour, Scope: "ondemand"}, cfg.Nydusd.Config.Prefetch)
				assert.Equal("debug", cfg.Nydusd.Log.Level)
				assert.Equal(time.Minute, cfg.Nydusd.WatchdogTimeout)
				assert.Equal("http://dragonfly-scheduler.dragonfly-system.svc:8002", cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint)
				assert.Equal(30*time.Second, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestTimeout)
				assert.Equal(5*time.Second, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestReadTimeout)
				assert.Equal(NydusHTTPConfig{RequestTimeout: 2 * time.Minute, RequestReadTimeout: 10 * time.Second, MaxRetries: 5, Proxy: NydusProxyConfig{Addr: "http://127.0.0.1:65001"}}, cfg.Nydusd.Config.Backend.Config.HTTP)
				assert.Equal(NydusFallbackConfig{RequestTimeout: 45 * time.Second, RequestReadTimeout: 4 * time.Second, MaxRetries: 2, RateLimit: 2}, cfg.Nydusd.Config.Backend.Config.Fallback)
				assert.Equal(8*units.GiB, cfg.Cgroup.MemoryMax)
				assert.Equal(4.0, cfg.Cgroup.CPUs)
				assert.Equal(units.GiB, cfg.Cgroup.Daemon.MemoryHigh)
				assert.Equal(1.0, cfg.Cgroup.Daemon.CPUs)
				assert.Equal(720*time.Hour, cfg.GC.Policy.BlobTTL)
				assert.Equal("testdata/config.yaml", cfg.Path())
			},
		},
		{
			name: "missing file",
			path: "testdata/missing.yaml",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Equal(New(), cfg)
				assert.Empty(cfg.Path())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := New()
			err := cfg.Load(tc.path)
			tc.expect(t, cfg, err)
		})
	}
}

func TestConfig_Reload(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		expect func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error)
	}{
		{
			name: "apply cgroup limits and the daemon config",
			data: `
cgroup:
  memory_max: "4GiB"
nydusd:
  config:
    backend:
      config:
        dragonfly:
          scheduler_endpoint: "http://scheduler:8002"
        fallback:
          rate_limit: 5
    storage:
      fetch_size: 4194304
    prefetch:
      concurrent_blob_count: 4
`,
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(changed)
				assert.False(restartOnly)
				assert.Equal(4*units.GiB, cfg.Cgroup.MemoryMax)
				assert.Equal("http://scheduler:8002", cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint)
				assert.Equal(5, cfg.Nydusd.Config.Backend.Config.Fallback.RateLimit)
				assert.Equal(uint64(4<<20), cfg.Nydusd.Config.Storage.FetchSize)
				assert.Equal(4, cfg.Nydusd.Config.Prefetch.ConcurrentBlobCount)
				assert.Equal(running.Path(), cfg.Path())
				assert.Equal(DefaultCgroupMemoryMax, running.Cgroup.MemoryMax)
			},
		},
		{
			name: "keep the directories of the running daemons",
			data: `
nydusd:
  config:
    runtime_dir: /run/nydus-other
    storage:
      dir: /data/nydus-cache
`,
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running.CacheDir(), cfg.CacheDir())
				assert.Equal(running.Nydusd.Config.RuntimeDir, cfg.Nydusd.Config.RuntimeDir)
			},
		},
		{
			name: "keep the slice of the running daemons",
			data: "cgroup:\n  slice: system-other.slice\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running.Cgroup.Slice, cfg.Cgroup.Slice)
			},
		},
		{
			name: "ignore the installer config",
			data: "installer:\n  sync_interval: 1s\n  node_label:\n    enable: true\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Equal(running, cfg)
			},
		},
		{
			name: "defer settings that need a restart",
			data: "root_dir: /var/lib/other\nlog:\n  level: debug\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running, cfg)
			},
		},
		{
			name: "apply the limits beside settings that need a restart",
			data: "log:\n  level: debug\ncgroup:\n  memory_max: \"4GiB\"\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(changed)
				assert.True(restartOnly)
				assert.Equal(4*units.GiB, cfg.Cgroup.MemoryMax)
				assert.Equal(running.Log.Level, cfg.Log.Level)
			},
		},
		{
			name: "config equal to the running one",
			data: "log:\n  level: info\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Equal(running, cfg)
			},
		},
		{
			name: "empty file caught mid-write",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Same(running, cfg)
			},
		},
		{
			name: "invalid config",
			data: "log:\n  level: loud\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "load config ")
				assert.False(changed)
				assert.False(restartOnly)
				assert.Nil(cfg)
			},
		},
		{
			name: "missing file",
			data: "missing",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Nil(cfg)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			assert.NoError(t, os.WriteFile(path, nil, 0o644))
			running := New()
			assert.NoError(t, running.Load(path))
			if tc.data == "missing" {
				assert.NoError(t, os.Remove(path))
			} else {
				assert.NoError(t, os.WriteFile(path, []byte(tc.data), 0o644))
			}

			cfg, changed, restartOnly, err := running.Reload()
			tc.expect(t, running, cfg, changed, restartOnly, err)
		})
	}
}

func TestConfig_Parse(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		expect func(t *testing.T, cfg *Config, err error)
	}{
		{
			name: "empty config uses defaults",
			data: "",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(New(), cfg)
			},
		},
		{
			name: "set keys keep the defaults of the others",
			data: "nydusd:\n  config:\n    backend:\n      config:\n        dragonfly:\n          scheduler_endpoint: \"http://scheduler:8002\"\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(mockSchedulerEndpoint, cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint)
				assert.Equal(DefaultNydusdDragonflyRequestTimeout, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestTimeout)
				assert.Equal(DefaultNydusdDragonflyMaxRetries, cfg.Nydusd.Config.Backend.Config.Dragonfly.MaxRetries)
				assert.Equal(DefaultNydusdDragonflyRequestReadTimeout, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestReadTimeout)
				assert.Equal(New().Nydusd.Config.Backend.Config.HTTP, cfg.Nydusd.Config.Backend.Config.HTTP)
				assert.Equal(New().Nydusd.Config.Backend.Config.Fallback, cfg.Nydusd.Config.Backend.Config.Fallback)
			},
		},
		{
			name: "unknown key",
			data: "nydusd:\n  unknown: 1\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "decode config")
			},
		},
		{
			name: "value of the wrong form",
			data: "nydusd:\n  mount_timeout: \"soon\"\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "decode config")
				assert.ErrorContains(err, "time.Duration")
			},
		},
		{
			name: "second document",
			data: "log:\n  level: info\n---\nroot_dir: /var/lib/other\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "more than one YAML document")
			},
		},
		{
			name: "config that does not validate",
			data: "log:\n  level: loud\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "invalid log.level")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := New()
			err := cfg.Parse([]byte(tc.data))
			tc.expect(t, cfg, err)
		})
	}
}

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(cfg *Config)
		expect func(t *testing.T, err error)
	}{
		{
			name:   "defaults",
			mutate: func(cfg *Config) {},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "relative root",
			mutate: func(cfg *Config) { cfg.RootDir = "var/lib" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "root_dir must be an absolute path")
			},
		},
		{
			name:   "relative docker config path",
			mutate: func(cfg *Config) { cfg.Keychain.DockerConfig.Path = "config.json" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "keychain.docker_config.path must be an absolute path")
			},
		},
		{
			name:   "no registry config path",
			mutate: func(cfg *Config) { cfg.Registry.ConfigPath = "" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "relative registry config path",
			mutate: func(cfg *Config) { cfg.Registry.ConfigPath = "certs.d" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "registry.config_path must be an absolute path")
			},
		},
		{
			name:   "invalid log level",
			mutate: func(cfg *Config) { cfg.Log.Level = "verbose" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "invalid log.level")
			},
		},
		{
			name:   "invalid metrics address",
			mutate: func(cfg *Config) { cfg.Metrics.Addr = "not-an-address" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "invalid metrics.addr")
			},
		},
		{
			name:   "metrics disabled",
			mutate: func(cfg *Config) { cfg.Metrics.Addr = "" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "invalid label selector",
			mutate: func(cfg *Config) { cfg.Keychain.KubeSecret.LabelSelector = "a in (" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "invalid keychain.kube_secret.label_selector")
			},
		},
		{
			name:   "unsupported driver",
			mutate: func(cfg *Config) { cfg.Nydusd.Driver = "ublk" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "unsupported nydusd.driver")
			},
		},
		{
			name:   "non-positive mount timeout",
			mutate: func(cfg *Config) { cfg.Nydusd.MountTimeout = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.mount_timeout must be positive")
			},
		},
		{
			name:   "negative watchdog timeout",
			mutate: func(cfg *Config) { cfg.Nydusd.WatchdogTimeout = -time.Second },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.watchdog_timeout must not be negative")
			},
		},
		{
			name:   "watchdog disabled",
			mutate: func(cfg *Config) { cfg.Nydusd.WatchdogTimeout = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "invalid prefetch scope",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.Scope = "some" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "invalid nydusd.config.prefetch.scope")
			},
		},
		{
			name:   "prefetch blob count below one",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.ConcurrentBlobCount = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.prefetch.concurrent_blob_count must be at least 1")
			},
		},
		{
			name:   "prefetch request timeout that is not positive",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.RequestTimeout = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.prefetch.request_timeout must be positive")
			},
		},
		{
			name:   "prefetch retry interval that is negative",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.RetryInterval = -time.Second },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.prefetch.retry_interval must not be negative")
			},
		},
		{
			name:   "nydusd runtime dir that is relative",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.RuntimeDir = "run/nydus" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.runtime_dir must be an absolute path")
			},
		},
		{
			name:   "storage dir that is relative",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Storage.Dir = "cache" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.storage.dir must be an absolute path")
			},
		},
		{
			name:   "proxy address with a scheme and a host",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.HTTP.Proxy.Addr = "http://127.0.0.1:65001" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "proxy address without a scheme is not echoed",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.HTTP.Proxy.Addr = "user:p@127.0.0.1:65001" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.http.proxy.addr must be a URL with a scheme and a host")
			},
		},
		{
			name:   "dragonfly without a scheduler is not checked",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.Dragonfly = NydusDragonflyConfig{} },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "dragonfly request timeout that is not positive",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestTimeout = mockSchedulerEndpoint, 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.dragonfly.request_timeout must be positive")
			},
		},
		{
			name: "dragonfly retries that are negative",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint, cfg.Nydusd.Config.Backend.Config.Dragonfly.MaxRetries = mockSchedulerEndpoint, -1
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.dragonfly.max_retries must not be negative")
			},
		},
		{
			name: "dragonfly request read timeout that is not positive",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint, cfg.Nydusd.Config.Backend.Config.Dragonfly.RequestReadTimeout = mockSchedulerEndpoint, 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.dragonfly.request_read_timeout must be positive")
			},
		},
		{
			name: "fallback rate limit below one",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Fallback.RateLimit = 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.fallback.rate_limit must be at least 1")
			},
		},
		{
			name: "http request timeout that is not positive",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.HTTP.RequestTimeout = 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.http.request_timeout must be positive")
			},
		},
		{
			name: "http request read timeout that is not positive",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.HTTP.RequestReadTimeout = 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.http.request_read_timeout must be positive")
			},
		},
		{
			name: "negative http retries",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.HTTP.MaxRetries = -1
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.http.max_retries must not be negative")
			},
		},
		{
			name: "fallback request timeout that is not positive",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Fallback.RequestTimeout = 0
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.backend.config.fallback.request_timeout must be positive")
			},
		},
		{
			name:   "negative cgroup memory max",
			mutate: func(cfg *Config) { cfg.Cgroup.MemoryMax = -units.GiB },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.memory_max must not be negative")
			},
		},
		{
			name:   "negative cgroup memory high",
			mutate: func(cfg *Config) { cfg.Cgroup.MemoryHigh = -units.GiB },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.memory_high must not be negative")
			},
		},
		{
			name:   "negative daemon memory high",
			mutate: func(cfg *Config) { cfg.Cgroup.Daemon.MemoryHigh = -units.GiB },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.daemon.memory_high must not be negative")
			},
		},
		{
			name:   "cpus disabled",
			mutate: func(cfg *Config) { cfg.Cgroup.CPUs, cfg.Cgroup.Daemon.CPUs = 0, 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "negative cpus",
			mutate: func(cfg *Config) { cfg.Cgroup.CPUs = -1 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.cpus must not be negative")
			},
		},
		{
			name:   "cpus nan",
			mutate: func(cfg *Config) { cfg.Cgroup.CPUs = math.NaN() },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.cpus must not be negative")
			},
		},
		{
			name:   "cpus out of range",
			mutate: func(cfg *Config) { cfg.Cgroup.CPUs = math.Inf(1) },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "cgroup.cpus is out of range")
			},
		},
		{
			name:   "negative disk threshold",
			mutate: func(cfg *Config) { cfg.GC.Policy.DiskThreshold = -units.GiB },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "gc.policy.disk_threshold must not be negative")
			},
		},
		{
			name:   "gc interval that is not positive",
			mutate: func(cfg *Config) { cfg.GC.Interval = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "gc.interval must be positive")
			},
		},
		{
			name:   "blob ttl that is not positive",
			mutate: func(cfg *Config) { cfg.GC.Policy.BlobTTL = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "gc.policy.blob_ttl must be positive")
			},
		},
		{
			name: "low watermark above high",
			mutate: func(cfg *Config) {
				cfg.GC.Policy.DiskHighThresholdPercent, cfg.GC.Policy.DiskLowThresholdPercent = 50, 70
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "gc.policy.disk_low_threshold_percent must be at least 1 and below gc.policy.disk_high_threshold_percent")
			},
		},
		{
			name:   "high watermark over 99",
			mutate: func(cfg *Config) { cfg.GC.Policy.DiskHighThresholdPercent = 100 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "gc.policy.disk_high_threshold_percent must be within [1, 99]")
			},
		},
		{
			name:   "containerd addr that is relative",
			mutate: func(cfg *Config) { cfg.Containerd.Addr = "containerd.sock" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `containerd.addr must be an absolute path, got "containerd.sock"`)
			},
		},
		{
			name:   "preheat max concurrent images that is not positive",
			mutate: func(cfg *Config) { cfg.Preheat.MaxConcurrentImages = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "preheat.max_concurrent_images must be positive")
			},
		},
		{
			name:   "installer service account path that is empty",
			mutate: func(cfg *Config) { cfg.Installer.ServiceAccountPath = "" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `installer.service_account_path must be an absolute path, got ""`)
			},
		},
		{
			name:   "installer sync interval that is not positive",
			mutate: func(cfg *Config) { cfg.Installer.SyncInterval = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "installer.sync_interval must be positive")
			},
		},
		{
			name: "installer registries without a registry config path",
			mutate: func(cfg *Config) {
				cfg.Installer.Registries.Enable = true
				cfg.Registry.ConfigPath = ""
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "registry.config_path must not be empty with installer.registries.enable, which installs certs.d there")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := New()
			tc.mutate(cfg)
			tc.expect(t, cfg.Validate())
		})
	}
}

func TestConfig_Paths(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, cfg *Config)
	}{
		{
			name: "default daemon paths",
			expect: func(t *testing.T, cfg *Config) {
				assert := assert.New(t)
				id := strings.Repeat("a", 64)
				assert.Equal("/run/nydus-snapshotter/nydusd/"+id+".sock", cfg.DaemonSocketPath(id))
				assert.Len(cfg.DaemonSocketPath(id), 99)
				assert.Equal("/run/nydus-snapshotter/nydusd/"+id, cfg.DaemonRuntimeDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/nydusd/"+id, cfg.DaemonRootDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/cache", cfg.CacheDir())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, New())
		})
	}
}

func TestConfig_Watch(t *testing.T) {
	tests := []struct {
		name   string
		update string
		err    error
		expect func(t *testing.T, reloaded []*Config)
	}{
		{
			name:   "reload a changed config",
			update: "cgroup:\n  memory_max: \"4GiB\"\n",
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Len(reloaded, 1)
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
			},
		},
		{
			name:   "pass a config that fails to apply once",
			update: "cgroup:\n  memory_max: \"4GiB\"\n",
			err:    errors.New("foo"),
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Len(reloaded, 1)
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
			},
		},
		{
			name:   "keep the running config on an invalid change",
			update: "cgroup:\n  memory_max: \"lots\"\n",
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Empty(reloaded)
			},
		},
		{
			name:   "leave a change that needs a restart to the restart",
			update: "log:\n  level: debug\n",
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Empty(reloaded)
			},
		},
		{
			name:   "ignore a rewrite of the running config",
			update: "log:\n  level: info\n",
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Empty(reloaded)
			},
		},
		{
			name: "keep the running config while the file is missing",
			expect: func(t *testing.T, reloaded []*Config) {
				assert := assert.New(t)
				assert.Empty(reloaded)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			assert.NoError(t, os.WriteFile(path, nil, 0o644))
			cfg := New()
			assert.NoError(t, cfg.Load(path))
			if tc.update == "" {
				assert.NoError(t, os.Remove(path))
			} else {
				assert.NoError(t, os.WriteFile(path, []byte(tc.update), 0o644))
			}

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				var reloaded []*Config
				go cfg.Watch(ctx, func(_ context.Context, cfg *Config) error {
					reloaded = append(reloaded, cfg)
					return tc.err
				})

				time.Sleep(30 * time.Second)
				synctest.Wait()
				cancel()
				synctest.Wait()
				tc.expect(t, reloaded)
			})
		})
	}
}
