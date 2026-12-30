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
	"github.com/containerd/log"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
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
				assert.Equal(5*time.Second, cfg.WatchInterval)
				assert.Equal("debug", cfg.Log.Level)
				assert.True(cfg.Keychain.KubeSecret.Enable)
				assert.Equal("app=cr-credential", cfg.Keychain.KubeSecret.LabelSelector)
				assert.Equal(20*time.Second, cfg.Nydusd.MountTimeout)
				assert.Equal("/run/nydus-other", cfg.Nydusd.Config.RuntimeDir)
				assert.Equal(NydusStorageConfig{Dir: "/data/nydus-cache", SkipVerifyChecksums: true, FetchSize: 4 << 20}, cfg.Nydusd.Config.Storage)
				assert.Equal("/data/nydus-cache", cfg.CacheDir())
				assert.Equal(NydusPrefetchConfig{ConcurrentBlobCount: 4, ConcurrentRequestCount: 6, RequestTimeout: 2 * time.Hour, RetryInterval: 3 * time.Hour, Delay: 20 * time.Second, Scope: "ondemand"}, cfg.Nydusd.Config.Prefetch)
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

func TestConfig_reload(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		expect func(t *testing.T, running, cfg *Config, changed, restartOnly bool)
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
      concurrent_blob_count: 6
      concurrent_request_count: 8
`,
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.True(changed)
				assert.False(restartOnly)
				assert.Equal(4*units.GiB, cfg.Cgroup.MemoryMax)
				assert.Equal("http://scheduler:8002", cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint)
				assert.Equal(5, cfg.Nydusd.Config.Backend.Config.Fallback.RateLimit)
				assert.Equal(uint64(4<<20), cfg.Nydusd.Config.Storage.FetchSize)
				assert.Equal(6, cfg.Nydusd.Config.Prefetch.ConcurrentBlobCount)
				assert.Equal(8, cfg.Nydusd.Config.Prefetch.ConcurrentRequestCount)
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
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running.CacheDir(), cfg.CacheDir())
				assert.Equal(running.Nydusd.Config.RuntimeDir, cfg.Nydusd.Config.RuntimeDir)
			},
		},
		{
			name: "keep the parent of the running daemons",
			data: "cgroup:\n  parent: system-other.slice\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running.Cgroup.Parent, cfg.Cgroup.Parent)
			},
		},
		{
			name: "keep the cgroup manager of the running daemons",
			data: "cgroup:\n  manager: cgroupfs\n  parent: /nydusd\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running.Cgroup.Manager, cfg.Cgroup.Manager)
				assert.Equal(running.Cgroup.Parent, cfg.Cgroup.Parent)
			},
		},
		{
			name: "ignore the installer config",
			data: "installer:\n  sync_interval: 1s\n  node_label:\n    enable: true\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Equal(running, cfg)
			},
		},
		{
			name: "defer settings that need a restart",
			data: "root_dir: /var/lib/other\nlog:\n  level: debug\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.True(restartOnly)
				assert.Equal(running, cfg)
			},
		},
		{
			name: "apply the limits beside settings that need a restart",
			data: "log:\n  level: debug\ncgroup:\n  memory_max: \"4GiB\"\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.True(changed)
				assert.True(restartOnly)
				assert.Equal(4*units.GiB, cfg.Cgroup.MemoryMax)
				assert.Equal(running.Log.Level, cfg.Log.Level)
			},
		},
		{
			name: "config equal to the running one",
			data: "log:\n  level: info\n",
			expect: func(t *testing.T, running, cfg *Config, changed, restartOnly bool) {
				assert := assert.New(t)
				assert.False(changed)
				assert.False(restartOnly)
				assert.Equal(running, cfg)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			assert.NoError(t, os.WriteFile(path, nil, 0o644))
			running := New()
			assert.NoError(t, running.Load(path))

			next := &Config{}
			assert.NoError(t, next.Parse([]byte(tc.data)))

			cfg, changed, restartOnly := running.reload(*next)
			tc.expect(t, running, cfg, changed, restartOnly)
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
				assert.EqualValues(DefaultNydusdDragonflyMaxRetries, cfg.Nydusd.Config.Backend.Config.Dragonfly.MaxRetries)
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
			name: "retries that are negative",
			data: "nydusd:\n  config:\n    backend:\n      config:\n        http:\n          max_retries: -1\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "decode config")
				assert.ErrorContains(err, "uint32")
			},
		},
		{
			name: "retries above uint32",
			data: "nydusd:\n  config:\n    backend:\n      config:\n        fallback:\n          max_retries: 4294967296\n",
			expect: func(t *testing.T, cfg *Config, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "decode config")
				assert.ErrorContains(err, "uint32")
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
			name:   "kubeconfig that is empty",
			mutate: func(cfg *Config) { cfg.Keychain.KubeSecret.Kubeconfig = "" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `keychain.kube_secret.kubeconfig must be an absolute path, got ""`)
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
			name:   "non-positive watch interval",
			mutate: func(cfg *Config) { cfg.WatchInterval = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "watch_interval must be positive")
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
			name:   "non-positive watchdog timeout",
			mutate: func(cfg *Config) { cfg.Nydusd.WatchdogTimeout = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.watchdog_timeout must be positive")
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
			name:   "prefetch request count below one",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.ConcurrentRequestCount = 0 },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.prefetch.concurrent_request_count must be at least 1")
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
			name:   "prefetch delay that is negative",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Prefetch.Delay = -time.Second },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "nydusd.config.prefetch.delay must not be negative")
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
			name:   "nydusd backend type that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Type = "registry" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.type must be empty, it is always registry")
			},
		},
		{
			name:   "nydusd backend addr that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.Addr = "https://registry.example.com" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.addr must be empty, it is set per image")
			},
		},
		{
			name:   "nydusd backend repository that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.Repository = "team/app" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.repository must be empty, it is set per image")
			},
		},
		{
			name:   "nydusd backend auth that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.Auth = "dXNlcjpwYXNz" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.auth must be empty, it is set per image")
			},
		},
		{
			name:   "nydusd backend registry token that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.RegistryToken = "token" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.registry_token must be empty, it is set per image")
			},
		},
		{
			name:   "nydusd backend tls that is set",
			mutate: func(cfg *Config) { cfg.Nydusd.Config.Backend.Config.HTTP.TLS = &NydusTLSConfig{SkipVerify: true} },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.http.tls must be empty, it is set per image from registry.config_path")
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
			name: "dragonfly scheduler endpoint without a scheme",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint = "scheduler:8002"
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `nydusd.config.backend.config.dragonfly.scheduler_endpoint must be a URL with a scheme and a host, got "scheduler:8002"`)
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
			name: "dragonfly retries above three",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Backend.Config.Dragonfly.SchedulerEndpoint, cfg.Nydusd.Config.Backend.Config.Dragonfly.MaxRetries = mockSchedulerEndpoint, 4
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "nydusd.config.backend.config.dragonfly.max_retries must not be greater than 3")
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
			name:   "unsupported cgroup manager",
			mutate: func(cfg *Config) { cfg.Cgroup.Manager = "openrc" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `unsupported cgroup.manager "openrc", want systemd or cgroupfs`)
			},
		},
		{
			name:   "empty systemd cgroup parent",
			mutate: func(cfg *Config) { cfg.Cgroup.Parent = "" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "", want a systemd slice name ending in .slice`)
			},
		},
		{
			name:   "root systemd cgroup parent",
			mutate: func(cfg *Config) { cfg.Cgroup.Parent = "-.slice" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "-.slice", want a systemd slice name ending in .slice`)
			},
		},
		{
			name:   "systemd cgroup parent without suffix",
			mutate: func(cfg *Config) { cfg.Cgroup.Parent = "system-nydusd" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "system-nydusd", want a systemd slice name ending in .slice`)
			},
		},
		{
			name:   "systemd cgroup parent with slash",
			mutate: func(cfg *Config) { cfg.Cgroup.Parent = "system/nydusd.slice" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "system/nydusd.slice", want a systemd slice name ending in .slice`)
			},
		},
		{
			name:   "systemd cgroup parent with empty component",
			mutate: func(cfg *Config) { cfg.Cgroup.Parent = "system--nydusd.slice" },
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "system--nydusd.slice", want a systemd slice name ending in .slice`)
			},
		},
		{
			name: "valid cgroupfs parent",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Manager = CgroupManagerCgroupfs
				cfg.Cgroup.Parent = "/nydusd"
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "cgroupfs root parent rejected",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Manager = CgroupManagerCgroupfs
				cfg.Cgroup.Parent = "/"
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "/", want a clean absolute cgroup path other than /`)
			},
		},
		{
			name: "cgroupfs relative parent rejected",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Manager = CgroupManagerCgroupfs
				cfg.Cgroup.Parent = "nydusd"
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "nydusd", want a clean absolute cgroup path other than /`)
			},
		},
		{
			name: "cgroupfs uncleaned parent rejected",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Manager = CgroupManagerCgroupfs
				cfg.Cgroup.Parent = "/nydusd/"
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `invalid cgroup.parent "/nydusd/", want a clean absolute cgroup path other than /`)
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
				assert.Equal("/run/nydus-snapshotter/nydusd/"+id+"/notify", cfg.DaemonNotifySocketPath(id))
				assert.Len(cfg.DaemonNotifySocketPath(id), 101)
				assert.Equal("/run/nydus-snapshotter/nydusd/"+id, cfg.DaemonRuntimeDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/nydusd/"+id, cfg.DaemonRootDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/nydusd/"+id+"/log", cfg.DaemonLogDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/preheat", cfg.PreheatRootsDir())
				assert.Equal("/var/lib/nydus-snapshotter/preheat/"+id, cfg.PreheatRootDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/preheat/"+id+"/log", cfg.PreheatLogDir(id))
				assert.Equal("/var/lib/nydus-snapshotter/cache", cfg.CacheDir())
			},
		},
		{
			name: "cgroupfs requires a cgroupfs parent in yaml",
			expect: func(t *testing.T, cfg *Config) {
				assert := assert.New(t)
				assert.EqualError(cfg.Parse([]byte("cgroup:\n  manager: cgroupfs\n")), `invalid cgroup.parent "system-nydusd.slice", want a clean absolute cgroup path other than /`)
				assert.NoError(cfg.Parse([]byte("cgroup:\n  manager: cgroupfs\n  parent: /nydusd\n")))
				assert.Equal(CgroupManagerCgroupfs, cfg.Cgroup.Manager)
				assert.Equal("/nydusd", cfg.Cgroup.Parent)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, New())
		})
	}
}

func TestConfig_NeedsRestart(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(cfg *Config)
		expect func(t *testing.T, needsRestart bool)
	}{
		{
			name:   "identical config",
			mutate: func(cfg *Config) {},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.False(needsRestart)
			},
		},
		{
			name: "hot-reloaded cgroup and nydusd config",
			mutate: func(cfg *Config) {
				cfg.Cgroup.MemoryMax = 4 * units.GiB
				cfg.Nydusd.Config.Prefetch.Scope = "ondemand"
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.False(needsRestart)
			},
		},
		{
			name: "installer section ignored by snapshotter",
			mutate: func(cfg *Config) {
				cfg.Installer.SyncInterval = 2 * time.Minute
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.False(needsRestart)
			},
		},
		{
			name: "watch interval requires restart",
			mutate: func(cfg *Config) {
				cfg.WatchInterval = 5 * time.Second
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
		{
			name: "log level requires restart",
			mutate: func(cfg *Config) {
				cfg.Log.Level = "debug"
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
		{
			name: "cgroup parent requires restart",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Parent = "system-other.slice"
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
		{
			name: "cgroup manager requires restart",
			mutate: func(cfg *Config) {
				cfg.Cgroup.Manager = CgroupManagerCgroupfs
				cfg.Cgroup.Parent = "/nydusd"
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
		{
			name: "watchdog timeout requires restart",
			mutate: func(cfg *Config) {
				cfg.Nydusd.WatchdogTimeout = 5 * time.Minute
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
		{
			name: "storage dir requires restart",
			mutate: func(cfg *Config) {
				cfg.Nydusd.Config.Storage.Dir = "/data/cache"
			},
			expect: func(t *testing.T, needsRestart bool) {
				assert := assert.New(t)
				assert.True(needsRestart)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			current := New()
			next := New()
			tc.mutate(next)
			tc.expect(t, current.NeedsRestart(next))
		})
	}
}

func TestConfig_Watch(t *testing.T) {
	tests := []struct {
		name   string
		update string
		err    error
		expect func(t *testing.T, reloaded []*Config, warnings int)
	}{
		{
			name:   "reload a changed config",
			update: "cgroup:\n  memory_max: \"4GiB\"\n",
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Len(reloaded, 1)
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
				assert.Zero(warnings)
			},
		},
		{
			name:   "pass a config that fails to apply once",
			update: "cgroup:\n  memory_max: \"4GiB\"\n",
			err:    errors.New("foo"),
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Len(reloaded, 1)
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
				assert.Zero(warnings)
			},
		},
		{
			name:   "keep the running config on an invalid change and warn once",
			update: "cgroup:\n  memory_max: \"lots\"\n",
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Empty(reloaded)
				assert.Equal(1, warnings)
			},
		},
		{
			name:   "leave a change that needs a restart to the restart and warn once",
			update: "log:\n  level: debug\n",
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Empty(reloaded)
				assert.Equal(1, warnings)
			},
		},
		{
			name:   "ignore a rewrite of the running config",
			update: "log:\n  level: info\n",
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Empty(reloaded)
				assert.Zero(warnings)
			},
		},
		{
			name: "keep the running config while the file is missing",
			expect: func(t *testing.T, reloaded []*Config, warnings int) {
				assert := assert.New(t)
				assert.Empty(reloaded)
				assert.GreaterOrEqual(warnings, 1)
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
				logger, hook := test.NewNullLogger()
				ctx, cancel := context.WithCancel(log.WithLogger(t.Context(), logrus.NewEntry(logger)))
				var reloaded []*Config
				go cfg.Watch(ctx, func(_ context.Context, cfg *Config) error {
					reloaded = append(reloaded, cfg)
					return tc.err
				})

				time.Sleep(30 * time.Second)
				synctest.Wait()
				cancel()
				synctest.Wait()

				var warnings int
				for _, entry := range hook.AllEntries() {
					if entry.Level == logrus.WarnLevel {
						warnings++
					}
				}

				tc.expect(t, reloaded, warnings)
			})
		})
	}

	t.Run("ignore transient empty file and load once rewritten", func(t *testing.T) {
		assert := assert.New(t)
		path := filepath.Join(t.TempDir(), "config.yaml")
		assert.NoError(os.WriteFile(path, []byte("cgroup:\n  memory_max: \"2GiB\"\n"), 0o644))
		cfg := New()
		assert.NoError(cfg.Load(path))
		assert.NoError(os.WriteFile(path, nil, 0o644))

		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var reloaded []*Config
			go cfg.Watch(ctx, func(_ context.Context, cfg *Config) error {
				reloaded = append(reloaded, cfg)
				return nil
			})

			time.Sleep(15 * time.Second)
			synctest.Wait()
			assert.Empty(reloaded)

			assert.NoError(os.WriteFile(path, []byte("cgroup:\n  memory_max: \"4GiB\"\n"), 0o644))
			time.Sleep(15 * time.Second)
			synctest.Wait()
			cancel()
			synctest.Wait()

			if assert.Len(reloaded, 1) {
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
			}
		})
	})

	t.Run("poll on configured watch_interval", func(t *testing.T) {
		assert := assert.New(t)
		path := filepath.Join(t.TempDir(), "config.yaml")
		assert.NoError(os.WriteFile(path, []byte("watch_interval: 3s\ncgroup:\n  memory_max: \"2GiB\"\n"), 0o644))
		cfg := New()
		assert.NoError(cfg.Load(path))
		assert.NoError(os.WriteFile(path, []byte("watch_interval: 3s\ncgroup:\n  memory_max: \"4GiB\"\n"), 0o644))

		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var reloaded []*Config
			go cfg.Watch(ctx, func(_ context.Context, cfg *Config) error {
				reloaded = append(reloaded, cfg)
				return nil
			})

			time.Sleep(4 * time.Second)
			synctest.Wait()
			cancel()
			synctest.Wait()

			if assert.Len(reloaded, 1) {
				assert.Equal(4*units.GiB, reloaded[0].Cgroup.MemoryMax)
			}
		})
	})
}

func TestValidateEROFSMountOptions(t *testing.T) {
	for _, valid := range []string{
		"",
		"inode_share,domain_id=tenant-a",
		"directio",
		"nodirectio",
		"inode_share,domain_id=node-1,directio",
	} {
		if err := validateEROFSMountOptions(valid); err != nil {
			t.Fatalf("expected %q to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"device=/tmp/x",
		"source=/tmp/x",
		"dax",
		"superblock_share",
		"fsoffset=1",
		"ro",
		"rw",
		"remount",
		"inode_share",
		"domain_id=",
		"domain_id=a,domain_id=b",
		"inode_share,inode_share,domain_id=a",
		"directio,nodirectio",
		"inode_share, domain_id=a",
	} {
		if err := validateEROFSMountOptions(invalid); err == nil {
			t.Fatalf("expected %q to be rejected", invalid)
		}
	}
}
