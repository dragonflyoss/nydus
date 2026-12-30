/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
)

var (
	mockRegistryAddr = "https://registry.example.com"

	mockRegistryRepository = "team/app"
)

func TestNydusConfig_Save(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, dir string) *NydusConfig
		expect  func(t *testing.T, dir string, written map[string]any, err error)
	}{
		{
			name: "write every section",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				cfg.RootDir = "/var/lib/nydus-snapshotter"
				cfg.Nydusd.Config = NydusConfig{
					RuntimeDir: "/run/nydus",
					Backend: NydusBackendConfig{
						Config: NydusRegistryConfig{
							HTTP: NydusHTTPConfig{
								RequestTimeout:     2 * time.Minute,
								RequestReadTimeout: 10 * time.Second,
								MaxRetries:         5,
								Proxy:              NydusProxyConfig{Addr: "http://127.0.0.1:65001"},
							},
							Dragonfly: NydusDragonflyConfig{
								SchedulerEndpoint:  "http://scheduler:8002",
								RequestTimeout:     time.Minute,
								RequestReadTimeout: 5 * time.Second,
								MaxRetries:         1,
							},
							Fallback: NydusFallbackConfig{
								RequestTimeout:     45 * time.Second,
								RequestReadTimeout: 4 * time.Second,
								RateLimit:          2,
							},
						},
					},
					Storage: NydusStorageConfig{
						Dir:                 "/var/lib/nydus-snapshotter/cache",
						SkipVerifyChecksums: true,
						FetchSize:           4 << 20,
					},
					Prefetch: NydusPrefetchConfig{
						ConcurrentBlobCount:    4,
						ConcurrentRequestCount: 6,
						RequestTimeout:         2 * time.Hour,
						RetryInterval:          3 * time.Hour,
						Delay:                  20 * time.Second,
						Scope:                  "auto",
					},
				}

				return cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, true, []string{"/etc/nydus-snapshotter/certs.d/registry.example.com/ca.crt"}, WithAuth("dXNlcjpwYXNz"), WithPrefetchScope("none"))
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]any{
					"runtime_dir": "/run/nydus",
					"backend": map[string]any{
						"type": "registry",
						"config": map[string]any{
							"addr":       mockRegistryAddr,
							"repository": mockRegistryRepository,
							"auth":       "dXNlcjpwYXNz",
							"http": map[string]any{
								"request_timeout":      "2m0s",
								"request_read_timeout": "10s",
								"max_retries":          5,
								"proxy":                map[string]any{"addr": "http://127.0.0.1:65001"},
								"tls": map[string]any{
									"skip_verify": true,
									"ca_certs":    []any{"/etc/nydus-snapshotter/certs.d/registry.example.com/ca.crt"},
								},
							},
							"dragonfly": map[string]any{
								"scheduler_endpoint":   "http://scheduler:8002",
								"request_timeout":      "1m0s",
								"request_read_timeout": "5s",
								"max_retries":          1,
							},
							"fallback": map[string]any{
								"request_timeout":      "45s",
								"request_read_timeout": "4s",
								"max_retries":          0,
								"rate_limit":           2,
							},
						},
					},
					"storage": map[string]any{
						"dir":                   "/var/lib/nydus-snapshotter/cache",
						"skip_verify_checksums": true,
						"fetch_size":            4 << 20,
						"cache_direct_io":       false,
					},
					"prefetch": map[string]any{
						"concurrent_blob_count":    4,
						"concurrent_request_count": 6,
						"request_timeout":          "2h0m0s",
						"retry_interval":           "3h0m0s",
						"delay":                    "20s",
						"scope":                    "none",
					},
				}, written)
			},
		},
		{
			name: "omit unset credential, proxy, tls and dragonfly",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				nydusConfig := cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, false, nil)
				return nydusConfig
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				reg := written["backend"].(map[string]any)["config"].(map[string]any)
				assert.NotContains(reg, "auth")
				assert.NotContains(reg, "registry_token")
				assert.NotContains(reg, "dragonfly")
				assert.NotContains(reg["http"], "proxy")
				assert.NotContains(reg["http"], "tls")
			},
		},
		{
			name: "write bearer token without basic credential",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				return cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, false, nil, WithRegistryToken("token"))
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				reg := written["backend"].(map[string]any)["config"].(map[string]any)
				assert.Equal("token", reg["registry_token"])
				assert.NotContains(reg, "auth")
			},
		},
		{
			name: "write zero dragonfly retries",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				cfg.Nydusd.Config.Backend.Config.Dragonfly = NydusDragonflyConfig{
					SchedulerEndpoint:  "http://scheduler:8002",
					RequestTimeout:     time.Minute,
					RequestReadTimeout: 5 * time.Second,
				}
				nydusConfig := cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, false, nil)
				return nydusConfig
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				dragonfly := written["backend"].(map[string]any)["config"].(map[string]any)["dragonfly"].(map[string]any)
				assert.Equal(0, dragonfly["max_retries"])
			},
		},
		{
			name: "write zero prefetch delay",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				cfg.Nydusd.Config.Prefetch.Delay = 0
				return cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, false, nil)
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("0s", written["prefetch"].(map[string]any)["delay"])
			},
		},
		{
			name: "missing runtime dir",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				assert.NoError(t, os.Remove(dir))
				return New().NewNydusConfig(mockRegistryAddr, mockRegistryRepository, false, nil)
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			nydusConfig := tc.prepare(t, dir)
			configPath := filepath.Join(dir, "config.yaml")
			err := nydusConfig.Save(configPath)

			written := map[string]any{}
			if err == nil {
				data, readErr := os.ReadFile(configPath)
				assert.NoError(t, readErr)
				assert.NoError(t, yaml.Unmarshal(data, &written))
			}

			tc.expect(t, dir, written, err)
		})
	}
}

func TestNydusConfig_Load(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, dir string) (string, *NydusConfig)
		expect func(t *testing.T, path string, want, got *NydusConfig, err error)
	}{
		{
			name: "round trip saved config with 0600 mode",
			setup: func(t *testing.T, dir string) (string, *NydusConfig) {
				cfg := New()
				nydusConfig := cfg.NewNydusConfig(mockRegistryAddr, mockRegistryRepository, true, []string{"/etc/ssl/ca.crt"}, WithAuth("YWRtaW46c2VjcmV0"))
				path := filepath.Join(dir, "config.yaml")
				if !assert.NoError(t, nydusConfig.Save(path)) {
					t.FailNow()
				}

				return path, nydusConfig
			},
			expect: func(t *testing.T, path string, want, got *NydusConfig, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(want, got)

				info, statErr := os.Stat(path)
				if assert.NoError(statErr) {
					assert.Equal(os.FileMode(0o600), info.Mode().Perm())
				}
			},
		},
		{
			name: "missing file",
			setup: func(t *testing.T, dir string) (string, *NydusConfig) {
				return filepath.Join(dir, "missing.yaml"), &NydusConfig{}
			},
			expect: func(t *testing.T, path string, want, got *NydusConfig, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Equal(want, got)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path, want := tc.setup(t, t.TempDir())
			got := &NydusConfig{}
			err := got.Load(path)
			tc.expect(t, path, want, got, err)
		})
	}
}
