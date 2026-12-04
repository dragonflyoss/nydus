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
						ConcurrentBlobCount: 4,
						RequestTimeout:      2 * time.Hour,
						RetryInterval:       3 * time.Hour,
						Scope:               "auto",
					},
				}

				nydusConfig := NewNydusConfig(cfg)
				nydusConfig.Backend.Config.Addr = "https://registry.example.com"
				nydusConfig.Backend.Config.Repository = "team/app"
				nydusConfig.Backend.Config.Auth = "dXNlcjpwYXNz"
				nydusConfig.Backend.Config.HTTP.TLS = &NydusTLSConfig{
					SkipVerify: true,
					CACerts:    []string{"/etc/nydus-snapshotter/certs.d/registry.example.com/ca.crt"},
				}
				nydusConfig.Prefetch.Scope = "none"
				return nydusConfig
			},
			expect: func(t *testing.T, dir string, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]any{
					"runtime_dir": "/run/nydus",
					"backend": map[string]any{
						"type": "registry",
						"config": map[string]any{
							"addr":       "https://registry.example.com",
							"repository": "team/app",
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
					},
					"prefetch": map[string]any{
						"concurrent_blob_count": 4,
						"request_timeout":       "2h0m0s",
						"retry_interval":        "3h0m0s",
						"scope":                 "none",
					},
				}, written)
			},
		},
		{
			name: "omit unset credential, proxy, tls and dragonfly",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				cfg := New()
				nydusConfig := NewNydusConfig(cfg)
				nydusConfig.Backend.Config.Addr = "https://registry.example.com"
				nydusConfig.Backend.Config.Repository = "team/app"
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
				nydusConfig := NewNydusConfig(cfg)
				nydusConfig.Backend.Config.Addr = "https://registry.example.com"
				nydusConfig.Backend.Config.Repository = "team/app"
				nydusConfig.Backend.Config.RegistryToken = "token"
				return nydusConfig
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
				nydusConfig := NewNydusConfig(cfg)
				nydusConfig.Backend.Config.Addr = "https://registry.example.com"
				nydusConfig.Backend.Config.Repository = "team/app"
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
			name: "missing runtime dir",
			prepare: func(t *testing.T, dir string) *NydusConfig {
				assert.NoError(t, os.Remove(dir))
				return NewNydusConfig(New())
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
