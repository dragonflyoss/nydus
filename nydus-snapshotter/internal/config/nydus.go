/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	"github.com/containerd/continuity"
	"gopkg.in/yaml.v3"
)

// NydusConfig is the YAML config passed to a nydus daemon or preheat
// process. It mirrors nydus-config key for key; the shared fields come from
// the snapshotter config and the per-image fields from the image reference,
// certs.d and credentials.
type NydusConfig struct {
	// RuntimeDir is the runtime directory the daemons share.
	RuntimeDir string `yaml:"runtime_dir"`

	// Backend mirrors nydus-config's backend section.
	Backend NydusBackendConfig `yaml:"backend"`

	// Storage mirrors nydus-config's storage section.
	Storage NydusStorageConfig `yaml:"storage"`

	// Prefetch mirrors nydus-config's prefetch section.
	Prefetch NydusPrefetchConfig `yaml:"prefetch"`
}

// NydusStorageConfig mirrors nydus-config's storage section.
type NydusStorageConfig struct {
	// Dir is the blob cache directory the daemons share, empty for
	// <root_dir>/cache.
	Dir string `yaml:"dir"`

	// SkipVerifyChecksums skips the crc32c check of decoded chunk groups.
	SkipVerifyChecksums bool `yaml:"skip_verify_checksums"`

	// FetchSize is the compressed bytes one on-demand read covers, 0 for the
	// missed chunk group alone.
	FetchSize uint64 `yaml:"fetch_size"`
}

// NydusPrefetchConfig mirrors nydus-config's prefetch section.
type NydusPrefetchConfig struct {
	// ConcurrentBlobCount is the number of blobs prefetched at once.
	ConcurrentBlobCount int `yaml:"concurrent_blob_count"`

	// RequestTimeout is the timeout of prefetching one whole blob.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// RetryInterval is the wait before a failed prefetch read is sent once
	// more, drawn between it and twice it.
	RetryInterval time.Duration `yaml:"retry_interval"`

	// Scope is the default prefetch scope, overridden per image by the
	// nydus-prefetch label.
	Scope string `yaml:"scope"`
}

// NydusBackendConfig mirrors nydus-config's backend section, whose type is
// always registry.
type NydusBackendConfig struct {
	// Type is the backend type, always "registry".
	Type string `yaml:"type,omitempty"`

	// Config is the registry backend config.
	Config NydusRegistryConfig `yaml:"config"`
}

// NydusRegistryConfig mirrors nydus-config's backend.config section.
type NydusRegistryConfig struct {
	// Addr is the registry origin with scheme.
	Addr string `yaml:"addr,omitempty"`

	// Repository is the image repository.
	Repository string `yaml:"repository,omitempty"`

	// Auth is the base64 username:password credential.
	Auth string `yaml:"auth,omitempty"`

	// RegistryToken is the bearer token credential.
	RegistryToken string `yaml:"registry_token,omitempty"`

	// HTTP is the HTTP client config for origin requests.
	HTTP NydusHTTPConfig `yaml:"http"`

	// Dragonfly is the Dragonfly P2P config, omitted when disabled.
	Dragonfly NydusDragonflyConfig `yaml:"dragonfly,omitempty"`

	// Fallback is the origin fallback config.
	Fallback NydusFallbackConfig `yaml:"fallback"`
}

// NydusHTTPConfig is the HTTP client config of a daemon's requests to the
// origin registry, which mirrors nydus-config's backend.config.http.
type NydusHTTPConfig struct {
	// RequestTimeout is the timeout of a request, its body included.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// RequestReadTimeout is the longest wait for the connection, the
	// response and each part of its body.
	RequestReadTimeout time.Duration `yaml:"request_read_timeout"`

	// MaxRetries is the retry count of a request; 0 is rendered, so it never
	// falls back to nydus's default.
	MaxRetries int `yaml:"max_retries"`

	// Proxy is the HTTP forward proxy of the requests, omitted when unset.
	Proxy NydusProxyConfig `yaml:"proxy,omitempty"`

	// TLS is the TLS config, omitted when default verification applies.
	TLS *NydusTLSConfig `yaml:"tls,omitempty"`
}

// NydusProxyConfig mirrors nydus-config's backend.config.http.proxy.
type NydusProxyConfig struct {
	// Addr is the proxy address with its scheme, empty to connect to the
	// origin.
	Addr string `yaml:"addr"`
}

// NydusTLSConfig mirrors nydus-config's backend.config.http.tls.
type NydusTLSConfig struct {
	// SkipVerify disables TLS certificate verification.
	SkipVerify bool `yaml:"skip_verify"`

	// CACerts are CA certificate or bundle file paths.
	CACerts []string `yaml:"ca_certs,omitempty"`
}

// NydusDragonflyConfig is the Dragonfly config of a daemon, which mirrors
// nydus-config's backend.config.dragonfly.
type NydusDragonflyConfig struct {
	// SchedulerEndpoint is the Dragonfly scheduler address, empty to disable.
	SchedulerEndpoint string `yaml:"scheduler_endpoint"`

	// RequestTimeout is the timeout of each attempt of a request through
	// seed peers, its body included.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// RequestReadTimeout is the longest an on-demand read waits for a seed
	// peer before it goes to the origin.
	RequestReadTimeout time.Duration `yaml:"request_read_timeout"`

	// MaxRetries is the retry count of an on-demand read; 0 is rendered, so
	// it never falls back to nydus's default.
	MaxRetries int `yaml:"max_retries"`
}

// NydusFallbackConfig is the origin fallback config of a daemon: the client
// an on-demand read falls back to when Dragonfly or the proxy cannot serve
// it. It mirrors nydus-config's backend.config.fallback.
type NydusFallbackConfig struct {
	// RequestTimeout is the timeout of a request, its body included.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// RequestReadTimeout is the longest wait for the connection, the
	// response and each part of its body.
	RequestReadTimeout time.Duration `yaml:"request_read_timeout"`

	// MaxRetries is the retry count of a request; 0 is rendered, so it never
	// falls back to nydus's default.
	MaxRetries int `yaml:"max_retries"`

	// RateLimit is the rate of the origin requests in requests per second.
	RateLimit int `yaml:"rate_limit"`
}

// NewNydusConfig returns a nydus config seeded from the shared snapshotter
// config. Callers set per-process fields such as registry endpoint,
// credentials, TLS or prefetch scope before calling Save.
func NewNydusConfig(cfg *Config) *NydusConfig {
	nydus := cfg.Nydusd.Config
	nydus.Backend.Type = "registry"
	nydus.Backend.Config.Addr = ""
	nydus.Backend.Config.Repository = ""
	nydus.Backend.Config.Auth = ""
	nydus.Backend.Config.RegistryToken = ""
	nydus.Backend.Config.HTTP.TLS = nil
	if nydus.Backend.Config.Dragonfly.SchedulerEndpoint == "" {
		nydus.Backend.Config.Dragonfly = NydusDragonflyConfig{}
	}

	nydus.Storage.Dir = cfg.CacheDir()
	return &nydus
}

// Validate validates the shared nydus config.
func (c *NydusConfig) Validate() error {
	if !filepath.IsAbs(c.RuntimeDir) {
		return fmt.Errorf("nydusd.config.runtime_dir must be an absolute path, got %q", c.RuntimeDir)
	}

	if c.Backend.Config.HTTP.RequestTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.http.request_timeout must be positive")
	}

	if c.Backend.Config.HTTP.RequestReadTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.http.request_read_timeout must be positive")
	}

	if c.Backend.Config.HTTP.MaxRetries < 0 {
		return errors.New("nydusd.config.backend.config.http.max_retries must not be negative")
	}

	// The address may carry the proxy's credentials, so it is never echoed.
	if c.Backend.Config.HTTP.Proxy.Addr != "" {
		parsedURL, err := url.Parse(c.Backend.Config.HTTP.Proxy.Addr)
		if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
			return errors.New("nydusd.config.backend.config.http.proxy.addr must be a URL with a scheme and a host")
		}
	}

	// Dragonfly counts only with a scheduler endpoint.
	if c.Backend.Config.Dragonfly.SchedulerEndpoint != "" {
		if c.Backend.Config.Dragonfly.RequestTimeout <= 0 {
			return errors.New("nydusd.config.backend.config.dragonfly.request_timeout must be positive")
		}

		if c.Backend.Config.Dragonfly.RequestReadTimeout <= 0 {
			return errors.New("nydusd.config.backend.config.dragonfly.request_read_timeout must be positive")
		}

		if c.Backend.Config.Dragonfly.MaxRetries < 0 {
			return errors.New("nydusd.config.backend.config.dragonfly.max_retries must not be negative")
		}
	}

	if c.Backend.Config.Fallback.RequestTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.fallback.request_timeout must be positive")
	}

	if c.Backend.Config.Fallback.RequestReadTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.fallback.request_read_timeout must be positive")
	}

	if c.Backend.Config.Fallback.MaxRetries < 0 {
		return errors.New("nydusd.config.backend.config.fallback.max_retries must not be negative")
	}

	if c.Backend.Config.Fallback.RateLimit < 1 {
		return errors.New("nydusd.config.backend.config.fallback.rate_limit must be at least 1")
	}

	if c.Storage.Dir != "" && !filepath.IsAbs(c.Storage.Dir) {
		return fmt.Errorf("nydusd.config.storage.dir must be an absolute path, got %q", c.Storage.Dir)
	}

	if c.Prefetch.ConcurrentBlobCount < 1 {
		return errors.New("nydusd.config.prefetch.concurrent_blob_count must be at least 1")
	}

	if c.Prefetch.RequestTimeout <= 0 {
		return errors.New("nydusd.config.prefetch.request_timeout must be positive")
	}

	if c.Prefetch.RetryInterval < 0 {
		return errors.New("nydusd.config.prefetch.retry_interval must not be negative")
	}

	switch c.Prefetch.Scope {
	case "none", "ondemand", "all", "auto":
	default:
		return fmt.Errorf("invalid nydusd.config.prefetch.scope %q, want one of none, ondemand, all, auto", c.Prefetch.Scope)
	}

	return nil
}

// Save encodes the config as YAML and writes it atomically to path, on tmpfs
// because the config may hold credentials.
func (c *NydusConfig) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode nydus config: %w", err)
	}

	return continuity.AtomicWriteFile(path, data, 0o600)
}
