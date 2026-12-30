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
	"os"
	"path/filepath"
	"slices"
	"strings"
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

	// CacheDirectIO reads and writes the cache data file with O_DIRECT, so the
	// raw cache bytes stay out of the page cache. The daemons fall back to
	// buffered I/O on filesystems without O_DIRECT support.
	CacheDirectIO bool `yaml:"cache_direct_io"`
}

// NydusPrefetchConfig mirrors nydus-config's prefetch section.
type NydusPrefetchConfig struct {
	// ConcurrentBlobCount is the number of blobs prefetched at once.
	ConcurrentBlobCount int `yaml:"concurrent_blob_count"`

	// ConcurrentRequestCount is the number of concurrent backend read requests
	// per blob during prefetch.
	ConcurrentRequestCount int `yaml:"concurrent_request_count"`

	// RequestTimeout is the timeout of prefetching one whole blob.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// RetryInterval is the wait before a failed prefetch read is sent once
	// more, drawn between it and twice it.
	RetryInterval time.Duration `yaml:"retry_interval"`

	// Delay is the delay of the prefetch after the mount, 0 for no delay; 0 is
	// rendered, so it never falls back to nydus's default.
	Delay time.Duration `yaml:"delay"`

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
	MaxRetries uint32 `yaml:"max_retries"`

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
	MaxRetries uint32 `yaml:"max_retries"`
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
	MaxRetries uint32 `yaml:"max_retries"`

	// RateLimit is the rate of the origin requests in requests per second.
	RateLimit int `yaml:"rate_limit"`
}

// NydusConfigOption configures a NydusConfig.
type NydusConfigOption func(n *NydusConfig)

// WithAuth sets the base64 username:password of the registry.
func WithAuth(auth string) NydusConfigOption {
	return func(n *NydusConfig) {
		n.Backend.Config.Auth = auth
	}
}

// WithRegistryToken sets the bearer token of the registry.
func WithRegistryToken(token string) NydusConfigOption {
	return func(n *NydusConfig) {
		n.Backend.Config.RegistryToken = token
	}
}

// WithPrefetchScope overrides the configured prefetch scope.
func WithPrefetchScope(scope string) NydusConfigOption {
	return func(n *NydusConfig) {
		n.Prefetch.Scope = scope
	}
}

// NewNydusConfig returns the nydus config of an image repository at a
// registry address, with the TLS settings of that address and options applied,
// seeded from the shared snapshotter config.
func (c *Config) NewNydusConfig(addr, repository string, skipVerify bool, caCerts []string, options ...NydusConfigOption) *NydusConfig {
	nydus := c.Nydusd.Config
	nydus.Backend.Type = "registry"
	nydus.Backend.Config.Addr = addr
	nydus.Backend.Config.Repository = repository
	if skipVerify || len(caCerts) > 0 {
		nydus.Backend.Config.HTTP.TLS = &NydusTLSConfig{
			SkipVerify: skipVerify,
			CACerts:    caCerts,
		}
	}

	if nydus.Backend.Config.Dragonfly.SchedulerEndpoint == "" {
		nydus.Backend.Config.Dragonfly = NydusDragonflyConfig{}
	}

	nydus.Storage.Dir = c.CacheDir()

	for _, option := range options {
		option(&nydus)
	}

	return &nydus
}

// validate validates nydusd.config of config.yaml, the template every daemon
// and preheat config is rendered from. The backend type and the image's
// origin, repository, credentials and TLS are filled in per image, so the
// template leaves them empty. A rendered config is never validated.
//
//	config.yaml nydusd.config ─▶ Parse ─▶ Validate ─▶ validate   (start and reload)
//	        │
//	        ▼ NewNydusConfig: copy the template, backend.type = registry, and fill
//	        ▼ in addr, repository, http.tls and the options of the daemon or preheat:
//	                           ghcr.io/team/a         registry.local/b/c
//	            addr           https://ghcr.io        https://mirror.local, its certs.d server
//	            repository     team/a                 b/c
//	            auth           keychain for ghcr.io   keychain for mirror.local
//	            registry_token fetched at image pull, or set by a preheat
//	            http.tls       unset                  ca of certs.d/registry.local/hosts.toml
//	        │
//	        ├─▶ <runtime_dir>/nydusd/<chainID>/config.yaml    read by nydusd, not validated
//	        └─▶ <runtime_dir>/preheat/<chainID>/config.yaml   read by the preheat, not validated
//
// A value the template set is lost (addr, repository) or reaches every image
// (registry_token, http.tls, and auth on a preheat with a bearer token).
func (n *NydusConfig) validate() error {
	if !filepath.IsAbs(n.RuntimeDir) {
		return fmt.Errorf("nydusd.config.runtime_dir must be an absolute path, got %q", n.RuntimeDir)
	}

	// Reject the keys filled in per image.
	if n.Backend.Type != "" {
		return errors.New("nydusd.config.backend.type must be empty, it is always registry")
	}

	if n.Backend.Config.Addr != "" {
		return errors.New("nydusd.config.backend.config.addr must be empty, it is set per image")
	}

	if n.Backend.Config.Repository != "" {
		return errors.New("nydusd.config.backend.config.repository must be empty, it is set per image")
	}

	if n.Backend.Config.Auth != "" {
		return errors.New("nydusd.config.backend.config.auth must be empty, it is set per image")
	}

	if n.Backend.Config.RegistryToken != "" {
		return errors.New("nydusd.config.backend.config.registry_token must be empty, it is set per image")
	}

	if n.Backend.Config.HTTP.TLS != nil {
		return errors.New("nydusd.config.backend.config.http.tls must be empty, it is set per image from registry.config_path")
	}

	if n.Backend.Config.HTTP.RequestTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.http.request_timeout must be positive")
	}

	if n.Backend.Config.HTTP.RequestReadTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.http.request_read_timeout must be positive")
	}

	// The address may carry the proxy's credentials, so it is never echoed.
	if n.Backend.Config.HTTP.Proxy.Addr != "" {
		parsedURL, err := url.Parse(n.Backend.Config.HTTP.Proxy.Addr)
		if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
			return errors.New("nydusd.config.backend.config.http.proxy.addr must be a URL with a scheme and a host")
		}
	}

	// Dragonfly counts only with a scheduler endpoint.
	if n.Backend.Config.Dragonfly.SchedulerEndpoint != "" {
		parsedURL, err := url.Parse(n.Backend.Config.Dragonfly.SchedulerEndpoint)
		if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
			return fmt.Errorf("nydusd.config.backend.config.dragonfly.scheduler_endpoint must be a URL with a scheme and a host, got %q", n.Backend.Config.Dragonfly.SchedulerEndpoint)
		}

		if n.Backend.Config.Dragonfly.RequestTimeout <= 0 {
			return errors.New("nydusd.config.backend.config.dragonfly.request_timeout must be positive")
		}

		if n.Backend.Config.Dragonfly.RequestReadTimeout <= 0 {
			return errors.New("nydusd.config.backend.config.dragonfly.request_read_timeout must be positive")
		}

		if n.Backend.Config.Dragonfly.MaxRetries > 3 {
			return errors.New("nydusd.config.backend.config.dragonfly.max_retries must not be greater than 3")
		}
	}

	if n.Backend.Config.Fallback.RequestTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.fallback.request_timeout must be positive")
	}

	if n.Backend.Config.Fallback.RequestReadTimeout <= 0 {
		return errors.New("nydusd.config.backend.config.fallback.request_read_timeout must be positive")
	}

	if n.Backend.Config.Fallback.RateLimit < 1 {
		return errors.New("nydusd.config.backend.config.fallback.rate_limit must be at least 1")
	}

	if n.Storage.Dir != "" && !filepath.IsAbs(n.Storage.Dir) {
		return fmt.Errorf("nydusd.config.storage.dir must be an absolute path, got %q", n.Storage.Dir)
	}

	if n.Prefetch.ConcurrentBlobCount < 1 {
		return errors.New("nydusd.config.prefetch.concurrent_blob_count must be at least 1")
	}

	if n.Prefetch.ConcurrentRequestCount < 1 {
		return errors.New("nydusd.config.prefetch.concurrent_request_count must be at least 1")
	}

	if n.Prefetch.RequestTimeout <= 0 {
		return errors.New("nydusd.config.prefetch.request_timeout must be positive")
	}

	if n.Prefetch.RetryInterval < 0 {
		return errors.New("nydusd.config.prefetch.retry_interval must not be negative")
	}

	if n.Prefetch.Delay < 0 {
		return errors.New("nydusd.config.prefetch.delay must not be negative")
	}

	if !slices.Contains(NydusdPrefetchScopes, n.Prefetch.Scope) {
		return fmt.Errorf("invalid nydusd.config.prefetch.scope %q, want one of %s", n.Prefetch.Scope, strings.Join(NydusdPrefetchScopes, ", "))
	}

	return nil
}

// Save encodes the config as YAML and writes it atomically to path with mode
// 0600, on tmpfs because the config may hold credentials.
func (n *NydusConfig) Save(path string) error {
	data, err := yaml.Marshal(n)
	if err != nil {
		return fmt.Errorf("encode nydus config: %w", err)
	}

	return continuity.AtomicWriteFile(path, data, 0o600)
}

// Load reads a rendered daemon config written by Save into n. A file that does
// not load leaves n as it was.
func (n *NydusConfig) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read nydus config: %w", err)
	}

	var cfg NydusConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("decode nydus config %s: %w", path, err)
	}

	*n = cfg
	return nil
}
