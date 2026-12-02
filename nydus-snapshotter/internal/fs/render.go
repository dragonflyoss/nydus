/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/containerd/continuity"
	"gopkg.in/yaml.v3"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

// nydusConfig is the rendered YAML config passed to a nydus daemon or preheat.
type nydusConfig struct {
	RuntimeDir string                      `yaml:"runtime_dir"`
	Backend    nydusBackendConfig          `yaml:"backend"`
	Storage    config.NydusdStorageConfig  `yaml:"storage"`
	Prefetch   config.NydusdPrefetchConfig `yaml:"prefetch"`
}

// nydusBackendConfig is the backend section of a rendered nydus config.
type nydusBackendConfig struct {
	Type   string              `yaml:"type"`
	Config nydusRegistryConfig `yaml:"config"`
}

// nydusRegistryConfig is the backend.config section of a rendered nydus config.
type nydusRegistryConfig struct {
	Addr          string                        `yaml:"addr"`
	Repository    string                        `yaml:"repository"`
	Auth          string                        `yaml:"auth,omitempty"`
	RegistryToken string                        `yaml:"registry_token,omitempty"`
	HTTP          nydusHTTPConfig               `yaml:"http"`
	Dragonfly     *config.NydusdDragonflyConfig `yaml:"dragonfly,omitempty"`
	Fallback      config.NydusdFallbackConfig   `yaml:"fallback"`
}

// nydusHTTPConfig is the backend.config.http section of a rendered nydus config.
type nydusHTTPConfig struct {
	RequestTimeout     time.Duration             `yaml:"request_timeout"`
	RequestReadTimeout time.Duration             `yaml:"request_read_timeout"`
	MaxRetries         int                       `yaml:"max_retries"`
	Proxy              *config.NydusdProxyConfig `yaml:"proxy,omitempty"`
	TLS                *nydusTLSConfig           `yaml:"tls,omitempty"`
}

// nydusTLSConfig is the backend.config.http.tls section of a rendered nydus config.
type nydusTLSConfig struct {
	SkipVerify bool   `yaml:"skip_verify"`
	CACert     string `yaml:"ca_cert,omitempty"`
}

// renderOptions are the values of a nydus config, a daemon's or a preheat's.
type renderOptions struct {
	// nydusd holds what all daemons share: runtime_dir and the backend,
	// storage and prefetch sections.
	nydusd config.NydusdDaemonConfig

	// cacheDir is the shared blob cache, storage.dir.
	cacheDir string

	// addr is the registry origin, backend.config.addr.
	addr string

	// repository is the image repository, backend.config.repository.
	repository string

	// auth is the base64 username:password, backend.config.auth.
	auth string

	// registryToken is the bearer token, backend.config.registry_token.
	registryToken string

	// skipVerify skips TLS verification, backend.config.http.tls.skip_verify.
	skipVerify bool

	// caCert is the CA bundle, backend.config.http.tls.ca_cert.
	caCert string

	// prefetchScope is prefetch.scope.
	prefetchScope string
}

// render returns the nydus config, refer to the Storage config section of
// docs/nydus.md.
//
//	snapshotter config   nydusd.config, key for key
//	image reference      backend.config.{addr,repository}
//	keychain or preheat  backend.config.{auth,registry_token}
//	certs.d hosts.toml   backend.config.http.tls
//	nydus-prefetch label prefetch.scope
func (r renderOptions) render() ([]byte, error) {
	registryConfig := r.nydusd.Backend.Config
	httpConfig := nydusHTTPConfig{
		RequestTimeout:     registryConfig.HTTP.RequestTimeout,
		RequestReadTimeout: registryConfig.HTTP.RequestReadTimeout,
		MaxRetries:         registryConfig.HTTP.MaxRetries,
	}
	if registryConfig.HTTP.Proxy.Addr != "" {
		proxy := registryConfig.HTTP.Proxy
		httpConfig.Proxy = &proxy
	}

	if r.skipVerify || r.caCert != "" {
		httpConfig.TLS = &nydusTLSConfig{
			SkipVerify: r.skipVerify,
			CACert:     r.caCert,
		}
	}

	backendConfig := nydusRegistryConfig{
		Addr:          r.addr,
		Repository:    r.repository,
		Auth:          r.auth,
		RegistryToken: r.registryToken,
		HTTP:          httpConfig,
		Fallback:      registryConfig.Fallback,
	}
	if registryConfig.Dragonfly.SchedulerEndpoint != "" {
		dragonfly := registryConfig.Dragonfly
		backendConfig.Dragonfly = &dragonfly
	}

	storage := r.nydusd.Storage
	storage.Dir = r.cacheDir

	prefetch := r.nydusd.Prefetch
	prefetch.Scope = r.prefetchScope

	data, err := yaml.Marshal(nydusConfig{
		RuntimeDir: r.nydusd.RuntimeDir,
		Backend: nydusBackendConfig{
			Type:   "registry",
			Config: backendConfig,
		},
		Storage:  storage,
		Prefetch: prefetch,
	})
	if err != nil {
		return nil, fmt.Errorf("encode nydusd config: %w", err)
	}

	return data, nil
}

// renderDaemonConfig renders the daemon's config, with the keychain's
// credential, and writes it into the daemon's runtime dir.
func (f *fileSystem) renderDaemonConfig(ctx context.Context, cfg *config.Config, daemon *nydusDaemon, ref *registry.Reference, prefetchScope string) error {
	endpoint, err := f.hosts.Resolve(ref.Registry)
	if err != nil {
		return err
	}

	credential, err := f.keychain.Resolve(ctx, ref)
	if err != nil {
		return fmt.Errorf("resolve credential of %s: %w", ref.Name, err)
	}

	return f.writeNydusConfig(cfg, ref, endpoint, daemon.runtimeDir, daemon.configPath, renderOptions{
		auth:          credential,
		prefetchScope: cmp.Or(prefetchScope, cfg.Nydusd.Config.Prefetch.Scope),
	})
}

// writeNydusConfig fills in what every nydus process reading the image shares,
// renders the config and writes it to path in dir, on tmpfs because the
// config holds the credential.
func (f *fileSystem) writeNydusConfig(cfg *config.Config, ref *registry.Reference, endpoint *registry.Endpoint, dir, path string, opts renderOptions) error {
	caCert, err := f.caBundle(endpoint.CACerts, dir)
	if err != nil {
		return err
	}

	opts.nydusd = cfg.Nydusd.Config
	opts.cacheDir = cfg.CacheDir()
	opts.addr = endpoint.Addr
	opts.repository = ref.Repository
	opts.skipVerify = endpoint.SkipVerify
	opts.caCert = caCert

	data, err := opts.render()
	if err != nil {
		return err
	}

	return continuity.AtomicWriteFile(path, data, 0o600)
}

// caBundle returns the one CA file nydus trusts: none, the only one, or a
// bundle of several written into dir.
func (f *fileSystem) caBundle(caCerts []string, dir string) (string, error) {
	switch len(caCerts) {
	case 0:
		return "", nil
	case 1:
		return caCerts[0], nil
	}

	var bundle []byte
	for _, caCert := range caCerts {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			return "", fmt.Errorf("read ca %s: %w", caCert, err)
		}

		bundle = append(append(bundle, pem...), '\n')
	}

	path := filepath.Join(dir, "ca.pem")
	if err := continuity.AtomicWriteFile(path, bundle, 0o644); err != nil {
		return "", err
	}

	return path, nil
}
