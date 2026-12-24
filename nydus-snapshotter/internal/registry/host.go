/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package registry

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/core/remotes/docker/config"
	"github.com/containerd/errdefs"
	"github.com/pelletier/go-toml/v2"
)

const (
	// dockerHubHost is the host image references name Docker Hub by.
	dockerHubHost = "docker.io"

	// dockerHubIndexHost is the legacy Docker Hub index host used in docker
	// configs.
	dockerHubIndexHost = "index.docker.io"

	// dockerHubRegistryHost is the registry host serving Docker Hub.
	dockerHubRegistryHost = "registry-1.docker.io"

	// dockerHubAddr is the registry address serving Docker Hub.
	dockerHubAddr = "https://" + dockerHubRegistryHost

	// defaultHostDir is the host directory applying to every host.
	defaultHostDir = "_default"

	// HostsFile is the name of the host config file in a host directory.
	HostsFile = "hosts.toml"
)

// NormalizeHost returns the canonical lowercase registry host name, mapping
// Docker Hub's legacy index and registry hosts to dockerHubHost.
func NormalizeHost(host string) string {
	host = strings.ToLower(host)
	switch host {
	case dockerHubIndexHost, dockerHubRegistryHost:
		return dockerHubHost
	default:
		return host
	}
}

// Endpoint is the registry endpoint config a nydus daemon can express.
type Endpoint struct {
	// Addr is the registry origin with an optional path prefix, e.g.
	// https://registry-1.docker.io.
	Addr string

	// SkipVerify skips TLS certificate verification.
	SkipVerify bool

	// CACerts are CA certificate files trusted besides the system roots.
	CACerts []string
}

// Host returns the registry host (with optional port) of Addr.
func (e *Endpoint) Host() string {
	parsedURL, err := url.Parse(e.Addr)
	if err != nil {
		return ""
	}

	return parsedURL.Host
}

// httpClient returns an HTTP client with the TLS settings of the endpoint.
func (e *Endpoint) httpClient() (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system roots: %w", err)
	}

	for _, ca := range e.CACerts {
		data, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("read ca: %w", err)
		}

		roots.AppendCertsFromPEM(data)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, InsecureSkipVerify: e.SkipVerify}
	return &http.Client{Transport: transport}, nil
}

// Apply applies the content of a hosts.toml of the host directory dir, and
// fails on one a nydus daemon cannot use.
func (e *Endpoint) Apply(data []byte, dir string) error {
	var file hostFileConfig
	if err := toml.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("decode: %w", err)
	}

	// A _default server would need containerd's ?ns= query to reach the right
	// upstream, which nydus cannot send. The TLS settings and the client
	// certificate beside it describe that server, so the file is skipped as a
	// whole.
	if file.Server != "" && filepath.Base(dir) == defaultHostDir {
		return nil
	}

	if file.Client != nil {
		return fmt.Errorf("client certificates are not supported by nydus: %w", errdefs.ErrNotImplemented)
	}

	if file.Server != "" {
		addr, err := file.addr()
		if err != nil {
			return err
		}

		e.Addr = addr
	}

	if file.SkipVerify != nil {
		e.SkipVerify = *file.SkipVerify
	}

	cas, err := file.caCerts()
	if err != nil {
		return err
	}

	for _, ca := range cas {
		if ca == "" {
			continue
		}

		if !filepath.IsAbs(ca) {
			ca = filepath.Join(dir, ca)
		}

		e.CACerts = append(e.CACerts, ca)
	}

	return nil
}

// hostFileConfig is the subset of a hosts.toml a nydus daemon can express.
// [host] mirror tables are ignored: a daemon reads from one registry.
type hostFileConfig struct {
	// Server is the upstream registry address.
	Server string `toml:"server"`

	// CACert is one CA file path or a list of them.
	CACert any `toml:"ca"`

	// Client is a client certificate, which nydus cannot present.
	Client any `toml:"client"`

	// SkipVerify skips TLS certificate verification.
	SkipVerify *bool `toml:"skip_verify"`

	// OverridePath uses the server path as the API root, which nydus cannot
	// express.
	OverridePath bool `toml:"override_path"`
}

// addr returns the server as the origin and path prefix a daemon takes. It
// reads the server as containerd's parseHostConfig does, refer to
// https://github.com/containerd/containerd/blob/main/core/remotes/docker/config/hosts.go:
//   - a server without a scheme is https;
//   - only its scheme, host and path count;
//   - a trailing /v2 is stripped, as the daemon appends the API root itself.
//
// One difference: a scheme is recognized by "://". containerd tests for an
// "http" prefix, which takes the host httpbin.example.com for a URL.
func (h *hostFileConfig) addr() (string, error) {
	server := h.Server
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}

	// A server may carry userinfo and these errors reach containerd and pod
	// events, so they name the redacted URL, and the cause alone when it does
	// not parse: a url.Error quotes the whole input.
	parsedURL, err := url.Parse(server)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}

		return "", fmt.Errorf("parse server: %w", err)
	}

	if h.OverridePath {
		return "", fmt.Errorf("server %q: override_path is not supported by nydus: %w", parsedURL.Redacted(), errdefs.ErrNotImplemented)
	}

	if parsedURL.Host == "" {
		return "", fmt.Errorf("server %q has no host: %w", parsedURL.Redacted(), errdefs.ErrInvalidArgument)
	}

	// containerd reaches Docker Hub through the [host] table its docs put
	// beside this server; a daemon reads from the server alone.
	host := parsedURL.Host
	if NormalizeHost(host) == dockerHubHost {
		host = dockerHubRegistryHost
	}

	prefix := ""
	if parsedURL.Path != "" {
		prefix = strings.TrimSuffix(strings.TrimSuffix(path.Clean(parsedURL.Path), "/v2"), "/")
	}

	return parsedURL.Scheme + "://" + host + prefix, nil
}

// caCerts returns the ca key, a string or a string array, as a slice.
func (h *hostFileConfig) caCerts() ([]string, error) {
	switch ca := h.CACert.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{ca}, nil
	case []any:
		cas := make([]string, 0, len(ca))
		for _, item := range ca {
			cert, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("decode ca: unexpected %T in list", item)
			}

			cas = append(cas, cert)
		}

		return cas, nil
	default:
		return nil, fmt.Errorf("decode ca: unexpected type %T", ca)
	}
}

// Hosts resolves registry endpoints from a containerd certs.d directory.
type Hosts struct {
	// root is the certs.d directory, empty for the defaults only.
	root string
}

// NewHosts returns the resolver of the certs.d directory configPath.
func NewHosts(configPath string) *Hosts {
	return &Hosts{root: configPath}
}

// Resolve returns the registry endpoint of host, applying
// <configPath>/<host>/hosts.toml with containerd's directory lookup and
// defaults.
func (h *Hosts) Resolve(host string) (*Endpoint, error) {
	endpoint := h.defaultEndpoint(host)
	dir, err := h.hostDir(host)
	if errors.Is(err, errdefs.ErrNotFound) {
		return endpoint, nil
	}

	if err != nil {
		return nil, fmt.Errorf("find host dir of %s: %w", host, err)
	}

	// Unlike containerd, a directory without hosts.toml applies nothing: its
	// Docker-style *.crt files are not read.
	hostsPath := filepath.Join(dir, HostsFile)
	data, err := os.ReadFile(hostsPath)
	if errors.Is(err, os.ErrNotExist) {
		return endpoint, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read %s: %w", hostsPath, err)
	}

	if err := endpoint.Apply(data, dir); err != nil {
		return nil, fmt.Errorf("apply %s: %w", hostsPath, err)
	}

	return endpoint, nil
}

// hostDir returns the host directory of host in the certs.d directory, with
// containerd's lookup.
func (h *Hosts) hostDir(host string) (string, error) {
	if h.root == "" {
		return "", errdefs.ErrNotFound
	}

	return config.HostDirFromRoot(h.root)(host)
}

// defaultEndpoint returns containerd's default endpoint of host.
func (h *Hosts) defaultEndpoint(host string) *Endpoint {
	if NormalizeHost(host) == dockerHubHost {
		return &Endpoint{Addr: dockerHubAddr}
	}

	if !docker.IsLocalhost(host) {
		return &Endpoint{Addr: "https://" + host}
	}

	// Localhost speaks plain HTTP on a non-TLS port and skips verification
	// otherwise, as containerd's ConfigureHosts does. SplitHostPort fails with
	// an empty port when host has no port, which falls into the TLS branch.
	_, port, _ := net.SplitHostPort(host)
	if port == "" || port == "443" {
		return &Endpoint{Addr: "https://" + host, SkipVerify: true}
	}

	return &Endpoint{Addr: "http://" + host, SkipVerify: port != "80"}
}
