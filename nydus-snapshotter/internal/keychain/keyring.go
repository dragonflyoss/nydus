/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/containerd/log"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

// keyring indexes credentials by registry key.
type keyring struct {
	// credentials holds the credentials of each key in insertion order.
	credentials map[registryKey][]credential
}

// newKeyring returns an empty keyring.
func newKeyring() *keyring {
	return &keyring{
		credentials: make(map[registryKey][]credential),
	}
}

// add indexes the auths of a source after the credentials already added.
func (k *keyring) add(source string, auths map[string]authConfig) {
	// Sort the registries, so aliases of one key keep a stable order.
	for _, addr := range slices.Sorted(maps.Keys(auths)) {
		// An empty entry, as docker login with a credsStore writes, means
		// anonymous access.
		if auths[addr] == (authConfig{}) {
			continue
		}

		key, err := parseRegistryKey(addr)
		if err != nil {
			log.L.WithError(err).WithField("source", source).Warn("skip invalid registry")
			continue
		}

		k.credentials[key] = append(k.credentials[key], credential{authConfig: auths[addr], key: key, source: source})
	}
}

// lookup returns the credentials whose key matches target, the key of an
// image's host and repository, the most specific key first.
func (k *keyring) lookup(target registryKey) []credential {
	var keys []registryKey
	for key := range k.credentials {
		if matched, _ := key.matches(target); matched {
			keys = append(keys, key)
		}
	}

	// Reverse sort the keys, so more specific keys match first: for
	// quay.io/coreos/etcd, quay.io/coreos comes before quay.io.
	slices.Sort(keys)
	slices.Reverse(keys)

	var creds []credential
	for _, key := range keys {
		creds = append(creds, k.credentials[key]...)
	}

	return creds
}

// credential is an auths entry found by a keyring lookup.
type credential struct {
	// authConfig is the auths entry.
	authConfig

	// key is the keyring key the entry is indexed under.
	key registryKey

	// source names where the entry comes from, a secret or a file.
	source string
}

// basic returns the base64 username:password of the credential, "" when it
// holds no username or a token: only basic credentials are rendered and
// pushed, and the username:password docker stores beside a token is a
// placeholder.
func (c *credential) basic() string {
	if c.IdentityToken != "" || c.RegistryToken != "" {
		return ""
	}

	username, password := c.Username, c.Password
	if c.Auth != "" {
		decodedUsername, decodedPassword, err := c.decode()
		if err != nil {
			return ""
		}

		username, password = decodedUsername, decodedPassword
	}

	if username == "" {
		return ""
	}

	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}

// registryKey is a keyring key: a schemeless host, which may hold wildcards,
// and an optional path.
type registryKey string

// newRegistryKey returns the key of a host and a path. Docker Hub's hosts map
// to docker.io, so a docker.io image matches the https://index.docker.io/v1/
// key as kubelet's default registry fallback does.
func newRegistryKey(host, path string) registryKey {
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		host = registry.DockerHubHost
	}

	if path == "" || path == "/" {
		return registryKey(host)
	}

	return registryKey(host + path)
}

// parseRegistryKey returns the key of a docker config registry: its host and
// path without scheme, with /v1/ and /v2/ meaning the host only.
func parseRegistryKey(addr string) (registryKey, error) {
	value := addr
	if !strings.HasPrefix(value, "https://") && !strings.HasPrefix(value, "http://") {
		value = "https://" + value
	}

	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parse registry %q: %w", addr, err)
	}

	// Treat /v2/ and /v1/ as equivalent to the hostname.
	path := parsed.Path
	if strings.HasPrefix(path, "/v2/") || strings.HasPrefix(path, "/v1/") {
		path = path[3:]
	}

	return newRegistryKey(parsed.Host, path), nil
}

// matches reports whether target matches the key, which may have wildcards in
// host name parts: *.docker.io matches blah.docker.io but not not.right.io.
// Ports must be equal and the key's path a prefix of the target's.
func (k registryKey) matches(target registryKey) (bool, error) {
	parts, port, path, err := k.split()
	if err != nil {
		return false, err
	}

	targetParts, targetPort, targetPath, err := target.split()
	if err != nil {
		return false, err
	}

	if port != targetPort || len(parts) != len(targetParts) || !strings.HasPrefix(targetPath, path) {
		return false, nil
	}

	for i, part := range parts {
		matched, err := filepath.Match(part, targetParts[i])
		if err != nil {
			return false, err
		}

		if !matched {
			return false, nil
		}
	}

	return true, nil
}

// split returns the host name parts, the port and the path of the key.
func (k registryKey) split() ([]string, string, string, error) {
	// url.Parse requires a scheme.
	parsed, err := url.Parse("https://" + string(k))
	if err != nil {
		return nil, "", "", err
	}

	// Hostname drops the brackets of an IPv6 literal, which a glob would read
	// as a character class.
	return strings.Split(parsed.Hostname(), "."), parsed.Port(), parsed.Path, nil
}
