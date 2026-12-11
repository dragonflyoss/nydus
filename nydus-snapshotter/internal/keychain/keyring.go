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

// keyring indexes credentials by registry key, a host whose name parts may be
// globs and an optional path. add splits each new key once into the index,
// kept reverse sorted so a more specific key comes first; lookup splits the
// target, an image's host and repository, and returns the credentials of
// every key that matches it in index order.
//
//	auths                          index                  credentials
//	  quay.io             alice    quay.io/coreos     ─▶  bob
//	  quay.io/coreos      bob      quay.io            ─▶  alice
//	  *.example.com:5000  carol    *.example.com:5000 ─▶  carol
//
//	lookup quay.io/coreos/etcd       ─▶ bob, alice
//	lookup quay.io/team/app          ─▶ alice
//	lookup a.example.com:5000/app    ─▶ carol
//	lookup a.example.com/app         ─▶ none, the port differs
//	lookup a.b.example.com:5000/app  ─▶ none, * is one host name part
type keyring struct {
	// index holds each key once, split, reverse sorted.
	index []registryKeyParts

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

		if _, ok := k.credentials[key]; !ok {
			keyParts, err := key.split()
			if err != nil {
				log.L.WithError(err).WithField("source", source).Warn("skip invalid registry")
				continue
			}

			k.index = append(k.index, keyParts)
		}

		k.credentials[key] = append(k.credentials[key], credential{authConfig: auths[addr], key: key, source: source})
	}

	// Reverse sort the index, so more specific keys match first: for
	// quay.io/coreos/etcd, quay.io/coreos comes before quay.io.
	slices.SortFunc(k.index, func(a, b registryKeyParts) int {
		return strings.Compare(string(b.key), string(a.key))
	})
}

// lookup returns the credentials whose key matches target, the key of an
// image's host and repository, the most specific key first.
func (k *keyring) lookup(target registryKey) []credential {
	// Split the target once for all keys; one that does not split matches
	// none.
	targetParts, err := target.split()
	if err != nil {
		return nil
	}

	var creds []credential
	for _, keyParts := range k.index {
		// A malformed glob pattern simply does not match.
		if matched, _ := keyParts.matches(targetParts); matched {
			creds = append(creds, k.credentials[keyParts.key]...)
		}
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
	host = registry.NormalizeHost(host)
	path = strings.TrimRight(path, "/")
	if path == "" {
		return registryKey(host)
	}

	return registryKey(host + path)
}

// parseRegistryKey returns the key of a docker config registry: its host and
// path without scheme, with /v1 and /v2 meaning the host only.
func parseRegistryKey(addr string) (registryKey, error) {
	value := addr
	if !strings.HasPrefix(value, "https://") && !strings.HasPrefix(value, "http://") {
		value = "https://" + value
	}

	parsedURL, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parse registry %q: %w", addr, err)
	}

	path := strings.TrimRight(parsedURL.Path, "/")
	if path == "/v2" || path == "/v1" || strings.HasPrefix(path, "/v2/") || strings.HasPrefix(path, "/v1/") {
		path = path[3:]
	}

	return newRegistryKey(parsedURL.Host, path), nil
}

// split returns the host name parts, the port and the path of the key.
func (k registryKey) split() (registryKeyParts, error) {
	// url.Parse requires a scheme.
	parsedURL, err := url.Parse("https://" + string(k))
	if err != nil {
		return registryKeyParts{}, err
	}

	// Hostname drops the brackets of an IPv6 literal, which a glob would read
	// as a character class.
	return registryKeyParts{
		key:       k,
		hostParts: strings.Split(parsedURL.Hostname(), "."),
		port:      parsedURL.Port(),
		path:      strings.TrimRight(parsedURL.Path, "/"),
	}, nil
}

// registryKeyParts is a registry key split into the parts a match compares.
type registryKeyParts struct {
	// key is the registry key the parts come from.
	key registryKey

	// hostParts are the host name parts, which may be globs.
	hostParts []string

	// port is the port, empty for none.
	port string

	// path is the path without a trailing slash.
	path string
}

// matches reports whether target matches the key, which may have wildcards in
// host name parts: *.docker.io matches blah.docker.io but not not.right.io.
// Ports must be equal and the key's path a prefix of the target's.
func (k registryKeyParts) matches(target registryKeyParts) (bool, error) {
	if k.port != target.port || len(k.hostParts) != len(target.hostParts) {
		return false, nil
	}

	if k.path != "" && target.path != k.path && !strings.HasPrefix(target.path, k.path+"/") {
		return false, nil
	}

	for i, part := range k.hostParts {
		matched, err := filepath.Match(part, target.hostParts[i])
		if err != nil {
			return false, err
		}

		if !matched {
			return false, nil
		}
	}

	return true, nil
}
