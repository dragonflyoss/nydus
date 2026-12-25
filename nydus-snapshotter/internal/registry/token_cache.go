/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package registry

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/containerd/containerd/v2/core/remotes/docker/auth"
	"github.com/containerd/errdefs"
	"k8s.io/apimachinery/pkg/util/cache"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

// tokenExpiryLeeway is how long before expiry a token is dropped.
const tokenExpiryLeeway = 20 * time.Second

// tokenKey identifies a cached token.
type tokenKey struct {
	// addr is the registry address.
	addr string

	// repository is the repository to pull.
	repository string

	// credential is the base64 username:password, empty for anonymous access.
	credential string
}

// TokenCache caches registry tokens, shared by the daemons of a repository.
type TokenCache struct {
	// tokens maps tokenKey to its bearer token.
	tokens *cache.Expiring
}

// NewTokenCache returns an empty token cache.
func NewTokenCache() *TokenCache {
	return &TokenCache{tokens: cache.NewExpiring()}
}

// Load returns the cached token of repository.
func (t *TokenCache) Load(endpoint *Endpoint, repository, credential string) (string, bool) {
	token, ok := t.tokens.Get(tokenKey{addr: endpoint.Addr, repository: repository, credential: credential})
	if !ok {
		return "", false
	}

	return token.(string), true
}

// Fetch fetches and caches the token of repository, unless one is cached.
func (t *TokenCache) Fetch(ctx context.Context, endpoint *Endpoint, repository, credential string) error {
	if _, ok := t.Load(endpoint, repository, credential); ok {
		return nil
	}

	token, ttl, err := t.fetchToken(ctx, endpoint, repository, credential)
	if err != nil {
		return err
	}

	t.tokens.Set(tokenKey{addr: endpoint.Addr, repository: repository, credential: credential}, token, ttl)
	return nil
}

// fetchToken returns the token of repository and how long to cache it, zero or
// less when the server omits expires_in.
func (t *TokenCache) fetchToken(ctx context.Context, endpoint *Endpoint, repository, credential string) (string, time.Duration, error) {
	client, err := endpoint.httpClient()
	if err != nil {
		return "", 0, err
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.Addr+"/v2/", nil)
	if err != nil {
		return "", 0, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	// The challenges are sorted with bearer first.
	challenges := auth.ParseAuthHeader(resp.Header)
	if len(challenges) == 0 || challenges[0].Scheme != auth.BearerAuth {
		return "", 0, fmt.Errorf("registry %s sends no bearer challenge: %w", endpoint.Host(), errdefs.ErrNotImplemented)
	}

	options, err := auth.GenerateTokenOptions(ctx, endpoint.Host(), "", "", challenges[0])
	if err != nil {
		return "", 0, err
	}
	options.Scopes = []string{"repository:" + repository + ":pull"}

	headers := http.Header{}
	if credential != "" {
		headers.Set("Authorization", "Basic "+credential)
	}

	start := time.Now()
	metrics.FetchTokenCount.Inc()
	token, err := auth.FetchToken(ctx, client, headers, options)
	if err != nil {
		metrics.FetchTokenFailureCount.Inc()
		return "", 0, err
	}
	metrics.FetchTokenDuration.Observe(float64(time.Since(start).Milliseconds()))

	// The server may return a token it issued earlier.
	issuedAt := token.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}

	expiresIn := time.Duration(token.ExpiresInSeconds) * time.Second
	leeway := min(tokenExpiryLeeway, expiresIn/2)
	return token.Token, time.Until(issuedAt.Add(expiresIn - leeway)), nil
}
