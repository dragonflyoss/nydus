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
)

// tokenExpiryLeeway is the margin before expiry within which a token counts as
// expired.
const tokenExpiryLeeway = 20 * time.Second

// tokenKey identifies a token by what it was fetched with, so a rotated
// credential never finds the token of the last.
type tokenKey struct {
	// addr is the registry address.
	addr string

	// repository is the repository the token pulls from.
	repository string

	// credential is the base64 username:password, "" for anonymous access.
	credential string
}

// TokenCache keeps the bearer tokens that pull from registries, so the daemons
// of one repository share a token.
//
//	Fetch ─▶ kept and valid ─▶ nothing to do
//	      └▶ fetchToken ─▶ keep until the leeway before it expires
//	Load  ─▶ the kept token, or none
type TokenCache struct {
	// tokens maps tokenKey to its bearer token.
	tokens *cache.Expiring
}

// NewTokenCache returns an empty token cache.
func NewTokenCache() *TokenCache {
	return &TokenCache{tokens: cache.NewExpiring()}
}

// Load returns the valid token that pulls repository from endpoint with
// credential.
func (t *TokenCache) Load(endpoint *Endpoint, repository, credential string) (string, bool) {
	token, ok := t.tokens.Get(tokenKey{addr: endpoint.Addr, repository: repository, credential: credential})
	if !ok {
		return "", false
	}

	return token.(string), true
}

// Fetch fetches the token that pulls repository from endpoint with credential,
// unless a valid one is kept.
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

// fetchToken returns a bearer token that pulls repository from endpoint with
// credential, the base64 username:password or "" for anonymous access, and how
// long it is valid: until the leeway before it expires, at most half its
// lifetime, as nydusd does with a token it fetched. A token whose server omits
// expires_in counts as expired.
//
//	GET <addr>/v2/ ─▶ 401 WWW-Authenticate: Bearer realm="...",service="..."
//	GET <realm>?service=...&scope=repository:<repository>:pull ─▶ token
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

	token, err := auth.FetchToken(ctx, client, headers, options)
	if err != nil {
		return "", 0, err
	}

	// Count from the issue time, as a server may answer with a token it issued
	// earlier.
	issuedAt := token.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}

	expiresIn := time.Duration(token.ExpiresInSeconds) * time.Second
	leeway := min(tokenExpiryLeeway, expiresIn/2)
	return token.Token, time.Until(issuedAt.Add(expiresIn - leeway)), nil
}
