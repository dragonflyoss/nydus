/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package registry

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

var mockCredential = "dXNlcjpwYXNz"

func TestTokenCache_Fetch(t *testing.T) {
	tests := []struct {
		name   string
		token  http.HandlerFunc
		expect func(t *testing.T, tokenCache *TokenCache, endpoint *Endpoint, fetches *atomic.Int32)
	}{
		{
			name: "keep one token per repository and credential",
			token: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"token":"token","expires_in":7200}`))
			},
			expect: func(t *testing.T, tokenCache *TokenCache, endpoint *Endpoint, fetches *atomic.Int32) {
				assert := assert.New(t)
				assert.NoError(tokenCache.Fetch(t.Context(), endpoint, "team/app", mockCredential))
				assert.NoError(tokenCache.Fetch(t.Context(), endpoint, "team/app", mockCredential))
				assert.Equal(int32(1), fetches.Load())
				token, ok := tokenCache.Load(endpoint, "team/app", mockCredential)
				assert.True(ok)
				assert.Equal("token", token)

				_, ok = tokenCache.Load(endpoint, "team/other", mockCredential)
				assert.False(ok)
				_, ok = tokenCache.Load(endpoint, "team/app", "cm90YXRlZDpwYXNz")
				assert.False(ok)
			},
		},
		{
			name: "fetch again within the leeway before expiry",
			token: func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `{"token":"token","expires_in":7200,"issued_at":%q}`, time.Now().Add(10*time.Second-2*time.Hour).UTC().Format(time.RFC3339))
			},
			expect: func(t *testing.T, tokenCache *TokenCache, endpoint *Endpoint, fetches *atomic.Int32) {
				assert := assert.New(t)
				assert.NoError(tokenCache.Fetch(t.Context(), endpoint, "team/app", mockCredential))
				_, ok := tokenCache.Load(endpoint, "team/app", mockCredential)
				assert.False(ok)
				assert.NoError(tokenCache.Fetch(t.Context(), endpoint, "team/app", mockCredential))
				assert.Equal(int32(2), fetches.Load())
			},
		},
		{
			name: "keep nothing when the fetch fails",
			token: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			expect: func(t *testing.T, tokenCache *TokenCache, endpoint *Endpoint, fetches *atomic.Int32) {
				assert := assert.New(t)
				assert.Error(tokenCache.Fetch(t.Context(), endpoint, "team/app", mockCredential))
				_, ok := tokenCache.Load(endpoint, "team/app", mockCredential)
				assert.False(ok)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var fetches atomic.Int32
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token"`, server.URL))
				w.WriteHeader(http.StatusUnauthorized)
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				tc.token(w, r)
			})

			tc.expect(t, NewTokenCache(), &Endpoint{Addr: server.URL}, &fetches)
		})
	}
}

func TestTokenCache_fetchToken(t *testing.T) {
	tests := []struct {
		name       string
		credential string
		challenge  string
		endpoint   func(addr, ca string) *Endpoint
		token      http.HandlerFunc
		expect     func(t *testing.T, token string, ttl time.Duration, err error)
	}{
		{
			name:       "token with a credential",
			credential: mockCredential,
			challenge:  `Bearer realm="%s/token",service="registry"`,
			endpoint:   func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca}} },
			token: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Basic "+mockCredential || r.URL.RawQuery != "scope=repository%3Ateam%2Fapp%3Apull&service=registry" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				_, _ = w.Write([]byte(`{"token":"token","expires_in":7200}`))
			},
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("token", token)
				assert.InDelta(2*time.Hour-20*time.Second, ttl, float64(5*time.Second))
			},
		},
		{
			name:      "anonymous token without expires_in",
			challenge: `Bearer realm="%s/token",service="registry"`,
			endpoint:  func(addr, _ string) *Endpoint { return &Endpoint{Addr: addr, SkipVerify: true} },
			token: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				_, _ = w.Write([]byte(`{"access_token":"token"}`))
			},
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("token", token)
				assert.LessOrEqual(ttl, time.Duration(0))
			},
		},
		{
			name:      "token issued earlier",
			challenge: `Bearer realm="%s/token",service="registry"`,
			endpoint:  func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca}} },
			token: func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `{"token":"token","expires_in":7200,"issued_at":%q}`, time.Now().Add(-100*time.Minute).UTC().Format(time.RFC3339))
			},
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.InDelta(20*time.Minute-20*time.Second, ttl, float64(5*time.Second))
			},
		},
		{
			name:      "token that expires soon",
			challenge: `Bearer realm="%s/token",service="registry"`,
			endpoint:  func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca}} },
			token: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"token":"token","expires_in":30}`))
			},
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.InDelta(15*time.Second, ttl, float64(5*time.Second))
			},
		},
		{
			name:      "token server refuses",
			challenge: `Bearer realm="%s/token",service="registry"`,
			endpoint:  func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca}} },
			token: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "403 Forbidden")
				assert.Empty(token)
			},
		},
		{
			name:      "registry with basic auth",
			challenge: `Basic realm="%s"`,
			endpoint:  func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca}} },
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotImplemented)
				assert.Empty(token)
			},
		},
		{
			name:     "certificate that is not trusted",
			endpoint: func(addr, _ string) *Endpoint { return &Endpoint{Addr: addr} },
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "x509")
				assert.Empty(token)
			},
		},
		{
			name:     "ca that does not exist",
			endpoint: func(addr, ca string) *Endpoint { return &Endpoint{Addr: addr, CACerts: []string{ca + ".missing"}} },
			expect: func(t *testing.T, token string, ttl time.Duration, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Empty(token)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()

			mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(tc.challenge, server.URL))
				w.WriteHeader(http.StatusUnauthorized)
			})
			if tc.token != nil {
				mux.HandleFunc("/token", tc.token)
			}

			ca := filepath.Join(t.TempDir(), "ca.crt")
			assert.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o644))

			token, ttl, err := NewTokenCache().fetchToken(t.Context(), tc.endpoint(server.URL, ca), "team/app", tc.credential)
			tc.expect(t, token, ttl, err)
		})
	}
}

func TestTokenCache_FetchMetrics(t *testing.T) {
	tests := []struct {
		name         string
		challenge    string
		status       int
		count        float64
		failureCount float64
		sampleCount  uint64
	}{
		{
			name:        "cached token counts one fetch",
			challenge:   `Bearer realm="%s/token"`,
			status:      http.StatusOK,
			count:       1,
			sampleCount: 1,
		},
		{
			name:         "failed fetches are counted without a duration",
			challenge:    `Bearer realm="%s/token"`,
			status:       http.StatusForbidden,
			count:        2,
			failureCount: 2,
		},
		{
			name:      "registry with basic auth counts no fetch",
			challenge: `Basic realm="%s"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(tc.challenge, server.URL))
				w.WriteHeader(http.StatusUnauthorized)
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"token":"token","expires_in":7200}`))
			})

			count := testutil.ToFloat64(metrics.FetchTokenCount)
			failureCount := testutil.ToFloat64(metrics.FetchTokenFailureCount)
			var before dto.Metric
			assert.NoError(metrics.FetchTokenDuration.Write(&before))

			tokenCache := NewTokenCache()
			for range 2 {
				err := tokenCache.Fetch(t.Context(), &Endpoint{Addr: server.URL}, "team/app", mockCredential)
				assert.Equal(tc.sampleCount > 0, err == nil)
			}

			var after dto.Metric
			assert.NoError(metrics.FetchTokenDuration.Write(&after))
			assert.Equal(count+tc.count, testutil.ToFloat64(metrics.FetchTokenCount))
			assert.Equal(failureCount+tc.failureCount, testutil.ToFloat64(metrics.FetchTokenFailureCount))
			assert.Equal(before.GetHistogram().GetSampleCount()+tc.sampleCount, after.GetHistogram().GetSampleCount())
		})
	}
}
