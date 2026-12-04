/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package nydusd

import (
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/containerd/errdefs"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
)

var mockUsername = "user"

func TestClient_UpdateBasicAuth(t *testing.T) {
	tests := []struct {
		name    string
		auth    string
		handler http.HandlerFunc
		expect  func(t *testing.T, err error)
	}{
		{
			name: "update auth",
			auth: "dXNlcjpwYXNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Username string `json:"username"`
					Password string `json:"password"`
				}
				if r.Method != http.MethodPut || r.URL.Path != basicAuthPath || json.NewDecoder(r.Body).Decode(&body) != nil || body.Username != mockUsername || body.Password != "pass" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "daemon without the route",
			auth: "dXNlcjpwYXNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("not found\n"))
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotImplemented)
				assert.ErrorContains(err, "not found")
			},
		},
		{
			name: "invalid credential",
			auth: "dXNlcjpwYXNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"username and password are not basic credentials"}`))
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.ErrorContains(err, "username and password are not basic credentials")
			},
		},
		{
			name: "peer uid mismatch",
			auth: "dXNlcjpwYXNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrPermissionDenied)
				assert.NotContains(err.Error(), "403 Forbidden: :")
			},
		},
		{
			name: "password holding a colon",
			auth: "dXNlcjpwYTpzcw==",
			handler: func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Username string `json:"username"`
					Password string `json:"password"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Username != mockUsername || body.Password != "pa:ss" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "empty password",
			auth: "dXNlcjo=",
			handler: func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Username string `json:"username"`
					Password string `json:"password"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Username != mockUsername || body.Password != "" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "credential too large",
			auth: "dXNlcjpwYXNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "auth without a colon",
			auth: "dXNlcg==",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "auth that is not UTF-8",
			auth: "dXNlcjpw5HNz",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.NotContains(err.Error(), "user:p")
			},
		},
		{
			name: "auth that is not base64",
			auth: "user:pass",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.ErrorContains(err, "decode auth")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "api.sock")
			listener, err := net.Listen("unix", socket)
			assert.NoError(t, err)
			server := &http.Server{Handler: tc.handler}
			go func() { _ = server.Serve(listener) }()
			defer server.Close()

			tc.expect(t, NewClient(socket).UpdateBasicAuth(t.Context(), tc.auth))
		})
	}
}

func TestClient_CheckHealth(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		expect  func(t *testing.T, err error)
	}{
		{
			name: "daemon ready",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("# metrics\n"))
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name: "daemon failing",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "503")
			},
		},
		{
			name: "daemon not listening",
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.Error(err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "api.sock")
			if tc.handler != nil {
				listener, err := net.Listen("unix", socket)
				assert.NoError(t, err)
				server := &http.Server{Handler: tc.handler}
				go func() { _ = server.Serve(listener) }()
				defer server.Close()
			}

			tc.expect(t, NewClient(socket).CheckHealth(t.Context()))
		})
	}
}

func TestClient_GetDaemon(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		expect  func(t *testing.T, daemon *Daemon, err error)
	}{
		{
			name: "describe the daemon",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != daemonPath {
					w.WriteHeader(http.StatusTeapot)
					return
				}

				_, _ = w.Write([]byte(`{"version":"3.0.0","git_commit":"1a2b3c4d5","pid":42,"capabilities":["backend_auth_basic"]}`))
			},
			expect: func(t *testing.T, daemon *Daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(&Daemon{Version: "3.0.0", GitCommit: "1a2b3c4d5", PID: 42, Capabilities: []string{CapabilityBackendAuthBasic}}, daemon)
			},
		},
		{
			name: "ignore fields and capabilities added later",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"version":"3.1.0","pid":42,"capabilities":["backend_auth_basic","later"],"later":{"key":"value"}}`))
			},
			expect: func(t *testing.T, daemon *Daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("3.1.0", daemon.Version)
				assert.Equal([]string{CapabilityBackendAuthBasic, "later"}, daemon.Capabilities)
			},
		},
		{
			name: "daemon of another api version",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("not found\n"))
			},
			expect: func(t *testing.T, daemon *Daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotImplemented)
				assert.Nil(daemon)
			},
		},
		{
			name: "description that does not parse",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"version":3}`))
			},
			expect: func(t *testing.T, daemon *Daemon, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "GET /api/v1/daemon: decode response")
				assert.Nil(daemon)
			},
		},
		{
			name: "daemon that does not listen",
			expect: func(t *testing.T, daemon *Daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, syscall.ENOENT)
				assert.Nil(daemon)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "api.sock")
			if tc.handler != nil {
				listener, err := net.Listen("unix", socket)
				assert.NoError(t, err)
				server := &http.Server{Handler: tc.handler}
				go func() { _ = server.Serve(listener) }()
				defer server.Close()
			}

			daemon, err := NewClient(socket).GetDaemon(t.Context())
			tc.expect(t, daemon, err)
		})
	}
}

func TestClient_GetMetrics(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		expect  func(t *testing.T, families map[string]*dto.MetricFamily, err error)
	}{
		{
			name: "parse the metric families",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("# HELP nydus_backend_read_total Backend reads.\n# TYPE nydus_backend_read_total counter\nnydus_backend_read_total 3\n"))
			},
			expect: func(t *testing.T, families map[string]*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				family := families["nydus_backend_read_total"]
				assert.Equal(dto.MetricType_COUNTER, family.GetType())
				assert.Equal(float64(3), family.GetMetric()[0].GetCounter().GetValue())
			},
		},
		{
			name: "metrics that do not parse",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("nydus_backend_read_total three\n"))
			},
			expect: func(t *testing.T, families map[string]*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "GET /metrics: decode response")
				assert.Nil(families)
			},
		},
		{
			name: "daemon answering an error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			expect: func(t *testing.T, families map[string]*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "500")
				assert.Nil(families)
			},
		},
		{
			name: "daemon that does not listen",
			expect: func(t *testing.T, families map[string]*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, syscall.ENOENT)
				assert.Nil(families)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "api.sock")
			if tc.handler != nil {
				listener, err := net.Listen("unix", socket)
				assert.NoError(t, err)
				server := &http.Server{Handler: tc.handler}
				go func() { _ = server.Serve(listener) }()
				defer server.Close()
			}

			families, err := NewClient(socket).GetMetrics(t.Context())
			tc.expect(t, families, err)
		})
	}
}
