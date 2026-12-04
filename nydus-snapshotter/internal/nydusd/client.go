/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/client_mock.go -source client.go -package mocks

// Package nydusd talks to nydus daemons over their API socket.
package nydusd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/containerd/errdefs"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	// CapabilityBackendAuthBasic is the capability of a daemon whose basic
	// credentials UpdateBasicAuth can replace.
	CapabilityBackendAuthBasic = "backend_auth_basic"
)

const (
	// metricsPath is the path that answers 200 once the daemon serves requests.
	metricsPath = "/metrics"

	// daemonPath is the path describing the daemon. It carries the API version,
	// so a daemon of another API version answers it with 404.
	daemonPath = "/api/v1/daemon"

	// basicAuthPath is the path replacing the registry backend's basic
	// credentials.
	basicAuthPath = "/api/v1/backend/auth/basic"

	// defaultRequestTimeout is the default timeout for one API request.
	defaultRequestTimeout = 5 * time.Second
)

// Daemon describes a daemon, the response of GET /api/v1/daemon. The daemon
// only ever adds fields and capabilities, so unknown ones are ignored.
type Daemon struct {
	// Version is the nydus version of the daemon.
	Version string `json:"version"`

	// GitCommit is the git commit the daemon was built from.
	GitCommit string `json:"git_commit"`

	// PID is the process ID of the daemon.
	PID int `json:"pid"`

	// Capabilities are the optional calls the daemon serves. A caller gates
	// such a call on its capability, never on Version.
	Capabilities []string `json:"capabilities"`
}

// basicAuthRequest is the request body of PUT /api/v1/backend/auth/basic.
type basicAuthRequest struct {
	// Username is the registry username.
	Username string `json:"username"`

	// Password is the registry password.
	Password string `json:"password"`
}

// Client talks to a nydus daemon's API server over its unix socket.
type Client interface {
	// GetDaemon returns the daemon's build, process and capabilities.
	// errdefs.ErrNotImplemented means the daemon does not serve this API
	// version.
	GetDaemon(ctx context.Context) (*Daemon, error)

	// CheckHealth returns nil once the daemon answers GET /metrics with 200.
	CheckHealth(ctx context.Context) error

	// GetMetrics returns the daemon's Prometheus metric families by name.
	GetMetrics(ctx context.Context) (map[string]*dto.MetricFamily, error)

	// UpdateBasicAuth replaces the registry backend's basic credentials with
	// auth, the base64 username:password a daemon config carries.
	// errdefs.ErrNotImplemented means the daemon has no such route or no
	// registry backend.
	UpdateBasicAuth(ctx context.Context, auth string) error
}

// client is the HTTP over unix socket Client.
type client struct {
	// http is the client dialing the daemon socket.
	http *http.Client
}

// NewClient returns a client of the daemon API listening on socketPath.
func NewClient(socketPath string) Client {
	var dialer net.Dialer
	return &client{
		http: &http.Client{
			Timeout: defaultRequestTimeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", socketPath)
				},
				DisableKeepAlives: true,
			},
		},
	}
}

// GetDaemon returns the daemon's build, process and capabilities.
// errdefs.ErrNotImplemented means the daemon does not serve this API version.
func (c *client) GetDaemon(ctx context.Context) (*Daemon, error) {
	resp, err := c.do(ctx, http.MethodGet, daemonPath, http.NoBody)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var daemon Daemon
	if err := json.NewDecoder(resp.Body).Decode(&daemon); err != nil {
		return nil, fmt.Errorf("%s %s: decode response: %w", http.MethodGet, daemonPath, err)
	}

	return &daemon, nil
}

// CheckHealth returns nil once the daemon answers GET /metrics with 200.
func (c *client) CheckHealth(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, metricsPath, http.NoBody)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

// GetMetrics returns the daemon's Prometheus metric families by name.
func (c *client) GetMetrics(ctx context.Context) (map[string]*dto.MetricFamily, error) {
	resp, err := c.do(ctx, http.MethodGet, metricsPath, http.NoBody)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: decode response: %w", http.MethodGet, metricsPath, err)
	}

	return families, nil
}

// UpdateBasicAuth replaces the registry backend's basic credentials with auth,
// the base64 username:password a daemon config carries.
// errdefs.ErrNotImplemented means the daemon has no such route or no
// registry backend.
func (c *client) UpdateBasicAuth(ctx context.Context, auth string) error {
	// The API takes the user name and the password apart.
	decoded, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		return fmt.Errorf("decode auth: %w: %w", err, errdefs.ErrInvalidArgument)
	}

	// JSON carries UTF-8 only, and basic credentials always hold a colon.
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok || !utf8.Valid(decoded) {
		return fmt.Errorf("auth is not base64 of a UTF-8 username:password: %w", errdefs.ErrInvalidArgument)
	}

	body, err := json.Marshal(basicAuthRequest{
		Username: username,
		Password: password,
	})
	if err != nil {
		return err
	}

	resp, err := c.do(ctx, http.MethodPut, basicAuthPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

// do sends a request over the daemon unix socket and returns the response when
// the status is 2xx. On error, the response body is already closed.
func (c *client) do(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, body)
	if err != nil {
		return nil, err
	}

	if body != http.NoBody {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return resp, nil
	}
	defer resp.Body.Close()

	// A body that fails to read still leaves the status to report.
	data, _ := io.ReadAll(resp.Body)
	var errResp struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &errResp); err != nil || errResp.Message == "" {
		errResp.Message = string(bytes.TrimSpace(data))
	}

	err = fmt.Errorf("%s %s: %s", method, path, resp.Status)
	if errResp.Message != "" {
		err = fmt.Errorf("%w: %s", err, errResp.Message)
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: %w", err, errdefs.ErrNotImplemented)
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return nil, fmt.Errorf("%w: %w", err, errdefs.ErrInvalidArgument)
	case http.StatusForbidden:
		return nil, fmt.Errorf("%w: %w", err, errdefs.ErrPermissionDenied)
	default:
		return nil, err
	}
}
