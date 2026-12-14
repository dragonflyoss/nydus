/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package metrics

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
)

type mockGatherer struct {
	gather        func() ([]*dto.MetricFamily, error)
	gatherDaemons func() ([]*dto.MetricFamily, error)
}

func (m mockGatherer) Gather() ([]*dto.MetricFamily, error) {
	if m.gather == nil {
		return nil, nil
	}

	return m.gather()
}

func (m mockGatherer) GatherDaemons() ([]*dto.MetricFamily, error) {
	if m.gatherDaemons == nil {
		return nil, nil
	}

	return m.gatherDaemons()
}

var (
	mockAggregatedDaemonFamily = &dto.MetricFamily{
		Name: proto.String("nydus_backend_read_total"),
		Help: proto.String("Backend reads."),
		Type: dto.MetricType_COUNTER.Enum(),
		Metric: []*dto.Metric{
			{
				Label:   []*dto.LabelPair{{Name: proto.String("type"), Value: proto.String("ondemand")}},
				Counter: &dto.Counter{Value: proto.Float64(8)},
			},
		},
	}

	mockPerDaemonFamily = &dto.MetricFamily{
		Name: proto.String("nydus_backend_read_total"),
		Help: proto.String("Backend reads."),
		Type: dto.MetricType_COUNTER.Enum(),
		Metric: []*dto.Metric{
			{
				Label: []*dto.LabelPair{
					{Name: proto.String("chain_id"), Value: proto.String("sha256:ab")},
					{Name: proto.String("type"), Value: proto.String("ondemand")},
				},
				Counter: &dto.Counter{Value: proto.Float64(3)},
			},
		},
	}
)

func TestServer_Serve(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		gatherer mockGatherer
		expect   func(t *testing.T, code int, body string)
	}{
		{
			name:   "aggregated daemon metrics beside the snapshotter's own",
			method: http.MethodGet,
			path:   "/metrics",
			gatherer: mockGatherer{
				gather: func() ([]*dto.MetricFamily, error) {
					return []*dto.MetricFamily{mockAggregatedDaemonFamily}, nil
				},
			},
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusOK, code)
				assert.Contains(body, `nydus_backend_read_total{type="ondemand"} 8`)
				assert.NotContains(body, `chain_id=`)
				assert.Contains(body, "nydus_snapshotter_running_daemons")
			},
		},
		{
			name:   "per-daemon metrics without repeating snapshotter metrics",
			method: http.MethodGet,
			path:   "/metrics/daemons",
			gatherer: mockGatherer{
				gatherDaemons: func() ([]*dto.MetricFamily, error) {
					return []*dto.MetricFamily{mockPerDaemonFamily}, nil
				},
			},
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusOK, code)
				assert.Contains(body, `nydus_backend_read_total{chain_id="sha256:ab",type="ondemand"} 3`)
				assert.NotContains(body, "nydus_snapshotter_running_daemons")
			},
		},
		{
			name:   "snapshotter metrics when aggregated daemons fail to gather",
			method: http.MethodGet,
			path:   "/metrics",
			gatherer: mockGatherer{
				gather: func() ([]*dto.MetricFamily, error) {
					return nil, errors.New("foo")
				},
			},
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusOK, code)
				assert.Contains(body, "nydus_snapshotter_running_daemons")
			},
		},
		{
			name:   "metrics",
			method: http.MethodGet,
			path:   "/metrics",
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusOK, code)
				assert.Contains(body, "nydus_snapshotter_running_daemons")
			},
		},
		{
			name:   "method not allowed on /metrics",
			method: http.MethodPost,
			path:   "/metrics",
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusMethodNotAllowed, code)
			},
		},
		{
			name:   "method not allowed on /metrics/daemons",
			method: http.MethodPost,
			path:   "/metrics/daemons",
			expect: func(t *testing.T, code int, body string) {
				assert := assert.New(t)
				assert.Equal(http.StatusMethodNotAllowed, code)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewServer("127.0.0.1:0", tc.gatherer)
			assert.NoError(t, err)
			served := make(chan error, 1)
			go func() { served <- s.Serve() }()

			req, err := http.NewRequestWithContext(t.Context(), tc.method, "http://"+s.listener.Addr().String()+tc.path, strings.NewReader(""))
			assert.NoError(t, err)
			resp, err := http.DefaultClient.Do(req)
			if !assert.NoError(t, err) {
				s.Close()
				return
			}

			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)
			assert.NoError(t, resp.Body.Close())
			tc.expect(t, resp.StatusCode, string(body))

			s.Close()
			assert.NoError(t, <-served)
		})
	}
}

func TestNewServer(t *testing.T) {
	tests := []struct {
		name   string
		addr   string
		expect func(t *testing.T, s *Server, err error)
	}{
		{
			name: "bind an address",
			addr: "127.0.0.1:0",
			expect: func(t *testing.T, s *Server, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(readHeaderTimeout, s.server.ReadHeaderTimeout)
				assert.Equal(readTimeout, s.server.ReadTimeout)
				assert.Equal(writeTimeout, s.server.WriteTimeout)
				assert.Equal(idleTimeout, s.server.IdleTimeout)
				assert.NoError(s.listener.Close())
			},
		},
		{
			name: "invalid address",
			addr: "127.0.0.1:-1",
			expect: func(t *testing.T, s *Server, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "listen metrics 127.0.0.1:-1")
			},
		},
		{
			name: "serve on a listener that is closed",
			addr: "127.0.0.1:0",
			expect: func(t *testing.T, s *Server, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoError(s.listener.Close())
				assert.ErrorIs(s.Serve(), net.ErrClosed)
				s.Close()
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewServer(tc.addr, mockGatherer{})
			tc.expect(t, s, err)
		})
	}
}
