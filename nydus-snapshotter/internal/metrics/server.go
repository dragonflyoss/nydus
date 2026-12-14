/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package metrics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/containerd/log"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

const (
	// maxRequestsInFlight bounds concurrent /metrics scrapes so multiple
	// scrapers cannot amplify daemon socket fan-out.
	maxRequestsInFlight = 4

	// readHeaderTimeout bounds reading request headers to guard against slow
	// clients tying up connections.
	readHeaderTimeout = 5 * time.Second

	// readTimeout bounds reading the entire request.
	readTimeout = 10 * time.Second

	// writeTimeout bounds writing the response, longer than fs.Gather's
	// timeout so slow clients cannot pin MaxRequestsInFlight slots.
	writeTimeout = 30 * time.Second

	// idleTimeout bounds keeping idle keep-alive connections open.
	idleTimeout = 60 * time.Second

	// shutdownTimeout bounds draining requests on stop.
	shutdownTimeout = 10 * time.Second
)

// Gatherer gathers daemon metrics for /metrics (node-aggregated via Gather)
// and /metrics/daemons (per-daemon via GatherDaemons).
type Gatherer interface {
	// Gatherer gathers node-aggregated metrics across running daemons.
	prometheus.Gatherer

	// GatherDaemons gathers unaggregated per-daemon metrics.
	GatherDaemons() ([]*dto.MetricFamily, error)
}

// Server serves /metrics and /metrics/daemons.
type Server struct {
	// server is the HTTP server.
	server *http.Server

	// listener is the bound listener.
	listener net.Listener
}

// NewServer returns a server listening on addr.
//
//   - GET /metrics serves the snapshotter's own metrics alongside the
//     node-aggregated daemon metrics returned by gatherer.Gather.
//   - GET /metrics/daemons serves unaggregated per-daemon metrics returned by
//     gatherer.GatherDaemons, without repeating snapshotter or Go runtime
//     metrics.
func NewServer(addr string, gatherer Gatherer) (*Server, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %s: %w", addr, err)
	}

	opts := promhttp.HandlerOpts{
		ErrorLog:            log.L,
		ErrorHandling:       promhttp.ContinueOnError,
		MaxRequestsInFlight: maxRequestsInFlight,
	}

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(prometheus.Gatherers{prometheus.DefaultGatherer, gatherer}, opts))
	mux.Handle("GET /metrics/daemons", promhttp.HandlerFor(prometheus.GathererFunc(gatherer.GatherDaemons), opts))
	return &Server{
		server: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       idleTimeout,
		},
		listener: listener,
	}, nil
}

// Serve serves /metrics and /metrics/daemons until Close is called or serving
// fails.
func (s *Server) Serve() error {
	if err := s.server.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

// Close gracefully shuts down the HTTP server and closes its listener.
func (s *Server) Close() {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := s.server.Shutdown(shutdownCtx); err != nil {
		log.L.WithError(err).Warn("shut down metrics server")
	}

	if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.L.WithError(err).Warn("close metrics listener")
	}
}
