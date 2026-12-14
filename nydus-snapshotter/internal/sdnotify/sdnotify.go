/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package sdnotify receives the sd_notify(3) states a daemon sends to
// $NOTIFY_SOCKET, so a process the snapshotter starts reports readiness and
// keep-alives the same way under every cgroup manager.
package sdnotify

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// stateReady is sent once a daemon finishes starting up.
	stateReady = "READY=1"

	// stateWatchdog is sent periodically to reset the watchdog deadline.
	stateWatchdog = "WATCHDOG=1"
)

// Socket receives sd_notify(3) datagrams sent by one daemon to $NOTIFY_SOCKET.
//
// Example socket: /run/nydus-snapshotter/nydusd/a1b2c3.../notify (0600)
//
//	nydus fuse (NOTIFY_SOCKET) ──▶ unixgram datagram
//	                                 ├─ "READY=1"    ──▶ close(ready)
//	                                 └─ "WATCHDOG=1" ──▶ lastWatchdogAt.Store(now)
type Socket struct {
	// conn is the bound unixgram socket.
	conn *net.UnixConn

	// ready is closed once READY=1 arrives.
	ready chan struct{}

	// lastWatchdogAt is when WATCHDOG=1 last arrived, initialized to the
	// Listen time. It carries a monotonic reading so wall clock steps never
	// make a daemon look hung.
	lastWatchdogAt atomic.Pointer[time.Time]

	// wg waits for the receive loop to exit on Close.
	wg sync.WaitGroup
}

// Listen replaces any stale socket file at path, binds a unixgram socket with
// mode 0600, and receives sd_notify states in the background until Close.
func Listen(path string) (*Socket, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale notify socket %s: %w", path, err)
	}

	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, fmt.Errorf("listen notify socket %s: %w", path, err)
	}

	if err := os.Chmod(path, 0o600); err != nil {
		// Best-effort cleanup, the chmod error is the one worth returning.
		_ = conn.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod notify socket %s: %w", path, err)
	}

	s := &Socket{
		conn:  conn,
		ready: make(chan struct{}),
	}
	now := time.Now()
	s.lastWatchdogAt.Store(&now)
	s.wg.Go(s.receive)

	return s, nil
}

// Ready returns a channel closed once READY=1 arrived.
func (s *Socket) Ready() <-chan struct{} {
	return s.ready
}

// LastWatchdogAt returns when WATCHDOG=1 last arrived, or the Listen time
// before the first keep-alive.
func (s *Socket) LastWatchdogAt() time.Time {
	return *s.lastWatchdogAt.Load()
}

// Close stops receiving and closes the socket descriptor, leaving the socket
// path on disk so a daemon exiting or restarting sees the runtime dir intact.
func (s *Socket) Close() error {
	err := s.conn.Close()
	s.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}

	return err
}

// receive reads datagrams until the socket is closed.
func (s *Socket) receive() {
	var (
		buf   [4096]byte
		ready bool
	)
	for {
		n, err := s.conn.Read(buf[:])
		if err != nil {
			return
		}

		for line := range strings.Lines(string(buf[:n])) {
			switch strings.TrimSpace(line) {
			case stateReady:
				if !ready {
					close(s.ready)
					ready = true
				}
			case stateWatchdog:
				now := time.Now()
				s.lastWatchdogAt.Store(&now)
			}
		}
	}
}
