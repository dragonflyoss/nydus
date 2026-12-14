/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package sdnotify

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSocket(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, dir string)
	}{
		{
			name: "ready and watchdog datagrams update state",
			expect: func(t *testing.T, dir string) {
				assert := assert.New(t)
				path := filepath.Join(dir, "notify")
				socket, err := Listen(path)
				if !assert.NoError(err) {
					t.FailNow()
				}
				defer func() {
					assert.NoError(socket.Close())
				}()

				info, err := os.Stat(path)
				if assert.NoError(err) {
					assert.Equal(os.FileMode(0o600), info.Mode().Perm())
				}

				initial := socket.LastWatchdogAt()
				assert.Contains(initial.String(), "m=+")

				conn, err := net.Dial("unixgram", path)
				if !assert.NoError(err) {
					t.FailNow()
				}
				defer conn.Close()

				_, err = conn.Write([]byte("READY=1\nWATCHDOG=1\nSTATUS=ok\n"))
				assert.NoError(err)

				select {
				case <-socket.Ready():
				case <-time.After(time.Second):
					t.FailNow()
				}

				assert.Eventually(func() bool {
					if socket.LastWatchdogAt().After(initial) {
						return true
					}
					_, _ = conn.Write([]byte("WATCHDOG=1\n"))
					return false
				}, time.Second, 10*time.Millisecond)
				assert.Contains(socket.LastWatchdogAt().String(), "m=+")
			},
		},
		{
			name: "listen replaces stale file and supports rebind after close",
			expect: func(t *testing.T, dir string) {
				assert := assert.New(t)
				path := filepath.Join(dir, "notify")
				if !assert.NoError(os.WriteFile(path, []byte("stale"), 0o600)) {
					t.FailNow()
				}

				first, err := Listen(path)
				if !assert.NoError(err) {
					t.FailNow()
				}

				assert.NoError(first.Close())
				assert.FileExists(path)

				second, err := Listen(path)
				if !assert.NoError(err) {
					t.FailNow()
				}

				conn, err := net.Dial("unixgram", path)
				if !assert.NoError(err) {
					t.FailNow()
				}
				defer conn.Close()

				_, err = conn.Write([]byte("READY=1"))
				assert.NoError(err)

				select {
				case <-second.Ready():
				case <-time.After(time.Second):
					t.FailNow()
				}

				assert.NoError(second.Close())
				assert.FileExists(path)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, t.TempDir())
		})
	}
}
