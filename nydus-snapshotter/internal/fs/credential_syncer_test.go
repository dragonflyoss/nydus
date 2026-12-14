/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	cgroupmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

func TestCredentialSyncer_syncDaemon(t *testing.T) {
	tests := []struct {
		name       string
		addr       string
		repository string
		mock       func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect     func(t *testing.T, p *credentialSyncer)
	}{
		{
			name:       "push changed credential",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), &registry.Reference{
					Name:       "registry.example.com/team/app",
					Registry:   "registry.example.com",
					Repository: "team/app",
				}).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
			},
		},
		{
			name:       "resolve credential against redirected server host from daemon config",
			addr:       "https://harbor.internal",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), &registry.Reference{
					Name:       "harbor.internal/team/app",
					Registry:   "harbor.internal",
					Repository: "team/app",
				}).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "skip unchanged credential",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "push rotated credential",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
				)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "push again after forget on daemon restart",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(2)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				p.deleteDaemon(daemonID(mockID))
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name: "forget daemon with missing config",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.daemons[daemonID(mockID)] = daemonSyncState{digest: sha256.Sum256([]byte(mockCredential))}
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				_, ok := p.daemons[daemonID(mockID)]
				assert.False(ok)
			},
		},
		{
			name: "skip invalid backend endpoint in daemon config",
			addr: "not-a-url",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "keep credential when none is left",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "skip unresolvable credential",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
		{
			name:       "ask a daemon without the auth route once per credential",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("404: %w", errdefs.ErrNotImplemented)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.Equal(total, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
			},
		},
		{
			name:       "send a credential the daemon rejects once",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("400: %w", errdefs.ErrInvalidArgument)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total, failure := testutil.ToFloat64(metrics.DaemonCredentialSyncCount), testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
				assert.Equal(failure+1, testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount))
			},
		},
		{
			name:       "skip a stopped daemon and forget what it was given",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
				)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).Return(fmt.Errorf("dial: %w", syscall.ECONNREFUSED)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.NotZero(p.daemons[daemonID(mockID)].digest)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				_, ok := p.daemons[daemonID(mockID)]
				assert.False(ok)
			},
		},
		{
			name:       "retry failed push",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total, failure := testutil.ToFloat64(metrics.DaemonCredentialSyncCount), testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount)
				assert.EqualError(p.syncDaemon(t.Context(), daemonID(mockID)), "foo")
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
				assert.Equal(failure+1, testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount))
				assert.Zero(p.daemons[daemonID(mockID)].digest)
			},
		},
		{
			name:       "push again after a push whose outcome is unknown",
			addr:       "https://registry.example.com",
			repository: "team/app",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
				)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
				assert.EqualError(p.syncDaemon(t.Context(), daemonID(mockID)), "foo")
				assert.NoError(p.syncDaemon(t.Context(), daemonID(mockID)))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			cg := cgroupmocks.NewMockCgroup(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			tc.mock(keychain.EXPECT(), client.EXPECT())

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			if tc.addr != "" {
				runtimeDir := cfg.DaemonRuntimeDir(mockID)
				if !assert.NoError(t, os.MkdirAll(runtimeDir, 0o700)) {
					t.FailNow()
				}

				nydusConfig := cfg.NewNydusConfig(tc.addr, tc.repository, false, nil)
				if !assert.NoError(t, nydusConfig.Save(filepath.Join(runtimeDir, "config.yaml"))) {
					t.FailNow()
				}
			}

			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(cfg)

			p := newCredentialSyncer(&cfgPtr, keychain, cg, kmutex.New(), func(string) nydusd.Client { return client })
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestCredentialSyncer_dequeueDaemon(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect func(t *testing.T, p *credentialSyncer)
	}{
		{
			name: "forget a daemon that was pushed to",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.Add(daemonID(mockID))
				assert.True(p.dequeueDaemon(t.Context()))
				assert.Zero(p.queue.NumRequeues(daemonID(mockID)))
				assert.Zero(p.queue.Len())
			},
		},
		{
			name: "queue a daemon whose push failed again",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.Add(daemonID(mockID))
				assert.True(p.dequeueDaemon(t.Context()))
				assert.Equal(1, p.queue.NumRequeues(daemonID(mockID)))
			},
		},
		{
			name: "stop once the queue shuts down",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.ShutDown()
				assert.False(p.dequeueDaemon(t.Context()))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			cg := cgroupmocks.NewMockCgroup(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			tc.mock(keychain.EXPECT(), client.EXPECT())

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			runtimeDir := cfg.DaemonRuntimeDir(mockID)
			if !assert.NoError(t, os.MkdirAll(runtimeDir, 0o700)) {
				t.FailNow()
			}

			nydusConfig := cfg.NewNydusConfig("https://registry.example.com", "team/app", false, nil)
			if !assert.NoError(t, nydusConfig.Save(filepath.Join(runtimeDir, "config.yaml"))) {
				t.FailNow()
			}

			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(cfg)

			p := newCredentialSyncer(&cfgPtr, keychain, cg, kmutex.New(), func(string) nydusd.Client { return client })
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestCredentialSyncer_enqueueDaemons(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(cg *cgroupmocks.MockCgroupMockRecorder)
		expect func(t *testing.T, p *credentialSyncer)
	}{
		{
			name: "queue every running daemon",
			mock: func(cg *cgroupmocks.MockCgroupMockRecorder) {
				cg.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{
					mockName:        cgroup.StateActive,
					mockOtherName:   cgroup.StateActive,
					mockPreheatName: cgroup.StateActive,
				}, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.Equal(2, p.queue.Len())
			},
		},
		{
			name: "queue a daemon once",
			mock: func(cg *cgroupmocks.MockCgroupMockRecorder) {
				cg.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(2)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.enqueueDaemons(t.Context())
				assert.Equal(1, p.queue.Len())
				id, _ := p.queue.Get()
				assert.Equal(daemonID(mockID), id)
			},
		},
		{
			name: "delete cached state of a daemon torn down since",
			mock: func(cg *cgroupmocks.MockCgroupMockRecorder) {
				cg.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				_, ok := p.daemons[daemonID(mockID)]
				assert.True(ok)
				_, ok = p.daemons[daemonID(mockOtherID)]
				assert.False(ok)
			},
		},
		{
			name: "cgroup list failure",
			mock: func(cg *cgroupmocks.MockCgroupMockRecorder) {
				cg.List(gomock.Any(), daemonNamePrefix).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.Equal(0, p.queue.Len())
				_, ok := p.daemons[daemonID(mockID)]
				assert.True(ok)
				_, ok = p.daemons[daemonID(mockOtherID)]
				assert.True(ok)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			cg := cgroupmocks.NewMockCgroup(ctl)
			tc.mock(cg.EXPECT())

			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(config.New())

			p := newCredentialSyncer(&cfgPtr, keychainmocks.NewMockKeychain(ctl), cg, kmutex.New(), nil)
			defer p.queue.ShutDown()
			p.daemons[daemonID(mockID)] = daemonSyncState{digest: sha256.Sum256([]byte(mockCredential))}
			p.daemons[daemonID(mockOtherID)] = daemonSyncState{digest: sha256.Sum256([]byte(mockCredential))}
			p.enqueueDaemons(t.Context())
			tc.expect(t, p)
		})
	}
}

func TestFileSystem_Run(t *testing.T) {
	keychainStarted := make(chan struct{})
	tests := []struct {
		name       string
		kubeSecret bool
		mock       func(k *keychainmocks.MockKeychainMockRecorder, cg *cgroupmocks.MockCgroupMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string)
		expect     func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error)
	}{
		{
			name:       "push the credentials the keychain reports changed",
			kubeSecret: true,
			mock: func(k *keychainmocks.MockKeychainMockRecorder, cg *cgroupmocks.MockCgroupMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				rotated := make(chan struct{})
				cg.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(2)
				k.Run(gomock.Any(), gomock.Any()).Do(func(ctx context.Context, onCredentialChange func()) {
					onCredentialChange()
					select {
					case <-rotated:
						onCredentialChange()
						<-ctx.Done()
					case <-ctx.Done():
					}
				}).Times(1)
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
				)
				gomock.InOrder(
					c.UpdateBasicAuth(gomock.Any(), mockCredential).DoAndReturn(func(context.Context, string) error {
						pushed <- mockCredential
						close(rotated)
						return nil
					}).Times(1),
					c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).DoAndReturn(func(context.Context, string) error {
						pushed <- mockRotatedCredential
						return nil
					}).Times(1),
				)
			},
			expect: func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error) {
				assert := assert.New(t)
				if !assert.Eventually(func() bool { return len(pushed) == 2 }, 5*time.Second, 10*time.Millisecond) {
					return
				}

				cancel()
				assert.NoError(<-done)
				assert.Equal(mockCredential, <-pushed)
				assert.Equal(mockRotatedCredential, <-pushed)
			},
		},
		{
			name:       "push nothing while the keychain reports no change",
			kubeSecret: true,
			mock: func(k *keychainmocks.MockKeychainMockRecorder, cg *cgroupmocks.MockCgroupMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				k.Run(gomock.Any(), gomock.Any()).Do(func(ctx context.Context, _ func()) {
					close(keychainStarted)
					<-ctx.Done()
				}).Times(1)
			},
			expect: func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error) {
				assert := assert.New(t)
				<-keychainStarted
				cancel()
				assert.NoError(<-done)
				assert.Empty(pushed)
			},
		},
		{
			name:       "stop when the keychain cannot watch",
			kubeSecret: true,
			mock: func(k *keychainmocks.MockKeychainMockRecorder, cg *cgroupmocks.MockCgroupMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				k.Run(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error) {
				assert := assert.New(t)
				assert.EqualError(<-done, "foo")
			},
		},
		{
			name: "leave the keychain alone without kube secret",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, cg *cgroupmocks.MockCgroupMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
			},
			expect: func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error) {
				assert := assert.New(t)
				assert.NoError(<-done)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			keychain := keychainmocks.NewMockKeychain(ctl)
			cg := cgroupmocks.NewMockCgroup(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			pushed := make(chan string, 2)
			tc.mock(keychain.EXPECT(), cg.EXPECT(), client.EXPECT(), pushed)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Keychain.KubeSecret.Enable = tc.kubeSecret
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))
			runtimeDir := cfg.DaemonRuntimeDir(mockID)
			if !assert.NoError(t, os.MkdirAll(runtimeDir, 0o700)) {
				t.FailNow()
			}

			nydusConfig := cfg.NewNydusConfig("https://registry.example.com", "team/app", false, nil)
			if !assert.NoError(t, nydusConfig.Save(filepath.Join(runtimeDir, "config.yaml"))) {
				t.FailNow()
			}

			f := &fileSystem{
				cgroup:          cg,
				keychain:        keychain,
				driver:          drivermocks.NewMockDriver(ctl),
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.cgroup)
			if tc.kubeSecret {
				f.credentialSyncer = newCredentialSyncer(&f.cfg, f.keychain, f.cgroup, f.daemonLocker, f.newDaemonClient)
			}
			t.Cleanup(f.Close)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()

			tc.expect(t, pushed, cancel, done)
			ctl.Finish()
		})
	}
}
