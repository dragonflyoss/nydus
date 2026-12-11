/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	storemocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store/mocks"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
)

func TestCredentialSyncer_syncDaemonCredential(t *testing.T) {
	tests := []struct {
		name               string
		registryConfigPath func(t *testing.T) string
		mock               func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect             func(t *testing.T, p *credentialSyncer)
	}{
		{
			name: "push changed credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
			},
		},
		{
			name: "resolve credential against redirected server host",
			registryConfigPath: func(t *testing.T) string {
				dir := t.TempDir()
				hostDir := filepath.Join(dir, "registry.example.com")
				assert.NoError(t, os.MkdirAll(hostDir, 0o755))
				assert.NoError(t, os.WriteFile(filepath.Join(hostDir, registry.HostsFile), []byte(`server = "https://harbor.internal"`), 0o644))
				return dir
			},
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), &registry.Reference{
					Name:       mockRecord.ImageRef + ":latest",
					Registry:   "harbor.internal",
					Repository: "team/app",
				}).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "skip unchanged credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "push rotated credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
				)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "push again to a restarted daemon",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				restarted := *mockRecord
				restarted.CreatedAt = mockRecord.CreatedAt.Add(time.Hour)
				gomock.InOrder(
					s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1),
					s.GetDaemon(mockRecord.ChainID).Return(&restarted, nil).Times(1),
				)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(2)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "retry a daemon that is still starting",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				starting := *mockRecord
				starting.State, starting.CreatedAt = store.DaemonStateStarting, time.Now()
				s.GetDaemon(mockRecord.ChainID).Return(&starting, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.Error(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(total, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.False(ok)
			},
		},
		{
			name: "push to a daemon whose state is not running",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				old := *mockRecord
				old.State = ""
				s.GetDaemon(mockRecord.ChainID).Return(&old, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
			},
		},
		{
			name: "keep credential when none is left",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "forget removed record",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, fmt.Errorf("record: %w", errdefs.ErrNotFound)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.synced.Store(mockRecord.ChainID, syncedCredential{})
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.False(ok)
			},
		},
		{
			name: "retry store failure",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.EqualError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID), "foo")
			},
		},
		{
			name: "skip invalid image reference",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				invalid := *mockRecord
				invalid.ImageRef = mockInvalidRef
				s.GetDaemon(mockRecord.ChainID).Return(&invalid, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "skip unresolvable credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "ask a daemon without the auth route once per credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("404: %w", errdefs.ErrNotImplemented)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.DaemonCredentialSyncCount)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(total, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
			},
		},
		{
			name: "send a credential the daemon rejects once",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("400: %w", errdefs.ErrInvalidArgument)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total, failure := testutil.ToFloat64(metrics.DaemonCredentialSyncCount), testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
				assert.Equal(failure+1, testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount))
			},
		},
		{
			name: "skip a stopped daemon and forget what it was given",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				gomock.InOrder(
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1),
					k.Resolve(gomock.Any(), gomock.Any()).Return(mockRotatedCredential, nil).Times(1),
				)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockRotatedCredential).Return(fmt.Errorf("dial: %w", syscall.ECONNREFUSED)).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.True(ok)
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				_, ok = p.synced.Load(mockRecord.ChainID)
				assert.False(ok)
			},
		},
		{
			name: "retry failed push",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				total, failure := testutil.ToFloat64(metrics.DaemonCredentialSyncCount), testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount)
				assert.EqualError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID), "foo")
				assert.Equal(total+1, testutil.ToFloat64(metrics.DaemonCredentialSyncCount))
				assert.Equal(failure+1, testutil.ToFloat64(metrics.DaemonCredentialSyncFailureCount))
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.False(ok)
			},
		},
		{
			name: "push again after a push whose outcome is unknown",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(3)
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
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
				assert.EqualError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID), "foo")
				assert.NoError(p.syncDaemonCredential(t.Context(), mockRecord.ChainID))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			records := storemocks.NewMockStore(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			tc.mock(keychain.EXPECT(), records.EXPECT(), client.EXPECT())

			var configPath string
			if tc.registryConfigPath != nil {
				configPath = tc.registryConfigPath(t)
			}

			p := newCredentialSyncer(keychain, records, registry.NewHosts(configPath), func(string) nydusd.Client { return client })
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestCredentialSyncer_processNext(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect func(t *testing.T, p *credentialSyncer)
	}{
		{
			name: "forget a daemon that was pushed to",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateBasicAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.Add(mockRecord.ChainID)
				assert.True(p.processNext(t.Context()))
				assert.Zero(p.queue.NumRequeues(mockRecord.ChainID))
				assert.Zero(p.queue.Len())
			},
		},
		{
			name: "queue a daemon whose push failed again",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.Add(mockRecord.ChainID)
				assert.True(p.processNext(t.Context()))
				assert.Equal(1, p.queue.NumRequeues(mockRecord.ChainID))
			},
		},
		{
			name: "stop once the queue shuts down",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.queue.ShutDown()
				assert.False(p.processNext(t.Context()))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			records := storemocks.NewMockStore(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			tc.mock(keychain.EXPECT(), records.EXPECT(), client.EXPECT())

			p := newCredentialSyncer(keychain, records, registry.NewHosts(""), func(string) nydusd.Client { return client })
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestCredentialSyncer_enqueue(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(s *storemocks.MockStoreMockRecorder)
		expect func(t *testing.T, p *credentialSyncer)
	}{
		{
			name: "queue every recorded daemon",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return([]*store.Daemon{mockRecord, mockOtherRecord}, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.Equal(2, p.queue.Len())
			},
		},
		{
			name: "queue a daemon once",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return([]*store.Daemon{mockRecord}, nil).Times(2)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				p.enqueue()
				assert.Equal(1, p.queue.Len())
				chainID, _ := p.queue.Get()
				assert.Equal(mockRecord.ChainID, chainID)
			},
		},
		{
			name: "forget what was pushed to a daemon torn down since",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return([]*store.Daemon{mockRecord}, nil).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.True(ok)
				_, ok = p.synced.Load(mockOtherRecord.ChainID)
				assert.False(ok)
			},
		},
		{
			name: "store failure",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *credentialSyncer) {
				assert := assert.New(t)
				assert.Equal(0, p.queue.Len())
				_, ok := p.synced.Load(mockRecord.ChainID)
				assert.True(ok)
				_, ok = p.synced.Load(mockOtherRecord.ChainID)
				assert.True(ok)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			records := storemocks.NewMockStore(ctl)
			tc.mock(records.EXPECT())

			p := newCredentialSyncer(keychainmocks.NewMockKeychain(ctl), records, registry.NewHosts(""), nil)
			defer p.queue.ShutDown()
			p.synced.Store(mockRecord.ChainID, syncedCredential{})
			p.synced.Store(mockOtherRecord.ChainID, syncedCredential{})
			p.enqueue()
			tc.expect(t, p)
		})
	}
}

func TestFileSystem_Run(t *testing.T) {
	keychainStarted := make(chan struct{})
	tests := []struct {
		name       string
		kubeSecret bool
		mock       func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string)
		expect     func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error)
	}{
		{
			name:       "push the credentials the keychain reports changed",
			kubeSecret: true,
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				rotated := make(chan struct{})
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
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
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
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				k.Run(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, pushed <-chan string, cancel context.CancelFunc, done <-chan error) {
				assert := assert.New(t)
				assert.EqualError(<-done, "foo")
			},
		},
		{
			name: "leave the keychain alone without kube secret",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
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
			client := nydusdmocks.NewMockClient(ctl)
			pushed := make(chan string, 2)
			tc.mock(keychain.EXPECT(), client.EXPECT(), pushed)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			cfg.Keychain.KubeSecret.Enable = tc.kubeSecret
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:         systemdmocks.NewMockSystemd(ctl),
				store:           s,
				keychain:        keychain,
				driver:          drivermocks.NewMockDriver(ctl),
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.systemd, f.store, f.gcLock)
			t.Cleanup(f.Close)

			record := *mockRecord
			assert.NoError(t, f.store.PutDaemon(&record))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()

			tc.expect(t, pushed, cancel, done)
			ctl.Finish()
		})
	}
}
