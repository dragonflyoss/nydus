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

func TestPusher_pushCredential(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect func(t *testing.T, p *pusher)
	}{
		{
			name: "push changed credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				success := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultSuccess))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(success+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultSuccess)))
			},
		},
		{
			name: "skip unchanged credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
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
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockRotatedCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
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
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(2)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "count a daemon without the auth capability once per credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				without := *mockRecord
				without.Capabilities = nil
				s.GetDaemon(mockRecord.ChainID).Return(&without, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				unsupported := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(unsupported+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported)))
			},
		},
		{
			name: "retry a daemon that is not identified yet",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				starting := *mockRecord
				starting.Version, starting.Capabilities, starting.CreatedAt = "", nil, time.Now()
				s.GetDaemon(mockRecord.ChainID).Return(&starting, nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				unsupported := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported))
				assert.Error(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(unsupported, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported)))
				assert.Empty(p.pushed)
			},
		},
		{
			name: "push to a daemon recorded without its version",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				old := *mockRecord
				old.Version, old.Capabilities = "", nil
				s.GetDaemon(mockRecord.ChainID).Return(&old, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				success := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultSuccess))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(success+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultSuccess)))
			},
		},
		{
			name: "keep credential when none is left",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "forget removed record",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, fmt.Errorf("record: %w", errdefs.ErrNotFound)).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				p.pushed[mockRecord.ChainID] = pushRecord{}
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NotContains(p.pushed, mockRecord.ChainID)
			},
		},
		{
			name: "retry store failure",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.EqualError(p.pushCredential(t.Context(), mockRecord.ChainID), "foo")
			},
		},
		{
			name: "skip invalid image reference",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				invalid := *mockRecord
				invalid.ImageRef = mockInvalidRef
				s.GetDaemon(mockRecord.ChainID).Return(&invalid, nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "skip unresolvable credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
			},
		},
		{
			name: "ask a daemon without the auth route once per credential",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("404: %w", errdefs.ErrNotImplemented)).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				unsupported := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(unsupported+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultUnsupported)))
			},
		},
		{
			name: "send a credential the daemon rejects once",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(2)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("400: %w", errdefs.ErrInvalidArgument)).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				failure := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Equal(failure+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure)))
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
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockRotatedCredential).Return(fmt.Errorf("dial: %w", syscall.ECONNREFUSED)).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.Contains(p.pushed, mockRecord.ChainID)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.NotContains(p.pushed, mockRecord.ChainID)
			},
		},
		{
			name: "retry a daemon that is starting",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				starting := *mockRecord
				starting.CreatedAt = time.Now()
				s.GetDaemon(mockRecord.ChainID).Return(&starting, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(fmt.Errorf("dial: %w", syscall.ENOENT)).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				failure := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure))
				assert.ErrorIs(p.pushCredential(t.Context(), mockRecord.ChainID), syscall.ENOENT)
				assert.Equal(failure, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure)))
				assert.Empty(p.pushed)
			},
		},
		{
			name: "retry failed push",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				failure := testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure))
				assert.EqualError(p.pushCredential(t.Context(), mockRecord.ChainID), "foo")
				assert.Equal(failure+1, testutil.ToFloat64(metrics.AuthUpdatesTotal.WithLabelValues(metrics.ResultFailure)))
				assert.Empty(p.pushed)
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
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(2)
				c.UpdateAuth(gomock.Any(), mockRotatedCredential).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
				assert.EqualError(p.pushCredential(t.Context(), mockRecord.ChainID), "foo")
				assert.NoError(p.pushCredential(t.Context(), mockRecord.ChainID))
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

			p := newPusher(keychain, records, func(string) nydusd.Client { return client }, time.Minute)
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestPusher_processNextWorkItem(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder)
		expect func(t *testing.T, p *pusher)
	}{
		{
			name: "forget a daemon that was pushed to",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(mockRecord, nil).Times(1)
				k.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				c.UpdateAuth(gomock.Any(), mockCredential).Return(nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				p.queue.Add(mockRecord.ChainID)
				assert.True(p.processNextWorkItem(t.Context()))
				assert.Zero(p.queue.NumRequeues(mockRecord.ChainID))
				assert.Zero(p.queue.Len())
			},
		},
		{
			name: "queue a daemon whose push failed again",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
				s.GetDaemon(mockRecord.ChainID).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				p.queue.Add(mockRecord.ChainID)
				assert.True(p.processNextWorkItem(t.Context()))
				assert.Equal(1, p.queue.NumRequeues(mockRecord.ChainID))
			},
		},
		{
			name: "stop once the queue shuts down",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, s *storemocks.MockStoreMockRecorder, c *nydusdmocks.MockClientMockRecorder) {
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				p.queue.ShutDown()
				assert.False(p.processNextWorkItem(t.Context()))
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

			p := newPusher(keychain, records, func(string) nydusd.Client { return client }, time.Minute)
			defer p.queue.ShutDown()
			tc.expect(t, p)
		})
	}
}

func TestPusher_enqueue(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(s *storemocks.MockStoreMockRecorder)
		expect func(t *testing.T, p *pusher)
	}{
		{
			name: "queue every recorded daemon",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return([]*store.Daemon{mockRecord, mockOtherRecord}, nil).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.Equal(2, p.queue.Len())
			},
		},
		{
			name: "queue a daemon once",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return([]*store.Daemon{mockRecord}, nil).Times(2)
			},
			expect: func(t *testing.T, p *pusher) {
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
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.Contains(p.pushed, mockRecord.ChainID)
				assert.NotContains(p.pushed, mockOtherRecord.ChainID)
			},
		},
		{
			name: "store failure",
			mock: func(s *storemocks.MockStoreMockRecorder) {
				s.ListDaemons().Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, p *pusher) {
				assert := assert.New(t)
				assert.Equal(0, p.queue.Len())
				assert.Len(p.pushed, 2)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			records := storemocks.NewMockStore(ctl)
			tc.mock(records.EXPECT())

			p := newPusher(keychainmocks.NewMockKeychain(ctl), records, nil, time.Minute)
			defer p.queue.ShutDown()
			p.pushed[mockRecord.ChainID] = pushRecord{}
			p.pushed[mockOtherRecord.ChainID] = pushRecord{}
			p.enqueue()
			tc.expect(t, p)
		})
	}
}

func TestFileSystem_Run(t *testing.T) {
	tests := []struct {
		name       string
		kubeSecret bool
		mock       func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string)
		expect     func(t *testing.T, pushed <-chan string)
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
					c.UpdateAuth(gomock.Any(), mockCredential).DoAndReturn(func(context.Context, string) error {
						pushed <- mockCredential
						close(rotated)
						return nil
					}).Times(1),
					c.UpdateAuth(gomock.Any(), mockRotatedCredential).DoAndReturn(func(context.Context, string) error {
						pushed <- mockRotatedCredential
						return nil
					}).Times(1),
				)
			},
			expect: func(t *testing.T, pushed <-chan string) {
				assert := assert.New(t)
				if !assert.Eventually(func() bool { return len(pushed) == 2 }, 5*time.Second, 10*time.Millisecond) {
					return
				}

				assert.Equal(mockCredential, <-pushed)
				assert.Equal(mockRotatedCredential, <-pushed)
			},
		},
		{
			name:       "push nothing while the keychain reports no change",
			kubeSecret: true,
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
				k.Run(gomock.Any(), gomock.Any()).Times(1)
			},
			expect: func(t *testing.T, pushed <-chan string) {},
		},
		{
			name: "leave the keychain alone without kube secret",
			mock: func(k *keychainmocks.MockKeychainMockRecorder, c *nydusdmocks.MockClientMockRecorder, pushed chan<- string) {
			},
			expect: func(t *testing.T, pushed <-chan string) {},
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
				systemd:      systemdmocks.NewMockSystemd(ctl),
				store:        s,
				keychain:     keychain,
				hosts:        registry.NewHosts(""),
				driver:       drivermocks.NewMockDriver(ctl),
				newClient:    func(string) nydusd.Client { return client },
				daemonLocker: kmutex.New(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(f, cfg.Preheat.MaxConcurrentImages)

			record := *mockRecord
			assert.NoError(t, f.store.PutDaemon(&record))
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.Run(ctx)
			}()

			tc.expect(t, pushed)
			cancel()
			<-done
			ctl.Finish()
		})
	}
}
