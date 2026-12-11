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
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"gopkg.in/yaml.v3"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
)

var (
	mockID = strings.Repeat("ab", 32)

	mockChainID = "sha256:" + mockID

	mockUnit = "nydusd-" + mockID + ".service"

	mockOtherID = strings.Repeat("cd", 32)

	mockOtherUnit = "nydusd-" + mockOtherID + ".service"

	mockInvalidRef = "Registry.example.com/APP"

	mockCredential = "dXNlcjpwYXNz"

	mockRotatedCredential = "dXNlcjpyb3RhdGVk"

	mockDaemonInfo = &nydusd.Daemon{
		Version:   "3.0.0",
		GitCommit: "1a2b3c4d5",
		PID:       42,
	}

	mockRecord = &store.Daemon{
		ChainID:    mockChainID,
		State:      store.DaemonStateRunning,
		ImageRef:   "registry.example.com/team/app",
		Unit:       mockUnit,
		SocketPath: "/run/nydus-snapshotter/nydusd/ab.sock",
		CreatedAt:  time.Unix(1700000000, 0).UTC(),
		Version:    "3.0.0",
	}

	mockOtherRecord = &store.Daemon{
		ChainID:    "sha256:" + mockOtherID,
		State:      store.DaemonStateRunning,
		ImageRef:   "registry.example.com/team/other",
		Unit:       mockOtherUnit,
		SocketPath: "/run/nydus-snapshotter/nydusd/cd.sock",
		CreatedAt:  time.Unix(1700000000, 0).UTC(),
		Version:    "3.0.0",
	}

	mockBlobID = strings.Repeat("aa", 32)

	mockOtherBlobID = strings.Repeat("bb", 32)

	mockImageRef = "registry.example.com/team/app:v1-nydus-v3"

	mockRootFS = fstest.MapFS{
		"nydus":                               {Mode: 0o755},
		"bootstrap/fs/image/" + bootstrapFile: {Data: []byte("boot"), Mode: 0o644},
		"bootstrap/fs/image/" + mockBlobID + config.CacheBlobMetaSuffix: {Data: []byte("meta"), Mode: 0o644},
	}

	mockUsed = func(context.Context) (map[string]struct{}, error) {
		return map[string]struct{}{mockChainID: {}}, nil
	}

	mockUnused = func(context.Context) (map[string]struct{}, error) {
		return map[string]struct{}{}, nil
	}
)

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, cfg *config.Config)
		mock    func(m *systemdmocks.MockSystemdMockRecorder)
		expect  func(t *testing.T, cfg *config.Config, f FileSystem, err error)
	}{
		{
			name:    "start the slice and limit the daemons left running",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				memoryMax := uint64(8 << 30)
				gomock.InOrder(
					m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(uint64(math.MaxUint64), nil).Times(1),
					m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, systemd.Resources{MemoryMax: &memoryMax, MemoryHigh: 6 << 30, CPUs: 4}).Return(nil).Times(1),
					m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1),
					m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1),
					m.SetResources(gomock.Any(), mockUnit, systemd.Resources{MemoryHigh: 1 << 30, CPUs: 1}).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.(*fileSystem).cgroupLimitsDeferred.Load())
				for _, dir := range []string{cfg.CacheDir(), cfg.DaemonRootsDir(), cfg.DaemonRuntimesDir()} {
					info, err := os.Stat(dir)
					assert.NoError(err)
					assert.Equal(os.ModeDir|0o700, info.Mode())
				}
			},
		},
		{
			name:    "defer memory max below the current usage while applying memory high and cpus",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(uint64(9<<30), nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, systemd.Resources{MemoryHigh: 6 << 30, CPUs: 4}).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(nil, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(nil, nil).Times(1)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(f.(*fileSystem).cgroupLimitsDeferred.Load())
			},
		},
		{
			name:    "retry daemon limits that fail on release",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(uint64(math.MaxUint64), nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(f.(*fileSystem).cgroupLimitsDeferred.Load())
			},
		},
		{
			name:    "slice that cannot be started",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(uint64(math.MaxUint64), nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.Nil(f)
			},
		},
		{
			name: "unsupported driver",
			prepare: func(t *testing.T, cfg *config.Config) {
				cfg.Nydusd.Driver = "virtiofs"
			},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, `unsupported driver "virtiofs"`)
				assert.Nil(f)
			},
		},
		{
			name: "dir that cannot be created",
			prepare: func(t *testing.T, cfg *config.Config) {
				assert.NoError(t, os.WriteFile(cfg.RootDir, nil, 0o644))
			},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "create "+cfg.CacheDir())
				assert.Nil(f)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			tc.prepare(t, cfg)

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f, err := New(t.Context(), cfg, mockSystemd, s, keychainmocks.NewMockKeychain(ctl), &sync.Mutex{})
			tc.expect(t, cfg, f, err)
		})
	}
}

func TestFileSystem_MountImage(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit])
		expect func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit])
	}{
		{
			name: "start a daemon",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, unit *systemd.Unit) error {
					started.Store(unit)
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				id := mockID
				starts, failures := testutil.ToFloat64(metrics.DaemonStartCount), testutil.ToFloat64(metrics.DaemonStartFailureCount)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(cfg.DaemonRootDir(id), "mnt"), mountpoint)
				assert.Equal(starts+1, testutil.ToFloat64(metrics.DaemonStartCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.DaemonStartFailureCount))

				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.Equal([]string{mockBlobID}, record.Blobs)
				assert.Equal(store.DaemonStateRunning, record.State)
				assert.Equal(config.DriverFUSE, record.Driver)
				assert.Equal(mockDaemonInfo.Version, record.Version)
				assert.FileExists(record.BootstrapPath)
				assert.FileExists(filepath.Join(cfg.CacheDir(), mockBlobID+config.CacheBlobMetaSuffix))
				blobs, err := f.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 1)
				assert.Equal(mockBlobID, blobs[0].ID)
				assert.Equal(uint64(1), blobs[0].UsageCount)
				assert.WithinDuration(time.Now(), blobs[0].UpdatedAt, time.Minute)

				rendered, err := os.ReadFile(filepath.Join(cfg.DaemonRuntimeDir(id), "config.yaml"))
				assert.NoError(err)
				assert.Contains(string(rendered), "auth: dXNlcjpwYXNz")
				assert.Contains(string(rendered), "repository: team/app")
				assert.Contains(string(rendered), "scope: all")
				info, err := os.Stat(filepath.Join(cfg.DaemonRuntimeDir(id), "config.yaml"))
				assert.NoError(err)
				assert.Equal(os.FileMode(0o644), info.Mode().Perm())

				unit := started.Load()
				assert.Equal(mockUnit, unit.Name)
				assert.Equal(config.DefaultCgroupSlice, unit.Slice)
				assert.Equal(cfg.Nydusd.Binary, unit.ExecStart[0])
				assert.Contains(unit.Before, "containerd.service")
				assert.True(unit.Notify)
				assert.Equal(cfg.Nydusd.MountTimeout, unit.TimeoutStart)
				assert.Equal(config.DefaultNydusdWatchdogTimeout, unit.Watchdog)
				assert.NotContains(strings.Join(unit.ExecStart, " "), mockCredential)
			},
		},
		{
			name: "reuse a ready daemon",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				assert.NoError(t, f.store.PutDaemon(&store.Daemon{
					ChainID: mockChainID,
					State:   store.DaemonStateRunning,
					Blobs:   []string{mockBlobID},
				}))
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(f.cfg.Load().DaemonRootDir(mockID), "mnt"), mountpoint)
			},
		},
		{
			name: "reuse a ready daemon with a missing store record",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(f.cfg.Load().DaemonRootDir(mockID), "mnt"), mountpoint)

				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.Equal(store.DaemonStateRunning, record.State)
				assert.Equal(mockImageRef, record.ImageRef)
				assert.Equal([]string{mockBlobID}, record.Blobs)
				assert.Equal(mockDaemonInfo.Version, record.Version)
				assert.False(record.CreatedAt.IsZero())
			},
		},
		{
			name: "reuse a ready daemon stuck in starting state",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				assert.NoError(t, f.store.PutDaemon(&store.Daemon{
					ChainID:   mockChainID,
					State:     store.DaemonStateStarting,
					ImageRef:  mockImageRef,
					Blobs:     []string{mockBlobID},
					CreatedAt: time.Unix(1_700_000_000, 0).UTC(),
				}))
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(f.cfg.Load().DaemonRootDir(mockID), "mnt"), mountpoint)

				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.Equal(store.DaemonStateRunning, record.State)
				assert.Equal(mockImageRef, record.ImageRef)
				assert.Equal([]string{mockBlobID}, record.Blobs)
				assert.Equal(mockDaemonInfo.Version, record.Version)
				assert.Equal(time.Unix(1_700_000_000, 0).UTC(), record.CreatedAt)
			},
		},
		{
			name: "refuse a daemon of another api version",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(nil, fmt.Errorf("GET /api/v1/daemon: %w", errdefs.ErrNotImplemented)).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrFailedPrecondition)
				assert.NotErrorIs(err, errdefs.ErrNotImplemented)
				assert.ErrorContains(err, "must be of one release")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "report a running daemon that does not answer as unavailable",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(errors.New("busy")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrUnavailable)
			},
		},
		{
			name: "fail fast before credentials sync",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(false).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				starts := testutil.ToFloat64(metrics.DaemonStartCount)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrUnavailable)
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
				assert.Equal(starts, testutil.ToFloat64(metrics.DaemonStartCount))
			},
		},
		{
			name: "fail fast on an invalid image reference",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				image.Ref = mockInvalidRef
				_, err := f.MountImage(t.Context(), image)
				assert.Error(err)
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "clean up a daemon that fails to start",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).Return(errors.New("job failed")).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				starts, failures := testutil.ToFloat64(metrics.DaemonStartCount), testutil.ToFloat64(metrics.DaemonStartFailureCount)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "job failed, see journalctl -u "+mockUnit)
				assert.Equal(starts+1, testutil.ToFloat64(metrics.DaemonStartCount))
				assert.Equal(failures+1, testutil.ToFloat64(metrics.DaemonStartFailureCount))
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "stop a daemon that reports ready without its mount",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "is not mounted")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "stop a daemon that reports ready without its api",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(errors.New("foo")).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "reported ready but is not: foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "bound the wait for another start of the image",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := *f.cfg.Load()
				cfg.Nydusd.MountTimeout = 100 * time.Millisecond
				f.cfg.Store(&cfg)
				id := mockID
				assert.NoError(f.daemonLocker.Lock(t.Context(), id))
				defer f.daemonLocker.Unlock(id)

				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, context.DeadlineExceeded)
				assert.ErrorContains(err, "lock daemon")
			},
		},
		{
			name: "start one daemon for concurrent mounts",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).DoAndReturn(func(context.Context, string) (systemd.ActiveState, error) {
					if mounted.Load() {
						return systemd.ActiveStateActive, nil
					}

					return systemd.ActiveStateInactive, nil
				}).AnyTimes()
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).AnyTimes()
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				var wg sync.WaitGroup
				errs := make(chan error, 50)
				for range 50 {
					wg.Go(func() {
						_, err := f.MountImage(t.Context(), image)
						errs <- err
					})
				}
				wg.Wait()
				close(errs)
				for err := range errs {
					assert.NoError(err)
				}
			},
		},
		{
			name: "fail only the mount whose request is done",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				assert.NoError(t, f.store.PutDaemon(mockRecord))
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				id := mockID
				assert.NoError(f.daemonLocker.Lock(t.Context(), id))

				done := make(chan error, 1)
				go func() {
					_, err := f.MountImage(t.Context(), image)
					done <- err
				}()

				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				_, err := f.MountImage(ctx, image)
				assert.ErrorIs(err, context.DeadlineExceeded)

				f.daemonLocker.Unlock(id)
				assert.NoError(<-done)
			},
		},
		{
			name: "invalid chain id",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				image.ChainID = "sha512:" + strings.Repeat("ab", 64)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "unit state cannot be read",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveState(""), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "wait for unit "+mockUnit+" to settle: foo")
			},
		},
		{
			name: "request done while a running daemon is checked",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				mounted.Store(true)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateActive, nil).Times(1)
				mc.CheckHealth(gomock.Any()).DoAndReturn(func(ctx context.Context) error {
					<-ctx.Done()
					return ctx.Err()
				}).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				_, err := f.MountImage(ctx, image)
				assert.ErrorIs(err, context.DeadlineExceeded)
				assert.ErrorContains(err, "check daemon "+mockUnit)
				assert.NotErrorIs(err, errdefs.ErrUnavailable)
			},
		},
		{
			name: "stale mount that cannot be detached",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				gomock.InOrder(
					md.Unmount(gomock.Any()).Return(errors.New("foo")).Times(1),
					ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "stale api socket that cannot be removed",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				socket := f.cfg.Load().DaemonSocketPath(mockID)
				assert.NoError(os.MkdirAll(filepath.Join(socket, "child"), 0o700))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "remove stale api socket")
				assert.NoDirExists(socket)
			},
		},
		{
			name: "daemon dir that cannot be created",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				dir := cfg.DaemonRuntimeDir(mockID)
				assert.NoError(os.MkdirAll(filepath.Dir(dir), 0o700))
				assert.NoError(os.WriteFile(dir, nil, 0o644))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "create "+dir)
				assert.NoDirExists(cfg.DaemonRootDir(mockID))
			},
		},
		{
			name: "bootstrap layer without a bootstrap",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				assert.NoError(os.Remove(filepath.Join(image.SnapshotFSDir, "image", bootstrapFile)))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, os.ErrNotExist)
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "record that cannot be written",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				assert.NoError(f.store.Close())
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "record daemon")
			},
		},
		{
			name: "credential that cannot be resolved",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "resolve credential of")
				assert.NoFileExists(filepath.Join(f.cfg.Load().DaemonRuntimeDir(mockID), "config.yaml"))
			},
		},
		{
			name: "nydus binary that is missing",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.Remove(cfg.Nydusd.Binary))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "resolve nydus binary")
				assert.NoDirExists(cfg.DaemonRuntimeDir(mockID))
			},
		},
		{
			name: "stop a daemon that cannot be identified after its start",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "get daemon "+mockUnit+": foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "report the start failure when the cleanup fails too",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).Return(errors.New("job failed")).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "job failed")
				assert.NotContains(err.Error(), "foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name: "blob cache dir that is gone",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				assert.NoError(os.Remove(f.cfg.Load().CacheDir()))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "link ")
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "apply the limits of a config reloaded while the daemon started",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					cfg := *f.cfg.Load()
					cfg.Cgroup.Daemon.MemoryHigh = 2 << 30
					f.cfg.Store(&cfg)
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
				ms.SetResources(gomock.Any(), mockUnit, systemd.Resources{MemoryHigh: 2 << 30}).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
			},
		},
		{
			name: "keep a daemon whose reloaded limits cannot be applied",
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[systemd.Unit]) {
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
				mk.Synced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				ms.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					cfg := *f.cfg.Load()
					f.cfg.Store(&cfg)
					mounted.Store(true)
					return nil
				}).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
				mc.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
				ms.SetResources(gomock.Any(), mockUnit, gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			keychain := keychainmocks.NewMockKeychain(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			var (
				mounted atomic.Bool
				started atomic.Pointer[systemd.Unit]
			)
			driver.EXPECT().Name().Return(config.DriverFUSE).AnyTimes()
			driver.EXPECT().Args(gomock.Any()).Return([]string{"fuse"}).AnyTimes()
			driver.EXPECT().Mounted(gomock.Any()).DoAndReturn(func(mountpoints ...string) (map[string]struct{}, error) {
				mountedMountpoints := make(map[string]struct{}, len(mountpoints))
				for _, mountpoint := range mountpoints {
					if mounted.Load() {
						mountedMountpoints[mountpoint] = struct{}{}
					}
				}

				return mountedMountpoints, nil
			}).AnyTimes()

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:         mockSystemd,
				store:           s,
				keychain:        keychain,
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
				gcLock:          &sync.Mutex{},
			}
			f.cfg.Store(cfg)
			image := &Image{ChainID: mockChainID, Ref: mockImageRef, SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"), PrefetchScope: "all"}

			tc.mock(mockSystemd.EXPECT(), keychain.EXPECT(), driver.EXPECT(), client.EXPECT(), f, &mounted, &started)
			tc.expect(t, f, image, &started)
		})
	}
}

func TestFileSystem_ReconcileDaemons(t *testing.T) {
	tests := []struct {
		name         string
		used         []ListUsedImagesFunc
		runtimeDir   bool
		deferred     bool
		unresponsive bool
		canceled     bool
		prepare      func(t *testing.T, f *fileSystem, d *daemon)
		mock         func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc)
		expect       func(t *testing.T, f *fileSystem, d *daemon, err error)
	}{
		{
			name: "stop an unused daemon",
			used: []ListUsedImagesFunc{mockUnused},
			prepare: func(t *testing.T, f *fileSystem, d *daemon) {
				d.metadata.Blobs = []string{mockBlobID}
				assert.NoError(t, f.store.PutDaemon(d.metadata))
				assert.NoError(t, f.store.PutBlobs([]*store.Blob{{ID: mockBlobID, UsageCount: 2, UpdatedAt: time.Unix(1700000000, 0).UTC()}}))
			},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				gomock.InOrder(
					ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
				blob, err := f.store.GetBlob(mockBlobID)
				assert.NoError(err)
				assert.Equal(uint64(2), blob.UsageCount)
				assert.WithinDuration(time.Now(), blob.UpdatedAt, time.Minute)
			},
		},
		{
			name: "keep a used daemon without asking systemd again",
			used: []ListUsedImagesFunc{mockUsed},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name:       "keep the record of a used daemon that exited",
			used:       []ListUsedImagesFunc{mockUsed},
			runtimeDir: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.WithinDuration(time.Now(), record.FailedAt, time.Minute)
			},
		},
		{
			name: "record a used daemon that exited without counting users again",
			used: []ListUsedImagesFunc{mockUsed, func(context.Context) (map[string]struct{}, error) {
				return map[string]struct{}{}, errors.New("foo")
			}},
			runtimeDir: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.WithinDuration(time.Now(), record.FailedAt, time.Minute)
			},
		},
		{
			name: "keep the record of a used daemon gone with a reboot",
			used: []ListUsedImagesFunc{mockUsed},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.True(record.FailedAt.IsZero())
			},
		},
		{
			name:       "leave a used daemon that exited without a record",
			used:       []ListUsedImagesFunc{mockUsed},
			runtimeDir: true,
			prepare: func(t *testing.T, f *fileSystem, d *daemon) {
				assert.NoError(t, f.store.DeleteDaemon(mockChainID))
			},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateFailed}, nil).Times(2)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateFailed, nil).Times(2)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				exits := testutil.ToFloat64(metrics.DaemonUnexpectedExitCount)
				assert.NoError(f.ReconcileDaemons(t.Context(), mockUsed))
				assert.Equal(exits, testutil.ToFloat64(metrics.DaemonUnexpectedExitCount))
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "forget an unused daemon gone with a reboot",
			used: []ListUsedImagesFunc{mockUnused},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				gomock.InOrder(
					ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				_, err = f.store.GetDaemon(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name:       "count a used daemon that exited once across passes",
			used:       []ListUsedImagesFunc{mockUsed},
			runtimeDir: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(2)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveStateInactive, nil).Times(2)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				exits := testutil.ToFloat64(metrics.DaemonUnexpectedExitCount)
				record, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.NoError(f.ReconcileDaemons(t.Context(), mockUsed))
				assert.Equal(exits, testutil.ToFloat64(metrics.DaemonUnexpectedExitCount))
				released, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
				assert.Equal(record.FailedAt, released.FailedAt)
			},
		},
		{
			name: "report a used daemon that does not answer",
			used: []ListUsedImagesFunc{mockUsed},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(float64(1), testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name:         "stop reporting a used daemon that answers again",
			used:         []ListUsedImagesFunc{mockUsed},
			unresponsive: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Zero(testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name:         "stop reporting an unresponsive daemon that is gone",
			used:         []ListUsedImagesFunc{mockUnused},
			unresponsive: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				gomock.InOrder(
					ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Zero(testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name:     "retry deferred limits",
			used:     []ListUsedImagesFunc{mockUsed},
			deferred: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(2)
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				ms.SetResources(gomock.Any(), mockUnit, gomock.Any()).Return(nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:     "keep limits deferred while they fail",
			used:     []ListUsedImagesFunc{mockUsed},
			deferred: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(errors.New("foo")).Times(1)
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				mc.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name: "report a failing usage check",
			used: []ListUsedImagesFunc{func(context.Context) (map[string]struct{}, error) {
				return map[string]struct{}{}, errors.New("metadata unavailable")
			}},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "metadata unavailable")
			},
		},
		{
			name: "units cannot be listed",
			used: []ListUsedImagesFunc{mockUnused},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name: "records cannot be listed",
			used: []ListUsedImagesFunc{mockUnused},
			prepare: func(t *testing.T, f *fileSystem, d *daemon) {
				assert.NoError(t, f.store.Close())
			},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.Error(err)
			},
		},
		{
			name: "daemon state cannot be read",
			used: []ListUsedImagesFunc{mockUsed},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				ms.ActiveState(gomock.Any(), mockUnit).Return(systemd.ActiveState(""), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockUnit+": foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name: "keep a daemon a container took while the pass ran",
			used: []ListUsedImagesFunc{mockUnused, mockUsed},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name: "usage cannot be told under the lock of the daemon",
			used: []ListUsedImagesFunc{mockUnused, func(context.Context) (map[string]struct{}, error) {
				return map[string]struct{}{}, errors.New("foo")
			}},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockUnit+": foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name:     "pass that ended before the lock of the daemon",
			used:     []ListUsedImagesFunc{mockUnused},
			canceled: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name:         "pass that ended probes no daemon in use",
			used:         []ListUsedImagesFunc{mockUsed},
			canceled:     true,
			unresponsive: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.Equal(float64(1), testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name:         "pass that ended during a probe tells nothing about the daemon",
			used:         []ListUsedImagesFunc{mockUsed},
			unresponsive: true,
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				mc.CheckHealth(gomock.Any()).DoAndReturn(func(context.Context) error {
					cancel()
					return context.Canceled
				}).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.Equal(float64(1), testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name: "keep the record of a daemon that cannot be stopped",
			used: []ListUsedImagesFunc{mockUnused},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				ms.StopUnit(gomock.Any(), mockUnit).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockUnit+": foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
		{
			name: "keep the record of a daemon whose mount cannot be detached",
			used: []ListUsedImagesFunc{mockUnused},
			mock: func(ms *systemdmocks.MockSystemdMockRecorder, md *drivermocks.MockDriverMockRecorder, mc *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				ms.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				gomock.InOrder(
					ms.StopUnit(gomock.Any(), mockUnit).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(errors.New("foo")).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockUnit+": foo")
				_, err = f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			mounted := &atomic.Bool{}
			mounted.Store(true)
			driver.EXPECT().Name().Return(config.DriverFUSE).AnyTimes()
			driver.EXPECT().Args(gomock.Any()).Return([]string{"fuse"}).AnyTimes()
			driver.EXPECT().Mounted(gomock.Any()).DoAndReturn(func(mountpoints ...string) (map[string]struct{}, error) {
				mountedMountpoints := make(map[string]struct{}, len(mountpoints))
				for _, mountpoint := range mountpoints {
					if mounted.Load() {
						mountedMountpoints[mountpoint] = struct{}{}
					}
				}

				return mountedMountpoints, nil
			}).AnyTimes()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.mock(mockSystemd.EXPECT(), driver.EXPECT(), client.EXPECT(), cancel)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:         mockSystemd,
				store:           s,
				keychain:        keychainmocks.NewMockKeychain(ctl),
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
			}
			f.cfg.Store(cfg)

			id, err := daemonIDFromChainID(mockChainID)
			assert.NoError(t, err)
			if tc.unresponsive {
				metrics.UnresponsiveDaemonGauge.Set(1)
			}

			d := f.newDaemon(f.cfg.Load(), id)
			assert.NoError(t, f.store.PutDaemon(d.metadata))
			if tc.runtimeDir {
				assert.NoError(t, os.MkdirAll(d.runtimeDir, 0o700))
			}

			f.cgroupLimitsDeferred.Store(tc.deferred)
			if tc.prepare != nil {
				tc.prepare(t, f, d)
			}

			if tc.canceled {
				cancel()
			}

			calls := 0
			tc.expect(t, f, d, f.ReconcileDaemons(ctx, func(ctx context.Context) (map[string]struct{}, error) {
				calls++
				return tc.used[min(calls, len(tc.used))-1](ctx)
			}))
		})
	}
}

func TestFileSystem_MountImageReconcileDaemons(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, f *fileSystem, image *Image, starting chan struct{}, proceed chan struct{})
	}{
		{
			name: "keep a daemon a concurrent mount is starting",
			expect: func(t *testing.T, f *fileSystem, image *Image, starting chan struct{}, proceed chan struct{}) {
				assert := assert.New(t)
				mounted := make(chan error, 1)
				go func() {
					_, err := f.MountImage(t.Context(), image)
					mounted <- err
				}()

				<-starting
				released := make(chan error, 1)
				go func() {
					released <- f.ReconcileDaemons(t.Context(), func(context.Context) (map[string]struct{}, error) {
						return map[string]struct{}{mockChainID: {}}, nil
					})
				}()

				close(proceed)
				assert.NoError(<-mounted)
				assert.NoError(<-released)
				_, err := f.store.GetDaemon(mockChainID)
				assert.NoError(err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			keychain := keychainmocks.NewMockKeychain(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			var mounted atomic.Bool
			driver.EXPECT().Name().Return(config.DriverFUSE).AnyTimes()
			driver.EXPECT().Args(gomock.Any()).Return([]string{"fuse"}).AnyTimes()
			driver.EXPECT().Mounted(gomock.Any()).DoAndReturn(func(mountpoints ...string) (map[string]struct{}, error) {
				mountedMountpoints := make(map[string]struct{}, len(mountpoints))
				for _, mountpoint := range mountpoints {
					if mounted.Load() {
						mountedMountpoints[mountpoint] = struct{}{}
					}
				}

				return mountedMountpoints, nil
			}).AnyTimes()

			starting, proceed := make(chan struct{}), make(chan struct{})
			state := func(context.Context, string) (systemd.ActiveState, error) {
				if mounted.Load() {
					return systemd.ActiveStateActive, nil
				}

				return systemd.ActiveStateInactive, nil
			}
			mockSystemd.EXPECT().ActiveState(gomock.Any(), mockUnit).DoAndReturn(state).AnyTimes()
			mockSystemd.EXPECT().ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).DoAndReturn(func(ctx context.Context, _, _ string) (map[string]systemd.ActiveState, error) {
				active, err := state(ctx, mockUnit)
				return map[string]systemd.ActiveState{mockUnit: active}, err
			}).AnyTimes()
			mockSystemd.EXPECT().StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
				close(starting)
				<-proceed
				mounted.Store(true)
				return nil
			}).Times(1)
			mockSystemd.EXPECT().StopUnit(gomock.Any(), gomock.Any()).Times(0)
			keychain.EXPECT().Synced().Return(true).AnyTimes()
			keychain.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return("", nil).AnyTimes()
			driver.EXPECT().Unmount(gomock.Any()).Return(nil).AnyTimes()
			client.EXPECT().CheckHealth(gomock.Any()).Return(nil).AnyTimes()
			client.EXPECT().GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:         mockSystemd,
				store:           s,
				keychain:        keychain,
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
				gcLock:          &sync.Mutex{},
			}
			f.cfg.Store(cfg)
			image := &Image{ChainID: mockChainID, Ref: mockImageRef, SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"), PrefetchScope: "all"}

			tc.expect(t, f, image, starting, proceed)
		})
	}
}

func TestFileSystem_ReconcileDaemonsConcurrent(t *testing.T) {
	tests := []struct {
		name   string
		count  int
		mock   func(m *systemdmocks.MockSystemdMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{})
		expect func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error)
	}{
		{
			name:  "stop unused daemons at once within the limit",
			count: 2 * maxConcurrentDaemons,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{}) {
				m.StopUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, string) error {
					stopping.Add(1)
					<-proceed
					return nil
				}).Times(len(ids))
			},
			expect: func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.EqualValues(maxConcurrentDaemons, stopping)
				records, err := f.store.ListDaemons()
				assert.NoError(err)
				assert.Empty(records)
			},
		},
		{
			name:  "report every daemon that fails to stop and stop the others",
			count: 3,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{}) {
				m.StopUnit(gomock.Any(), ids[0].Unit()).Return(errors.New("foo")).Times(1)
				m.StopUnit(gomock.Any(), ids[1].Unit()).Return(errors.New("bar")).Times(1)
				m.StopUnit(gomock.Any(), ids[2].Unit()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, fmt.Sprintf("reconcile %s: foo", ids[0].Unit()))
				assert.ErrorContains(err, fmt.Sprintf("reconcile %s: bar", ids[1].Unit()))
				records, err := f.store.ListDaemons()
				assert.NoError(err)
				assert.Len(records, 2)
				_, err = f.store.GetDaemon(ids[2].ChainID())
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctl := gomock.NewController(t)
				defer ctl.Finish()
				mockSystemd := systemdmocks.NewMockSystemd(ctl)
				driver := drivermocks.NewMockDriver(ctl)
				driver.EXPECT().Name().Return(config.DriverFUSE).AnyTimes()
				driver.EXPECT().Args(gomock.Any()).Return([]string{"fuse"}).AnyTimes()
				driver.EXPECT().Mounted(gomock.Any()).Return(nil, nil).AnyTimes()
				driver.EXPECT().Unmount(gomock.Any()).Return(nil).AnyTimes()

				ids := make([]daemonID, tc.count)
				units := make(map[string]systemd.ActiveState, tc.count)
				for i := range ids {
					id, err := daemonIDFromChainID(fmt.Sprintf("sha256:%064x", i))
					assert.NoError(t, err)
					ids[i] = id
					units[id.Unit()] = systemd.ActiveStateActive
				}

				stopping, proceed := &atomic.Int32{}, make(chan struct{})
				mockSystemd.EXPECT().ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(units, nil).Times(1)
				tc.mock(mockSystemd.EXPECT(), ids, stopping, proceed)

				root := t.TempDir()
				cfg := config.New()
				cfg.RootDir = filepath.Join(root, "lib")
				cfg.RuntimeDir = filepath.Join(root, "run")
				cfg.Registry.ConfigPath = ""
				cfg.Nydusd.Binary = filepath.Join(root, "nydus")
				cfg.Nydusd.MountTimeout = 2 * time.Second
				cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
				assert.NoError(t, os.CopyFS(root, mockRootFS))
				assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

				s, err := store.New(filepath.Join(root, "nydusd.db"))
				assert.NoError(t, err)
				t.Cleanup(func() { s.Close() })

				f := &fileSystem{
					systemd:         mockSystemd,
					store:           s,
					keychain:        keychainmocks.NewMockKeychain(ctl),
					driver:          driver,
					newDaemonClient: func(string) nydusd.Client { return nydusdmocks.NewMockClient(ctl) },
					daemonLocker:    kmutex.New(),
				}
				f.cfg.Store(cfg)

				for _, id := range ids {
					assert.NoError(t, f.store.PutDaemon(f.newDaemon(f.cfg.Load(), id).metadata))
				}

				released := make(chan error, 1)
				go func() {
					released <- f.ReconcileDaemons(t.Context(), mockUnused)
				}()

				synctest.Wait()
				blocked := stopping.Load()
				close(proceed)
				tc.expect(t, f, ids, blocked, <-released)
			})
		})
	}
}

func TestFileSystem_ListRunningBlobs(t *testing.T) {
	tests := []struct {
		name         string
		records      []*store.Daemon
		preheatBlobs []string
		closed       bool
		mock         func(m *systemdmocks.MockSystemdMockRecorder)
		expect       func(t *testing.T, blobs map[string]struct{}, err error)
	}{
		{
			name:    "blobs of every recorded daemon",
			records: []*store.Daemon{{ChainID: mockChainID, Unit: mockUnit, Blobs: []string{"aaaa", "bbbb"}}},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]struct{}{"aaaa": {}, "bbbb": {}}, blobs)
			},
		},
		{
			name:         "blobs of recorded daemons and active preheats",
			records:      []*store.Daemon{{ChainID: mockChainID, Unit: mockUnit, Blobs: []string{"aaaa"}}},
			preheatBlobs: []string{"bbbb", "cccc"},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]struct{}{"aaaa": {}, "bbbb": {}, "cccc": {}}, blobs)
			},
		},
		{
			name: "no blobs without records",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
		{
			name: "daemon running without a record",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrFailedPrecondition)
				assert.Nil(blobs)
			},
		},
		{
			name: "stopped unit without a record",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateFailed}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
		{
			name: "units cannot be listed",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.Nil(blobs)
			},
		},
		{
			name:    "records cannot be read",
			records: []*store.Daemon{{ChainID: mockChainID, Unit: mockUnit, Blobs: []string{"aaaa"}}},
			closed:  true,
			mock:    func(m *systemdmocks.MockSystemdMockRecorder) {},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.Error(err)
				assert.Nil(blobs)
			},
		},
		{
			name:    "unit that is no daemon",
			records: []*store.Daemon{{ChainID: mockChainID, Unit: mockUnit, Blobs: []string{"aaaa"}}},
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive, "nydusd-helper.service": systemd.ActiveStateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, blobs map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]struct{}{"aaaa": {}}, blobs)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:         mockSystemd,
				store:           s,
				keychain:        keychainmocks.NewMockKeychain(ctl),
				driver:          drivermocks.NewMockDriver(ctl),
				newDaemonClient: func(string) nydusd.Client { return nydusdmocks.NewMockClient(ctl) },
				daemonLocker:    kmutex.New(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.systemd, f.store, f.gcLock)
			if len(tc.preheatBlobs) > 0 {
				f.preheater.jobs[daemonID(mockOtherID)] = &Preheat{blobIDs: tc.preheatBlobs}
			}

			for _, record := range tc.records {
				assert.NoError(t, f.store.PutDaemon(record))
			}

			if tc.closed {
				assert.NoError(t, f.store.Close())
			}

			blobs, err := f.ListRunningBlobs(t.Context())
			tc.expect(t, blobs, err)
		})
	}
}

type mockLocker struct {
	locks   atomic.Int32
	unlocks atomic.Int32
	held    atomic.Bool
}

func (m *mockLocker) Lock() {
	m.locks.Add(1)
	m.held.Store(true)
}

func (m *mockLocker) Unlock() {
	m.held.Store(false)
	m.unlocks.Add(1)
}

func TestFileSystem_prepareDaemon_gcLock(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(t *testing.T, m *drivermocks.MockDriverMockRecorder, gcLock *mockLocker)
		expect func(t *testing.T, gcLock *mockLocker, err error)
	}{
		{
			name: "hold gc lock only while linking blob metas and recording daemon",
			mock: func(t *testing.T, m *drivermocks.MockDriverMockRecorder, gcLock *mockLocker) {
				m.Name().Return(config.DriverFUSE).AnyTimes()
				m.Unmount(gomock.Any()).DoAndReturn(func(string) error {
					assert.False(t, gcLock.held.Load())
					return nil
				}).Times(1)
			},
			expect: func(t *testing.T, gcLock *mockLocker, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(int32(1), gcLock.locks.Load())
				assert.Equal(int32(1), gcLock.unlocks.Load())
				assert.False(gcLock.held.Load())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			gcLock := &mockLocker{}
			mockDriver := drivermocks.NewMockDriver(ctl)
			tc.mock(t, mockDriver.EXPECT(), gcLock)

			f := &fileSystem{
				store:        s,
				driver:       mockDriver,
				daemonLocker: kmutex.New(),
				gcLock:       gcLock,
			}

			id, err := daemonIDFromChainID(mockChainID)
			assert.NoError(t, err)
			ref, err := registry.ParseReference(mockImageRef)
			assert.NoError(t, err)

			image := &Image{ChainID: mockChainID, Ref: mockImageRef, SnapshotFSDir: filepath.Join(root, "bootstrap", "fs")}
			tc.expect(t, gcLock, f.prepareDaemon(cfg, f.newDaemon(cfg, id), ref, image))
		})
	}
}

func TestFileSystem_writeDaemonConfig(t *testing.T) {
	tests := []struct {
		name          string
		cas           []string
		prefetchScope string
		mock          func(m *keychainmocks.MockKeychainMockRecorder)
		prepare       func(t *testing.T, hostDir string)
		expect        func(t *testing.T, d *daemon, written map[string]any, err error)
	}{
		{
			name:          "label prefetch scope and one ca",
			cas:           []string{"ca.crt"},
			prefetchScope: "none",
			expect: func(t *testing.T, d *daemon, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("none", written["prefetch"].(map[string]any)["scope"])
				tls := written["backend"].(map[string]any)["config"].(map[string]any)["http"].(map[string]any)["tls"].(map[string]any)
				caCerts := tls["ca_certs"].([]any)
				assert.Len(caCerts, 1)
				assert.Equal("ca.crt", filepath.Base(caCerts[0].(string)))
			},
		},
		{
			name: "configured prefetch scope and multiple cas",
			cas:  []string{"a.crt", "b.crt"},
			expect: func(t *testing.T, d *daemon, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(config.DefaultNydusdPrefetchScope, written["prefetch"].(map[string]any)["scope"])
				tls := written["backend"].(map[string]any)["config"].(map[string]any)["http"].(map[string]any)["tls"].(map[string]any)
				caCerts := tls["ca_certs"].([]any)
				assert.Len(caCerts, 2)
				assert.Equal("a.crt", filepath.Base(caCerts[0].(string)))
				assert.Equal("b.crt", filepath.Base(caCerts[1].(string)))
			},
		},
		{
			name: "registry host config that is invalid",
			mock: func(m *keychainmocks.MockKeychainMockRecorder) {},
			prepare: func(t *testing.T, hostDir string) {
				assert.NoError(t, os.WriteFile(filepath.Join(hostDir, "hosts.toml"), []byte("server = ["), 0o644))
			},
			expect: func(t *testing.T, d *daemon, written map[string]any, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "hosts.toml")
				assert.NoFileExists(d.configPath)
			},
		},
		{
			name: "credential resolved against redirected server host",
			mock: func(m *keychainmocks.MockKeychainMockRecorder) {
				m.Resolve(gomock.Any(), &registry.Reference{
					Name:       mockImageRef,
					Registry:   "harbor.internal:8443",
					Repository: "team/app",
				}).Return(mockCredential, nil).Times(1)
			},
			prepare: func(t *testing.T, hostDir string) {
				assert.NoError(t, os.WriteFile(filepath.Join(hostDir, registry.HostsFile), []byte(`server = "https://harbor.internal:8443/proxy"`), 0o644))
			},
			expect: func(t *testing.T, d *daemon, written map[string]any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				backendCfg := written["backend"].(map[string]any)["config"].(map[string]any)
				assert.Equal("https://harbor.internal:8443/proxy", backendCfg["addr"])
				assert.Equal(mockCredential, backendCfg["auth"])
			},
		},
		{
			name: "credential that cannot be resolved",
			mock: func(m *keychainmocks.MockKeychainMockRecorder) {
				m.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, d *daemon, written map[string]any, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "resolve credential of registry.example.com/team/app:v1-nydus-v3: foo")
				assert.NoFileExists(d.configPath)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			if tc.mock == nil {
				keychain.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
			} else {
				tc.mock(keychain.EXPECT())
			}

			driver := drivermocks.NewMockDriver(ctl)
			driver.EXPECT().Name().Return(config.DriverFUSE).AnyTimes()

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = t.TempDir()
			hostDir := filepath.Join(cfg.Registry.ConfigPath, "registry.example.com")
			assert.NoError(t, os.MkdirAll(hostDir, 0o755))
			if len(tc.cas) > 0 {
				var quoted []string
				for _, ca := range tc.cas {
					assert.NoError(t, os.WriteFile(filepath.Join(hostDir, ca), []byte(ca), 0o644))
					quoted = append(quoted, fmt.Sprintf("%q", ca))
				}

				hostsTOML := "ca = [" + strings.Join(quoted, ", ") + "]\n"
				assert.NoError(t, os.WriteFile(filepath.Join(hostDir, registry.HostsFile), []byte(hostsTOML), 0o644))
			}

			f := &fileSystem{
				keychain: keychain,
				driver:   driver,
			}

			ref, err := registry.ParseReference(mockImageRef)
			assert.NoError(t, err)
			id, err := daemonIDFromChainID(mockChainID)
			assert.NoError(t, err)
			d := f.newDaemon(cfg, id)
			assert.NoError(t, os.MkdirAll(d.runtimeDir, 0o700))
			if tc.prepare != nil {
				tc.prepare(t, hostDir)
			}

			err = f.writeDaemonConfig(t.Context(), cfg, d, ref, tc.prefetchScope)
			written := map[string]any{}
			if err == nil {
				data, readErr := os.ReadFile(d.configPath)
				assert.NoError(t, readErr)
				assert.NoError(t, yaml.Unmarshal(data, &written))
			}

			tc.expect(t, d, written, err)
		})
	}
}
