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
	"net"
	"net/http"
	"net/http/httptest"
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
	"k8s.io/apimachinery/pkg/util/cache"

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
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/sdnotify"
)

var (
	mockID = strings.Repeat("ab", 32)

	mockChainID = "sha256:" + mockID

	mockName = daemonNamePrefix + mockID

	mockOtherID = strings.Repeat("cd", 32)

	mockOtherChainID = "sha256:" + mockOtherID

	mockOtherName = daemonNamePrefix + mockOtherID

	mockInvalidRef = "Registry.example.com/APP"

	mockCredential = "dXNlcjpwYXNz"

	mockRotatedCredential = "dXNlcjpyb3RhdGVk"

	mockDaemonInfo = &nydusd.Daemon{
		Version:   "3.0.0",
		GitCommit: "1a2b3c4d5",
		PID:       42,
	}

	mockBlobID = strings.Repeat("aa", 32)

	mockOtherBlobID = strings.Repeat("bb", 32)

	mockImageRef = "registry.example.com/team/app:v1-nydus-v3"

	mockOtherImageRef = "registry.example.com/team/other:v1-nydus-v3"

	mockRootFS = fstest.MapFS{
		"nydus":                               {Mode: 0o755},
		"bootstrap/fs/image/" + bootstrapFile: {Data: []byte("boot"), Mode: 0o644},
		"bootstrap/fs/image/" + mockBlobID + config.CacheBlobMetaSuffix: {Data: []byte("meta"), Mode: 0o644},
	}

	mockUsed = func(context.Context) (map[string]ImageState, error) {
		return map[string]ImageState{mockChainID: {Ref: mockImageRef, Used: true}}, nil
	}

	mockUnused = func(context.Context) (map[string]ImageState, error) {
		return map[string]ImageState{}, nil
	}
)

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, cfg *config.Config)
		mock    func(m *cgroupmocks.MockCgroupMockRecorder)
		expect  func(t *testing.T, cfg *config.Config, f FileSystem, err error)
	}{
		{
			name:    "configure parent cgroup, limit running daemons and rebind notify sockets",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				memoryMax := uint64(8 << 30)
				gomock.InOrder(
					m.ParentMemoryUsage(gomock.Any()).Return(uint64(math.MaxUint64), nil).Times(1),
					m.SetParentResources(gomock.Any(), cgroup.Resources{MemoryMax: &memoryMax, MemoryHigh: 6 << 30, CPUs: 4}).Return(nil).Times(1),
					m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1),
					m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1),
					m.SetResources(gomock.Any(), mockName, cgroup.Resources{MemoryHigh: 1 << 30, CPUs: 1}).Return(nil).Times(1),
					m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1),
					m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1),
				)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				fs := f.(*fileSystem)
				t.Cleanup(fs.Close)
				assert.False(fs.cgroupLimitsDeferred.Load())
				_, rebound := fs.notifySockets.Load(daemonID(mockID))
				assert.True(rebound)
				for _, dir := range []string{cfg.CacheDir(), cfg.DaemonRootsDir(), cfg.DaemonRuntimesDir(), cfg.PreheatRootsDir(), cfg.PreheatRuntimesDir()} {
					info, err := os.Stat(dir)
					assert.NoError(err)
					assert.Equal(os.ModeDir|0o700, info.Mode())
				}
			},
		},
		{
			name:    "defer memory max below the current usage while applying memory high and cpus",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.ParentMemoryUsage(gomock.Any()).Return(uint64(9<<30), nil).Times(1)
				m.SetParentResources(gomock.Any(), cgroup.Resources{MemoryHigh: 6 << 30, CPUs: 4}).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(nil, nil).Times(2)
				m.List(gomock.Any(), preheatNamePrefix).Return(nil, nil).Times(2)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				t.Cleanup(f.Close)
				assert.True(f.(*fileSystem).cgroupLimitsDeferred.Load())
			},
		},
		{
			name:    "retry daemon limits that fail on startup",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.ParentMemoryUsage(gomock.Any()).Return(uint64(math.MaxUint64), nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(nil, errors.New("foo")).Times(2)
				m.List(gomock.Any(), preheatNamePrefix).Return(nil, nil).Times(1)
			},
			expect: func(t *testing.T, cfg *config.Config, f FileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				t.Cleanup(f.Close)
				assert.True(f.(*fileSystem).cgroupLimitsDeferred.Load())
			},
		},
		{
			name:    "parent cgroup that cannot be configured",
			prepare: func(t *testing.T, cfg *config.Config) {},
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.ParentMemoryUsage(gomock.Any()).Return(uint64(math.MaxUint64), nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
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
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {},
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
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {},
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
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			tc.mock(mockCgroup.EXPECT())

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
			cfg.RuntimeDir = runtimeDir
			tc.prepare(t, cfg)

			f, err := New(t.Context(), cfg, mockCgroup, keychainmocks.NewMockKeychain(ctl))
			tc.expect(t, cfg, f, err)
		})
	}
}

func TestFileSystem_MountImage(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process])
		expect func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process])
	}{
		{
			name: "start a daemon",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, proc *cgroup.Process) error {
					started.Store(proc)
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				id := mockID
				starts, failures := testutil.ToFloat64(metrics.DaemonStartCount), testutil.ToFloat64(metrics.DaemonStartFailureCount)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(cfg.DaemonRootDir(id), "mnt"), mountpoint)
				assert.Equal(starts+1, testutil.ToFloat64(metrics.DaemonStartCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.DaemonStartFailureCount))

				assert.FileExists(filepath.Join(cfg.DaemonRootDir(id), bootstrapFile))
				metaPath := filepath.Join(cfg.CacheDir(), mockBlobID+config.CacheBlobMetaSuffix)
				assert.FileExists(metaPath)
				lockPath := filepath.Join(cfg.CacheDir(), mockBlobID+config.CacheGCLockSuffix)
				assert.FileExists(lockPath)
				lockInfo, err := os.Stat(lockPath)
				assert.NoError(err)
				assert.WithinDuration(time.Now(), lockInfo.ModTime(), time.Minute)

				configPath := filepath.Join(cfg.DaemonRuntimeDir(id), "config.yaml")
				rendered, err := os.ReadFile(configPath)
				assert.NoError(err)
				assert.Contains(string(rendered), "auth: dXNlcjpwYXNz")
				assert.Contains(string(rendered), "repository: team/app")
				assert.Contains(string(rendered), "scope: all")
				info, err := os.Stat(configPath)
				assert.NoError(err)
				assert.Equal(os.FileMode(0o600), info.Mode().Perm())

				proc := started.Load()
				assert.Equal(mockName, proc.Name)
				assert.Equal(cfg.Nydusd.Binary, proc.Args[0])
				assert.Contains(proc.Env, "NOTIFY_SOCKET="+cfg.DaemonNotifySocketPath(id))
				assert.Contains(proc.Env, fmt.Sprintf("WATCHDOG_USEC=%d", config.DefaultNydusdWatchdogTimeout.Microseconds()))
				assert.NotContains(strings.Join(proc.Args, " "), mockCredential)

				_, hasSocket := f.notifySockets.Load(daemonID(id))
				assert.True(hasSocket)
				refVal, hasRef := f.imageRefs.Load(mockChainID)
				assert.True(hasRef)
				assert.Equal(mockImageRef, refVal)
			},
		},
		{
			name: "reuse a ready daemon",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(filepath.Join(f.cfg.Load().DaemonRootDir(mockID), "mnt"), mountpoint)
			},
		},
		{
			name: "refuse a daemon of another api version",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.GetDaemon(gomock.Any()).Return(nil, fmt.Errorf("GET /api/v1/daemon: %w", errdefs.ErrNotImplemented)).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrFailedPrecondition)
				assert.NotErrorIs(err, errdefs.ErrNotImplemented)
				assert.ErrorContains(err, "must be of one release")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "report a running daemon that does not answer as unavailable",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(errors.New("busy")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrUnavailable)
			},
		},
		{
			name: "fail fast before credentials sync",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(false).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				image.Ref = mockInvalidRef
				_, err := f.MountImage(t.Context(), image)
				assert.Error(err)
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "clean up a daemon that fails to start",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Start(gomock.Any(), gomock.Any()).Return(errors.New("job failed")).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				starts, failures := testutil.ToFloat64(metrics.DaemonStartCount), testutil.ToFloat64(metrics.DaemonStartFailureCount)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "job failed, see "+f.cfg.Load().DaemonLogDir(mockID))
				assert.Equal(starts+1, testutil.ToFloat64(metrics.DaemonStartCount))
				assert.Equal(failures+1, testutil.ToFloat64(metrics.DaemonStartFailureCount))
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "fail immediately when daemon exits before ready",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(2)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Start(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "exited before ready")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "fail when daemon does not send ready within mount timeout",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				gomock.InOrder(
					mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1),
					mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).AnyTimes(),
				)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Start(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				cfg := *f.cfg.Load()
				cfg.Nydusd.MountTimeout = time.Second
				f.cfg.Store(&cfg)

				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "not ready within")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "stop a daemon that reports ready without its mount",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "is not mounted")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "bound the wait for another start of the image",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).DoAndReturn(func(context.Context, string) (cgroup.State, error) {
					if mounted.Load() {
						return cgroup.StateActive, nil
					}

					return cgroup.StateInactive, nil
				}).AnyTimes()
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).AnyTimes()
				client.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				image.ChainID = "sha512:" + strings.Repeat("ab", 64)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "process state cannot be read",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.State(""), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "wait for daemon "+mockName+" to settle: foo")
			},
		},
		{
			name: "request done while a running daemon is checked",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(1)
				client.CheckHealth(gomock.Any()).DoAndReturn(func(ctx context.Context) error {
					<-ctx.Done()
					return ctx.Err()
				}).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				_, err := f.MountImage(ctx, image)
				assert.ErrorIs(err, context.DeadlineExceeded)
				assert.ErrorContains(err, "check daemon "+mockName)
				assert.NotErrorIs(err, errdefs.ErrUnavailable)
			},
		},
		{
			name: "stale mount that cannot be detached",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				gomock.InOrder(
					md.Unmount(gomock.Any()).Return(errors.New("foo")).Times(1),
					mc.Stop(gomock.Any(), mockName).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "foo")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "stale api socket that cannot be removed",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				assert.NoError(os.Remove(filepath.Join(image.SnapshotFSDir, "image", bootstrapFile)))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "credential that cannot be resolved",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "resolve credential of")
				assert.NoFileExists(filepath.Join(f.cfg.Load().DaemonRuntimeDir(mockID), "config.yaml"))
			},
		},
		{
			name: "nydus binary that is missing",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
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
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.GetDaemon(gomock.Any()).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.EqualError(err, "get daemon "+mockName+": foo")
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "report the start failure when the cleanup fails too",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).Return(errors.New("job failed")).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorContains(err, "job failed")
				assert.NotContains(err.Error(), "foo")
				assert.DirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "blob cache dir that is gone",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				assert.NoError(os.Remove(f.cfg.Load().CacheDir()))
				_, err := f.MountImage(t.Context(), image)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
		{
			name: "apply the limits of a config reloaded while the daemon started",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					cfg := *f.cfg.Load()
					cfg.Cgroup.Daemon.MemoryHigh = 2 << 30
					f.cfg.Store(&cfg)
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
				mc.SetResources(gomock.Any(), mockName, cgroup.Resources{MemoryHigh: 2 << 30, CPUs: 1}).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
			},
		},
		{
			name: "keep a daemon whose reloaded limits cannot be applied",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mk.IsSynced().Return(true).Times(1)
				mk.Resolve(gomock.Any(), gomock.Any()).Return("", nil).Times(1)
				md.Unmount(gomock.Any()).Return(nil).Times(1)
				mc.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					cfg := *f.cfg.Load()
					f.cfg.Store(&cfg)
					mounted.Store(true)
					conn, err := net.Dial("unixgram", f.cfg.Load().DaemonNotifySocketPath(mockID))
					if err != nil {
						return err
					}
					defer conn.Close()

					_, err = conn.Write([]byte("READY=1"))
					return err
				}).Times(1)
				client.GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)
				mc.SetResources(gomock.Any(), mockName, gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				_, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.DirExists(f.cfg.Load().DaemonRootDir(mockID))
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name: "reuse a recently verified daemon across concurrent mounts without re-probing",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				want := filepath.Join(f.cfg.Load().DaemonRootDir(mockID), "mnt")

				var wg sync.WaitGroup
				errs := make(chan error, 100)
				for range 100 {
					wg.Go(func() {
						got, err := f.MountImage(t.Context(), image)
						if err == nil && got != want {
							err = fmt.Errorf("mountpoint = %q, want %q", got, want)
						}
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
			name: "re-verify a cached mountpoint once its cache ttl expires",
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, mk *keychainmocks.MockKeychainMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, f *fileSystem, mounted *atomic.Bool, started *atomic.Pointer[cgroup.Process]) {
				mounted.Store(true)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateActive, nil).Times(2)
				client.CheckHealth(gomock.Any()).Return(nil).Times(2)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				mountpoint, err := f.MountImage(t.Context(), image)
				assert.NoError(err)

				f.mountpointCache.Set(daemonID(mockID), mountpoint, -time.Second)

				got, err := f.MountImage(t.Context(), image)
				assert.NoError(err)
				assert.Equal(mountpoint, got)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			keychain := keychainmocks.NewMockKeychain(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			var (
				mounted atomic.Bool
				started atomic.Pointer[cgroup.Process]
			)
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
			runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
			cfg.RuntimeDir = runtimeDir
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			f := &fileSystem{
				cgroup:          mockCgroup,
				keychain:        keychain,
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
				mountpointCache: cache.NewExpiring(),
				tokenCache:      registry.NewTokenCache(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.cgroup)
			t.Cleanup(f.Close)
			image := &Image{ChainID: mockChainID, Ref: mockImageRef, SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"), PrefetchScope: "all"}

			tc.mock(mockCgroup.EXPECT(), keychain.EXPECT(), driver.EXPECT(), client.EXPECT(), f, &mounted, &started)
			tc.expect(t, f, image, &started)
		})
	}
}

func TestFileSystem_ReconcileDaemons(t *testing.T) {
	tests := []struct {
		name         string
		used         []ListImagesFunc
		runtimeDir   bool
		deferred     bool
		unresponsive bool
		canceled     bool
		prepare      func(t *testing.T, f *fileSystem, d *daemon)
		mock         func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc)
		expect       func(t *testing.T, f *fileSystem, d *daemon, err error)
	}{
		{
			name:       "stop an unused daemon and remove root dir last",
			used:       []ListImagesFunc{mockUnused},
			runtimeDir: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				gomock.InOrder(
					mc.Stop(gomock.Any(), mockName).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoDirExists(d.runtimeDir)
				assert.NoDirExists(d.rootDir)
			},
		},
		{
			name: "keep a used daemon and store image refs",
			used: []ListImagesFunc{mockUsed},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(d.rootDir)
				refVal, hasRef := f.imageRefs.Load(mockChainID)
				if assert.True(hasRef) {
					assert.Equal(mockImageRef, refVal)
				}
			},
		},
		{
			name:       "record a used daemon that exited, wipe runtime dir and keep root dir",
			used:       []ListImagesFunc{mockUsed},
			runtimeDir: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoDirExists(d.runtimeDir)
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "record a used daemon that exited without counting users again",
			used: []ListImagesFunc{mockUsed, func(context.Context) (map[string]ImageState, error) {
				return nil, errors.New("foo")
			}},
			runtimeDir: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoDirExists(d.runtimeDir)
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "do not count a used daemon gone with a reboot as unexpected exit",
			used: []ListImagesFunc{mockUsed},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "forget an unused daemon gone with a reboot",
			used: []ListImagesFunc{mockUnused},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				gomock.InOrder(
					mc.Stop(gomock.Any(), mockName).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(nil).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoDirExists(d.rootDir)
			},
		},
		{
			name:       "count a used daemon that exited once across passes",
			used:       []ListImagesFunc{mockUsed},
			runtimeDir: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(2)
				mc.State(gomock.Any(), mockName).Return(cgroup.StateInactive, nil).Times(2)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				exits := testutil.ToFloat64(metrics.DaemonUnexpectedExitCount)
				assert.NoError(f.ReconcileDaemons(t.Context(), mockUsed))
				assert.Equal(exits, testutil.ToFloat64(metrics.DaemonUnexpectedExitCount))
				assert.DirExists(d.rootDir)
			},
		},
		{
			name:       "stop a hung daemon past watchdog timeout and skip probing it",
			used:       []ListImagesFunc{mockUsed},
			runtimeDir: true,
			prepare: func(t *testing.T, f *fileSystem, d *daemon) {
				cfg := *f.cfg.Load()
				cfg.Nydusd.WatchdogTimeout = time.Millisecond
				f.cfg.Store(&cfg)

				socket, err := sdnotify.Listen(d.notifySocketPath)
				assert.NoError(t, err)
				f.notifySockets.Store(d.id, socket)
				time.Sleep(5 * time.Millisecond)
			},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoDirExists(d.runtimeDir)
				assert.DirExists(d.rootDir)
				_, ok := f.notifySockets.Load(d.id)
				assert.False(ok)
			},
		},
		{
			name: "report a used daemon that does not answer",
			used: []ListImagesFunc{mockUsed},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(float64(1), testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
				assert.DirExists(d.rootDir)
			},
		},
		{
			name:         "stop reporting a used daemon that answers again",
			used:         []ListImagesFunc{mockUsed},
			unresponsive: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Zero(testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name:         "stop reporting an unresponsive daemon that is gone",
			used:         []ListImagesFunc{mockUnused},
			unresponsive: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				gomock.InOrder(
					mc.Stop(gomock.Any(), mockName).Return(nil).Times(1),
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
			used:     []ListImagesFunc{mockUsed},
			deferred: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.ParentMemoryUsage(gomock.Any()).Return(uint64(math.MaxUint64), nil).Times(1)
				mc.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(2)
				mc.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				mc.SetResources(gomock.Any(), mockName, gomock.Any()).Return(nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:     "keep limits deferred while they fail",
			used:     []ListImagesFunc{mockUsed},
			deferred: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.ParentMemoryUsage(gomock.Any()).Return(uint64(math.MaxUint64), nil).Times(1)
				mc.SetParentResources(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				client.CheckHealth(gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name: "report a failing usage check",
			used: []ListImagesFunc{func(context.Context) (map[string]ImageState, error) {
				return nil, errors.New("metadata unavailable")
			}},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "metadata unavailable")
			},
		},
		{
			name: "daemons cannot be listed",
			used: []ListImagesFunc{mockUnused},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "daemon state cannot be read",
			used: []ListImagesFunc{mockUsed},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				mc.State(gomock.Any(), mockName).Return(cgroup.State(""), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockName+": foo")
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "keep a daemon a container took while the pass ran",
			used: []ListImagesFunc{mockUnused, mockUsed},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "usage cannot be told under the lock of the daemon",
			used: []ListImagesFunc{mockUnused, func(context.Context) (map[string]ImageState, error) {
				return nil, errors.New("foo")
			}},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockName+": foo")
				assert.DirExists(d.rootDir)
			},
		},
		{
			name:     "pass that ended before the lock of the daemon",
			used:     []ListImagesFunc{mockUnused},
			canceled: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.DirExists(d.rootDir)
			},
		},
		{
			name:         "pass that ended probes no daemon in use",
			used:         []ListImagesFunc{mockUsed},
			canceled:     true,
			unresponsive: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.Equal(float64(1), testutil.ToFloat64(metrics.UnresponsiveDaemonGauge))
			},
		},
		{
			name:         "pass that ended during a probe tells nothing about the daemon",
			used:         []ListImagesFunc{mockUsed},
			unresponsive: true,
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				client.CheckHealth(gomock.Any()).DoAndReturn(func(context.Context) error {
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
			name: "keep the root dir of a daemon that cannot be stopped",
			used: []ListImagesFunc{mockUnused},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				mc.Stop(gomock.Any(), mockName).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockName+": foo")
				assert.DirExists(d.rootDir)
			},
		},
		{
			name: "keep the root dir of a daemon whose mount cannot be detached",
			used: []ListImagesFunc{mockUnused},
			mock: func(mc *cgroupmocks.MockCgroupMockRecorder, md *drivermocks.MockDriverMockRecorder, client *nydusdmocks.MockClientMockRecorder, cancel context.CancelFunc) {
				mc.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				gomock.InOrder(
					mc.Stop(gomock.Any(), mockName).Return(nil).Times(1),
					md.Unmount(gomock.Any()).Return(errors.New("foo")).Times(1),
				)
			},
			expect: func(t *testing.T, f *fileSystem, d *daemon, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "reconcile "+mockName+": foo")
				assert.DirExists(d.rootDir)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			mounted := &atomic.Bool{}
			mounted.Store(true)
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
			tc.mock(mockCgroup.EXPECT(), driver.EXPECT(), client.EXPECT(), cancel)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
			cfg.RuntimeDir = runtimeDir
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			f := &fileSystem{
				cgroup:          mockCgroup,
				keychain:        keychainmocks.NewMockKeychain(ctl),
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
				mountpointCache: cache.NewExpiring(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.cgroup)
			t.Cleanup(f.Close)

			id, err := daemonIDFromChainID(mockChainID)
			assert.NoError(t, err)
			if tc.unresponsive {
				metrics.UnresponsiveDaemonGauge.Set(1)
			}

			d := f.newDaemon(f.cfg.Load(), id)
			assert.NoError(t, os.MkdirAll(d.rootDir, 0o700))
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

			var calls atomic.Int64
			tc.expect(t, f, d, f.ReconcileDaemons(ctx, func(ctx context.Context) (map[string]ImageState, error) {
				n := int(calls.Add(1))
				return tc.used[min(n, len(tc.used))-1](ctx)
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
					released <- f.ReconcileDaemons(t.Context(), mockUsed)
				}()

				close(proceed)
				assert.NoError(<-mounted)
				assert.NoError(<-released)
				assert.DirExists(f.cfg.Load().DaemonRootDir(mockID))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			keychain := keychainmocks.NewMockKeychain(ctl)
			driver := drivermocks.NewMockDriver(ctl)
			client := nydusdmocks.NewMockClient(ctl)
			var mounted atomic.Bool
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
			runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
			cfg.RuntimeDir = runtimeDir
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			starting, proceed := make(chan struct{}), make(chan struct{})
			state := func(context.Context, string) (cgroup.State, error) {
				if mounted.Load() {
					return cgroup.StateActive, nil
				}

				return cgroup.StateInactive, nil
			}
			mockCgroup.EXPECT().State(gomock.Any(), mockName).DoAndReturn(state).AnyTimes()
			mockCgroup.EXPECT().List(gomock.Any(), daemonNamePrefix).DoAndReturn(func(ctx context.Context, _ string) (map[string]cgroup.State, error) {
				active, err := state(ctx, mockName)
				return map[string]cgroup.State{mockName: active}, err
			}).AnyTimes()
			mockCgroup.EXPECT().Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
				close(starting)
				<-proceed
				mounted.Store(true)
				conn, err := net.Dial("unixgram", cfg.DaemonNotifySocketPath(mockID))
				if err != nil {
					return err
				}
				defer conn.Close()

				_, err = conn.Write([]byte("READY=1"))
				return err
			}).Times(1)
			mockCgroup.EXPECT().Stop(gomock.Any(), gomock.Any()).Times(0)
			keychain.EXPECT().IsSynced().Return(true).AnyTimes()
			keychain.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return("", nil).AnyTimes()
			driver.EXPECT().Unmount(gomock.Any()).Return(nil).AnyTimes()
			client.EXPECT().CheckHealth(gomock.Any()).Return(nil).AnyTimes()
			client.EXPECT().GetDaemon(gomock.Any()).Return(mockDaemonInfo, nil).Times(1)

			f := &fileSystem{
				cgroup:          mockCgroup,
				keychain:        keychain,
				driver:          driver,
				newDaemonClient: func(string) nydusd.Client { return client },
				daemonLocker:    kmutex.New(),
				mountpointCache: cache.NewExpiring(),
				tokenCache:      registry.NewTokenCache(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, f.cgroup)
			t.Cleanup(f.Close)
			image := &Image{ChainID: mockChainID, Ref: mockImageRef, SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"), PrefetchScope: "all"}

			tc.expect(t, f, image, starting, proceed)
		})
	}
}

func TestFileSystem_ReconcileDaemonsConcurrent(t *testing.T) {
	tests := []struct {
		name   string
		count  int
		mock   func(m *cgroupmocks.MockCgroupMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{})
		expect func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error)
	}{
		{
			name:  "stop unused daemons at once within the limit",
			count: 2 * maxConcurrentDaemons,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{}) {
				m.Stop(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, string) error {
					stopping.Add(1)
					<-proceed
					return nil
				}).Times(len(ids))
			},
			expect: func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.EqualValues(maxConcurrentDaemons, stopping)
				for _, id := range ids {
					assert.NoDirExists(f.cfg.Load().DaemonRootDir(string(id)))
				}
			},
		},
		{
			name:  "report every daemon that fails to stop and stop the others",
			count: 3,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, ids []daemonID, stopping *atomic.Int32, proceed <-chan struct{}) {
				m.Stop(gomock.Any(), ids[0].Name()).Return(errors.New("foo")).Times(1)
				m.Stop(gomock.Any(), ids[1].Name()).Return(errors.New("bar")).Times(1)
				m.Stop(gomock.Any(), ids[2].Name()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, ids []daemonID, stopping int32, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, fmt.Sprintf("reconcile %s: foo", ids[0].Name()))
				assert.ErrorContains(err, fmt.Sprintf("reconcile %s: bar", ids[1].Name()))
				assert.DirExists(f.cfg.Load().DaemonRootDir(string(ids[0])))
				assert.DirExists(f.cfg.Load().DaemonRootDir(string(ids[1])))
				assert.NoDirExists(f.cfg.Load().DaemonRootDir(string(ids[2])))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctl := gomock.NewController(t)
				defer ctl.Finish()
				mockCgroup := cgroupmocks.NewMockCgroup(ctl)
				driver := drivermocks.NewMockDriver(ctl)
				driver.EXPECT().Args(gomock.Any()).Return([]string{"fuse"}).AnyTimes()
				driver.EXPECT().Mounted(gomock.Any()).Return(nil, nil).AnyTimes()
				driver.EXPECT().Unmount(gomock.Any()).Return(nil).AnyTimes()

				ids := make([]daemonID, tc.count)
				states := make(map[string]cgroup.State, tc.count)
				for i := range ids {
					id, err := daemonIDFromChainID(fmt.Sprintf("sha256:%064x", i))
					assert.NoError(t, err)
					ids[i] = id
					states[id.Name()] = cgroup.StateActive
				}

				stopping, proceed := &atomic.Int32{}, make(chan struct{})
				mockCgroup.EXPECT().List(gomock.Any(), daemonNamePrefix).Return(states, nil).Times(1)
				tc.mock(mockCgroup.EXPECT(), ids, stopping, proceed)

				root := t.TempDir()
				cfg := config.New()
				cfg.RootDir = filepath.Join(root, "lib")
				runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
				cfg.RuntimeDir = runtimeDir
				cfg.Registry.ConfigPath = ""
				cfg.Nydusd.Binary = filepath.Join(root, "nydus")
				cfg.Nydusd.MountTimeout = 2 * time.Second
				assert.NoError(t, os.CopyFS(root, mockRootFS))
				assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

				f := &fileSystem{
					cgroup:          mockCgroup,
					keychain:        keychainmocks.NewMockKeychain(ctl),
					driver:          driver,
					newDaemonClient: func(string) nydusd.Client { return nydusdmocks.NewMockClient(ctl) },
					daemonLocker:    kmutex.New(),
					mountpointCache: cache.NewExpiring(),
				}
				f.cfg.Store(cfg)

				for _, id := range ids {
					assert.NoError(t, os.MkdirAll(cfg.DaemonRootDir(string(id)), 0o700))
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

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			runtimeDir, err := os.MkdirTemp("", "nr-*") //nolint:usetesting // t.TempDir is too long for a unix socket path
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(runtimeDir)) })
			cfg.RuntimeDir = runtimeDir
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
				keychain:   keychain,
				driver:     drivermocks.NewMockDriver(ctl),
				tokenCache: registry.NewTokenCache(),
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

func TestFileSystem_FetchToken(t *testing.T) {
	tests := []struct {
		name      string
		challenge string
		mock      func(m *keychainmocks.MockKeychainMockRecorder)
		expect    func(t *testing.T, f *fileSystem, repository string, render func(imageRef string) *config.NydusConfig, challenges *atomic.Int32)
	}{
		{
			name:      "daemons of one repository start with one token",
			challenge: `Bearer realm="%s/token"`,
			mock: func(m *keychainmocks.MockKeychainMockRecorder) {
				m.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).AnyTimes()
			},
			expect: func(t *testing.T, f *fileSystem, repository string, render func(imageRef string) *config.NydusConfig, challenges *atomic.Int32) {
				assert := assert.New(t)
				f.FetchToken(t.Context(), repository+":v1")
				f.FetchToken(t.Context(), repository+":v2")
				assert.Equal(int32(1), challenges.Load())

				assert.Equal("token", render(repository+":v1").Backend.Config.RegistryToken)
				nydusConfig := render(repository + ":v2")
				assert.Equal("token", nydusConfig.Backend.Config.RegistryToken)
				assert.Equal(mockCredential, nydusConfig.Backend.Config.Auth)
				assert.Empty(render(repository + "/other:v1").Backend.Config.RegistryToken)
			},
		},
		{
			name:      "registry with basic auth",
			challenge: `Basic realm="%s"`,
			mock: func(m *keychainmocks.MockKeychainMockRecorder) {
				m.Resolve(gomock.Any(), gomock.Any()).Return(mockCredential, nil).Times(2)
			},
			expect: func(t *testing.T, f *fileSystem, repository string, render func(imageRef string) *config.NydusConfig, challenges *atomic.Int32) {
				assert := assert.New(t)
				f.FetchToken(t.Context(), repository+":v1")
				assert.Equal(int32(1), challenges.Load())
				nydusConfig := render(repository + ":v1")
				assert.Empty(nydusConfig.Backend.Config.RegistryToken)
				assert.Equal(mockCredential, nydusConfig.Backend.Config.Auth)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			keychain := keychainmocks.NewMockKeychain(ctl)
			tc.mock(keychain.EXPECT())

			var challenges atomic.Int32
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
				challenges.Add(1)
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(tc.challenge, server.URL))
				w.WriteHeader(http.StatusUnauthorized)
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"token":"token","expires_in":7200}`))
			})

			cfg := config.New()
			f := &fileSystem{
				keychain:   keychain,
				tokenCache: registry.NewTokenCache(),
			}
			f.cfg.Store(cfg)

			render := func(imageRef string) *config.NydusConfig {
				ref, err := registry.ParseReference(imageRef)
				assert.NoError(t, err)
				d := &daemon{configPath: filepath.Join(t.TempDir(), "config.yaml")}
				assert.NoError(t, f.writeDaemonConfig(t.Context(), cfg, d, ref, ""))
				var nydusConfig config.NydusConfig
				assert.NoError(t, nydusConfig.Load(d.configPath))
				return &nydusConfig
			}

			tc.expect(t, f, server.Listener.Addr().String()+"/team/app", render, &challenges)
		})
	}
}
