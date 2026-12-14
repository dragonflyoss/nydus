/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	cgroupmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
)

func TestFileSystem_ApplyConfig(t *testing.T) {
	tests := []struct {
		name   string
		usage  uint64
		mock   func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64)
		expect func(t *testing.T, f *fileSystem, err error)
	}{
		{
			name:  "apply limits",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				memoryMax := uint64(4 << 30)
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), cgroup.Resources{MemoryMax: &memoryMax, MemoryHigh: 3 << 30, CPUs: 2}).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				m.SetResources(gomock.Any(), mockName, cgroup.Resources{MemoryHigh: 1 << 30, CPUs: 1}).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer daemon limits that fail to apply",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				m.SetResources(gomock.Any(), mockName, gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "apply limits to preheat processes",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive, mockPreheatName: cgroup.StateActive}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{mockPreheatName: cgroup.StateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockName, cgroup.Resources{MemoryHigh: 1 << 30, CPUs: 1}).Return(nil).Times(1)
				m.SetResources(gomock.Any(), mockPreheatName, cgroup.Resources{MemoryHigh: 1 << 30, CPUs: 1}).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "skip a process gone after the listing",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{mockPreheatName: cgroup.StateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockPreheatName, gomock.Any()).Return(fmt.Errorf("foo: %w", errdefs.ErrNotFound)).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer limits while the preheats cannot be listed",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name: "defer limits while the parent memory usage cannot be read",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(uint64(0), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer limits while the parent resources cannot be set",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer limits while the daemons cannot be listed",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "leave a process that is no daemon or preheat alone",
			usage: 1 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{mockName: cgroup.StateActive, "nydusd-helper": cgroup.StateActive}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{"nydusd-preheat-helper": cgroup.StateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockName, gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer memory max below usage while applying memory high and cpus",
			usage: 5 << 30,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, usage uint64) {
				m.ParentMemoryUsage(gomock.Any()).Return(usage, nil).Times(1)
				m.SetParentResources(gomock.Any(), cgroup.Resources{MemoryHigh: 3 << 30, CPUs: 2}).Return(nil).Times(1)
				m.List(gomock.Any(), daemonNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			tc.mock(mockCgroup.EXPECT(), tc.usage)

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			f := &fileSystem{
				cgroup:          mockCgroup,
				keychain:        keychainmocks.NewMockKeychain(ctl),
				driver:          drivermocks.NewMockDriver(ctl),
				newDaemonClient: func(string) nydusd.Client { return nydusdmocks.NewMockClient(ctl) },
				daemonLocker:    kmutex.New(),
			}
			f.cfg.Store(cfg)
			f.preheater = newPreheater(&f.cfg, mockCgroup)

			next := *cfg
			next.Cgroup.MemoryMax = 4 << 30
			next.Cgroup.MemoryHigh = 3 << 30
			next.Cgroup.CPUs = 2
			next.Cgroup.Daemon.MemoryHigh = 1 << 30
			tc.expect(t, f, f.ApplyConfig(t.Context(), &next))
		})
	}
}
