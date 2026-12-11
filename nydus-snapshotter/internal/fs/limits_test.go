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

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kmutex"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
)

func TestFileSystem_ReloadConfig(t *testing.T) {
	tests := []struct {
		name   string
		usage  uint64
		mock   func(m *systemdmocks.MockSystemdMockRecorder, usage uint64)
		expect func(t *testing.T, f *fileSystem, err error)
	}{
		{
			name:  "apply limits",
			usage: 1 << 30,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				memoryMax := uint64(4 << 30)
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, systemd.Resources{MemoryMax: &memoryMax, MemoryHigh: 3 << 30, CPUs: 2}).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				m.SetResources(gomock.Any(), mockUnit, systemd.Resources{MemoryHigh: 1 << 30}).Return(nil).Times(1)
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				m.SetResources(gomock.Any(), mockUnit, gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "apply limits to preheat units",
			usage: 1 << 30,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive, mockPreheatUnit: systemd.ActiveStateActive}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{mockPreheatUnit: systemd.ActiveStateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockUnit, systemd.Resources{MemoryHigh: 1 << 30}).Return(nil).Times(1)
				m.SetResources(gomock.Any(), mockPreheatUnit, systemd.Resources{MemoryHigh: 1 << 30}).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "skip a unit unloaded after the listing",
			usage: 1 << 30,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{mockPreheatUnit: systemd.ActiveStateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockPreheatUnit, gomock.Any()).Return(fmt.Errorf("foo: %w", errdefs.ErrNotFound)).Times(1)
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name: "defer limits while the slice usage cannot be read",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(uint64(0), errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "defer limits while the slice cannot be started",
			usage: 1 << 30,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(errors.New("foo")).Times(1)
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.True(f.cgroupLimitsDeferred.Load())
			},
		},
		{
			name:  "leave a unit that is no daemon or preheat alone",
			usage: 1 << 30,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, gomock.Any()).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{mockUnit: systemd.ActiveStateActive, "nydusd-helper.service": systemd.ActiveStateActive}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{"nydusd-preheat-helper.service": systemd.ActiveStateActive}, nil).Times(1)
				m.SetResources(gomock.Any(), mockUnit, gomock.Any()).Return(nil).Times(1)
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, usage uint64) {
				m.MemoryCurrent(gomock.Any(), config.DefaultCgroupSlice).Return(usage, nil).Times(1)
				m.StartSlice(gomock.Any(), config.DefaultCgroupSlice, systemd.Resources{MemoryHigh: 3 << 30, CPUs: 2}).Return(nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(1)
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
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT(), tc.usage)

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

			next := *cfg
			next.Cgroup.MemoryMax = 4 << 30
			next.Cgroup.MemoryHigh = 3 << 30
			next.Cgroup.CPUs = 2
			next.Cgroup.Daemon.MemoryHigh = 1 << 30
			tc.expect(t, f, f.ReloadConfig(t.Context(), &next))
		})
	}
}
