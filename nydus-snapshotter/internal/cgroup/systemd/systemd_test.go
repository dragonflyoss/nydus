/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package systemd

import (
	"context"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	internalsystemd "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
)

func TestSystemd_Start(t *testing.T) {
	tests := []struct {
		name    string
		process *cgroup.Process
		mock    func(m *systemdmocks.MockSystemdMockRecorder)
		expect  func(t *testing.T, err error)
	}{
		{
			name: "maps process to transient service unit",
			process: cgroup.NewProcess(
				"nydusd-ab",
				[]string{"/usr/local/bin/nydus", "fuse"},
				cgroup.NewResources(
					cgroup.WithMemoryHigh(1<<30),
					cgroup.WithCPUs(1.5),
				),
				cgroup.WithEnv("NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/ab/notify"),
				cgroup.WithOOMScoreAdjust(-999),
			),
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.StartTransientUnit(gomock.Any(), &internalsystemd.Unit{
					Name:           "nydusd-ab.service",
					Slice:          "system-nydusd.slice",
					ExecStart:      []string{"/usr/local/bin/nydus", "fuse"},
					Environment:    []string{"NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/ab/notify"},
					Before:         []string{"containerd.service", "kubelet.service"},
					TimeoutStop:    10 * time.Second,
					OOMScoreAdjust: -999,
					LimitNOFILE:    1048576,
					Resources: internalsystemd.Resources{
						MemoryHigh: 1 << 30,
						CPUs:       1.5,
					},
				}).Return(nil)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()

			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			cg := &systemd{
				client: mockSystemd,
				slice:  "system-nydusd.slice",
			}
			tc.expect(t, cg.Start(context.Background(), tc.process))
		})
	}
}

func TestSystemd_List(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		mock   func(m *systemdmocks.MockSystemdMockRecorder)
		expect func(t *testing.T, states map[string]cgroup.State, err error)
	}{
		{
			name:   "strips service suffix from listed units",
			prefix: "nydusd-",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), "system-nydusd.slice", "nydusd-*.service").Return(map[string]internalsystemd.ActiveState{
					"nydusd-aa.service": internalsystemd.ActiveStateActive,
					"nydusd-bb.service": internalsystemd.ActiveStateFailed,
				}, nil)
			},
			expect: func(t *testing.T, states map[string]cgroup.State, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]cgroup.State{
					"nydusd-aa": cgroup.StateActive,
					"nydusd-bb": cgroup.StateFailed,
				}, states)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()

			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			cg := &systemd{
				client: mockSystemd,
				slice:  "system-nydusd.slice",
			}
			states, err := cg.List(context.Background(), tc.prefix)
			tc.expect(t, states, err)
		})
	}
}

func TestSystemd_SetResources(t *testing.T) {
	tests := []struct {
		name      string
		resources cgroup.Resources
		mock      func(m *systemdmocks.MockSystemdMockRecorder)
		expect    func(t *testing.T, err error)
	}{
		{
			name:      "propagates not found error",
			resources: cgroup.NewResources(cgroup.WithMemoryHigh(2<<30), cgroup.WithCPUs(2)),
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.SetResources(gomock.Any(), "nydusd-ab.service", internalsystemd.Resources{MemoryHigh: 2 << 30, CPUs: 2}).Return(errdefs.ErrNotFound)
			},
			expect: func(t *testing.T, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()

			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			cg := &systemd{
				client: mockSystemd,
				slice:  "system-nydusd.slice",
			}
			tc.expect(t, cg.SetResources(context.Background(), "nydusd-ab", tc.resources))
		})
	}
}

func TestSystemd_LifecycleAndParent(t *testing.T) {
	eightGiB := uint64(8 << 30)
	tests := []struct {
		name   string
		mock   func(m *systemdmocks.MockSystemdMockRecorder)
		expect func(t *testing.T, cg cgroup.Cgroup)
	}{
		{
			name: "stop and state forward unit name with service suffix",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.StopUnit(gomock.Any(), "nydusd-ab.service").Return(nil)
				m.ActiveState(gomock.Any(), "nydusd-ab.service").Return(internalsystemd.ActiveStateActive, nil)
				m.Close()
			},
			expect: func(t *testing.T, cg cgroup.Cgroup) {
				assert := assert.New(t)
				assert.NoError(cg.Stop(context.Background(), "nydusd-ab"))
				state, err := cg.State(context.Background(), "nydusd-ab")
				assert.NoError(err)
				assert.Equal(cgroup.StateActive, state)
				cg.Close()
			},
		},
		{
			name: "set parent resources and read parent memory usage",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.StartSlice(gomock.Any(), "system-nydusd.slice", internalsystemd.Resources{
					MemoryMax:  &eightGiB,
					MemoryHigh: 6 << 30,
					CPUs:       4,
				}).Return(nil)
				m.MemoryCurrent(gomock.Any(), "system-nydusd.slice").Return(uint64(2<<30), nil)
			},
			expect: func(t *testing.T, cg cgroup.Cgroup) {
				assert := assert.New(t)
				assert.NoError(cg.SetParentResources(context.Background(), cgroup.NewResources(
					cgroup.WithMemoryMax(8<<30),
					cgroup.WithMemoryHigh(6<<30),
					cgroup.WithCPUs(4),
				)))
				usage, err := cg.ParentMemoryUsage(context.Background())
				assert.NoError(err)
				assert.Equal(uint64(2<<30), usage)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()

			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			cg := &systemd{
				client: mockSystemd,
				slice:  "system-nydusd.slice",
			}
			tc.expect(t, cg)
		})
	}
}
