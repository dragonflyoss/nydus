/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package systemd runs daemon and preheat processes as transient systemd
// service units in a slice.
package systemd

import (
	"context"
	"errors"
	"strings"

	systemdutil "github.com/coreos/go-systemd/v22/util"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	internalsystemd "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// serviceSuffix is the systemd service unit suffix appended to process
	// names.
	serviceSuffix = ".service"
)

// shutdownBefore orders managed daemon units before containerd and kubelet so
// host shutdown stops containers before tearing down FUSE mounts.
var shutdownBefore = []string{"containerd.service", "kubelet.service"}

// systemd runs processes as transient systemd services in a slice.
//
// Example unit layout (slice = "system-nydusd.slice"):
//
//	system-nydusd.slice (MemoryMax, MemoryHigh, CPUQuota)
//	├── nydusd-a1b2c3....service          (Type=exec, Before=containerd.service kubelet.service)
//	└── nydusd-preheat-a1b2c3....service  (Type=exec, oneshot preheat worker)
type systemd struct {
	// client is the systemd D-Bus client.
	client internalsystemd.Systemd

	// slice is the parent slice, e.g. system-nydusd.slice.
	slice string
}

// New returns a cgroup.Cgroup backed by systemd transient services in slice,
// failing fast unless systemd is running and answers on D-Bus.
func New(ctx context.Context, slice string) (cgroup.Cgroup, error) {
	if !systemdutil.IsRunningSystemd() {
		return nil, errors.New("systemd is not running on this host")
	}

	client := internalsystemd.New()
	if err := client.Ping(ctx); err != nil {
		client.Close()
		return nil, err
	}

	return &systemd{
		client: client,
		slice:  slice,
	}, nil
}

// Start starts the process as a transient Type=exec service unit in the slice.
//
// Example (slice = "system-nydusd.slice", process.Name = "nydusd-a1b2c3..."):
//
//	D-Bus StartTransientUnit("nydusd-a1b2c3....service")
//	  ├─ Slice:          system-nydusd.slice
//	  ├─ Type:           exec (readiness arrives via NOTIFY_SOCKET, not D-Bus)
//	  ├─ ExecStart:      /opt/nydus-snapshotter/bin/current/nydus fuse --bootstrap ...
//	  ├─ Environment:    NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/a1b2c3.../notify,
//	  │                  WATCHDOG_USEC=180000000
//	  ├─ Before:         containerd.service, kubelet.service
//	  └─ Resources:      MemoryHigh, CPUQuota, LimitNOFILE, OOMScoreAdjust
func (s *systemd) Start(ctx context.Context, process *cgroup.Process) error {
	unit := &internalsystemd.Unit{
		Name:           s.unitName(process.Name),
		Slice:          s.slice,
		ExecStart:      process.Args,
		Environment:    process.Env,
		Before:         shutdownBefore,
		TimeoutStop:    cgroup.StopTimeout,
		OOMScoreAdjust: process.OOMScoreAdjust,
		LimitNOFILE:    process.LimitNOFILE,
		Resources:      s.toSystemdResources(process.Resources),
	}

	return s.client.StartTransientUnit(ctx, unit)
}

// Stop stops the transient service unit of name.
func (s *systemd) Stop(ctx context.Context, name string) error {
	return s.client.StopUnit(ctx, s.unitName(name))
}

// State returns the state of name, cgroup.StateInactive when unknown.
func (s *systemd) State(ctx context.Context, name string) (cgroup.State, error) {
	state, err := s.client.ActiveState(ctx, s.unitName(name))
	if err != nil {
		return "", err
	}

	return cgroup.State(state), nil
}

// List returns the state of every managed service unit in the slice whose name
// starts with prefix.
func (s *systemd) List(ctx context.Context, prefix string) (map[string]cgroup.State, error) {
	units, err := s.client.ListUnits(ctx, s.slice, prefix+"*"+serviceSuffix)
	if err != nil {
		return nil, err
	}

	states := make(map[string]cgroup.State, len(units))
	for name, state := range units {
		states[strings.TrimSuffix(name, serviceSuffix)] = cgroup.State(state)
	}

	return states, nil
}

// SetResources updates the cgroup limits of a running unit.
func (s *systemd) SetResources(ctx context.Context, name string, resources cgroup.Resources) error {
	return s.client.SetResources(ctx, s.unitName(name), s.toSystemdResources(resources))
}

// SetParentResources creates or updates the parent slice's limits.
func (s *systemd) SetParentResources(ctx context.Context, resources cgroup.Resources) error {
	return s.client.StartSlice(ctx, s.slice, s.toSystemdResources(resources))
}

// ParentMemoryUsage returns memory.current of the parent slice.
func (s *systemd) ParentMemoryUsage(ctx context.Context) (uint64, error) {
	return s.client.MemoryCurrent(ctx, s.slice)
}

// Close closes the D-Bus connection without stopping managed units.
func (s *systemd) Close() {
	s.client.Close()
}

// unitName returns the systemd service unit name of a process name.
func (s *systemd) unitName(name string) string {
	return name + serviceSuffix
}

// toSystemdResources converts cgroup resources to systemd D-Bus resources.
func (s *systemd) toSystemdResources(resources cgroup.Resources) internalsystemd.Resources {
	return internalsystemd.Resources{
		MemoryMax:  resources.MemoryMax,
		MemoryHigh: resources.MemoryHigh,
		CPUs:       resources.CPUs,
	}
}
