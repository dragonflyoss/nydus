/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package cgroup

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestState_IsRunning(t *testing.T) {
	tests := []struct {
		name    string
		state   State
		running bool
	}{
		{
			name:    "active",
			state:   StateActive,
			running: true,
		},
		{
			name:    "activating",
			state:   StateActivating,
			running: true,
		},
		{
			name:    "deactivating",
			state:   StateDeactivating,
			running: false,
		},
		{
			name:    "inactive",
			state:   StateInactive,
			running: false,
		},
		{
			name:    "failed",
			state:   StateFailed,
			running: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			assert.Equal(tc.running, tc.state.IsRunning())
		})
	}
}

func TestState_IsStopped(t *testing.T) {
	tests := []struct {
		name    string
		state   State
		stopped bool
	}{
		{
			name:    "active",
			state:   StateActive,
			stopped: false,
		},
		{
			name:    "activating",
			state:   StateActivating,
			stopped: false,
		},
		{
			name:    "deactivating",
			state:   StateDeactivating,
			stopped: false,
		},
		{
			name:    "inactive",
			state:   StateInactive,
			stopped: true,
		},
		{
			name:    "failed",
			state:   StateFailed,
			stopped: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			assert.Equal(tc.stopped, tc.state.IsStopped())
		})
	}
}

func TestNewResources(t *testing.T) {
	zero := uint64(0)
	eightGiB := uint64(8 << 30)
	tests := []struct {
		name    string
		options []ResourceOption
		expect  Resources
	}{
		{
			name:   "defaults without options",
			expect: Resources{},
		},
		{
			name: "unlimited memory max",
			options: []ResourceOption{
				WithMemoryMax(0),
			},
			expect: Resources{
				MemoryMax: &zero,
			},
		},
		{
			name: "all options",
			options: []ResourceOption{
				WithMemoryMax(8 << 30),
				WithMemoryHigh(6 << 30),
				WithCPUs(4),
			},
			expect: Resources{
				MemoryMax:  &eightGiB,
				MemoryHigh: 6 << 30,
				CPUs:       4,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			assert.Equal(tc.expect, NewResources(tc.options...))
		})
	}
}

func TestNewProcess(t *testing.T) {
	tests := []struct {
		name      string
		proc      string
		args      []string
		resources Resources
		options   []ProcessOption
		expect    *Process
	}{
		{
			name:      "required fields only",
			proc:      "nydusd-ab",
			args:      []string{"/usr/local/bin/nydus", "fuse"},
			resources: NewResources(),
			expect: &Process{
				Name:        "nydusd-ab",
				Args:        []string{"/usr/local/bin/nydus", "fuse"},
				LimitNOFILE: defaultLimitNOFILE,
			},
		},
		{
			name:      "all options",
			proc:      "nydusd-ab",
			args:      []string{"/usr/local/bin/nydus", "fuse"},
			resources: NewResources(WithMemoryHigh(1<<30), WithCPUs(1.5)),
			options: []ProcessOption{
				WithEnv("NOTIFY_SOCKET=/run/notify", "WATCHDOG_USEC=30000000"),
				WithOOMScoreAdjust(-999),
			},
			expect: &Process{
				Name:           "nydusd-ab",
				Args:           []string{"/usr/local/bin/nydus", "fuse"},
				Env:            []string{"NOTIFY_SOCKET=/run/notify", "WATCHDOG_USEC=30000000"},
				OOMScoreAdjust: -999,
				LimitNOFILE:    defaultLimitNOFILE,
				Resources: Resources{
					MemoryHigh: 1 << 30,
					CPUs:       1.5,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			assert.Equal(tc.expect, NewProcess(tc.proc, tc.args, tc.resources, tc.options...))
		})
	}
}
