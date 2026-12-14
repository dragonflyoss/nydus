/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/cgroup_mock.go -package mocks -source cgroup.go

// Package cgroup defines the process and cgroup interface for daemon and
// preheat processes.
package cgroup

import (
	"context"
	"time"
)

const (
	// StopTimeout is how long a stopping process may handle SIGTERM before
	// SIGKILL is sent.
	StopTimeout = 10 * time.Second

	// defaultLimitNOFILE is the default soft and hard open file limit of a
	// managed process, matching nydus-snapshotter-v3.service.
	defaultLimitNOFILE uint64 = 1048576
)

const (
	// StateActive is a running process.
	StateActive State = "active"

	// StateActivating is a starting process, reported by systemd only.
	StateActivating State = "activating"

	// StateDeactivating is a stopping process, reported by systemd only.
	StateDeactivating State = "deactivating"

	// StateInactive is a stopped or unknown process.
	StateInactive State = "inactive"

	// StateFailed is a process that exited with failure, reported by systemd
	// only.
	StateFailed State = "failed"
)

// State is the lifecycle state of a managed process.
type State string

// IsRunning reports whether the process runs or starts.
func (s State) IsRunning() bool {
	return s == StateActive || s == StateActivating
}

// IsStopped reports whether the process is down, cleanly or not.
func (s State) IsStopped() bool {
	return s == StateInactive || s == StateFailed
}

// Resources are the cgroup resource limits of a process or parent cgroup.
type Resources struct {
	// MemoryMax is memory.max in bytes: nil leaves the existing limit
	// unchanged, 0 removes the limit. Only the parent sets it because an OOM
	// kill breaks a FUSE mount.
	MemoryMax *uint64

	// MemoryHigh is memory.high in bytes, 0 for no limit.
	MemoryHigh uint64

	// CPUs is the CPU limit in cores, 0 for no limit.
	CPUs float64
}

// ResourceOption is a functional option for configuring Resources.
type ResourceOption func(r *Resources)

// WithMemoryMax sets memory.max in bytes; 0 removes the limit.
func WithMemoryMax(bytes uint64) ResourceOption {
	return func(r *Resources) {
		r.MemoryMax = &bytes
	}
}

// WithMemoryHigh sets memory.high in bytes; 0 removes the limit.
func WithMemoryHigh(bytes uint64) ResourceOption {
	return func(r *Resources) {
		r.MemoryHigh = bytes
	}
}

// WithCPUs sets the CPU limit in cores; 0 removes the limit.
func WithCPUs(cpus float64) ResourceOption {
	return func(r *Resources) {
		r.CPUs = cpus
	}
}

// NewResources returns Resources configured by options.
func NewResources(options ...ResourceOption) Resources {
	var r Resources
	for _, opt := range options {
		opt(&r)
	}

	return r
}

// Process describes a daemon or preheat process run in a child cgroup.
type Process struct {
	// Name names the process and its child cgroup, e.g. nydusd-<id>.
	Name string

	// Args is the command line, with Args[0] as the executable path.
	Args []string

	// Env holds KEY=VALUE pairs added to a fixed default PATH. The
	// snapshotter's own environment is never inherited.
	Env []string

	// OOMScoreAdjust is the OOM score adjustment of the process; defaults to 0.
	OOMScoreAdjust int

	// LimitNOFILE is the soft and hard open file limit; defaults to
	// defaultLimitNOFILE.
	LimitNOFILE uint64

	// Resources are the cgroup limits of the process.
	Resources Resources
}

// ProcessOption is a functional option for configuring Process.
type ProcessOption func(p *Process)

// WithEnv sets the KEY=VALUE environment pairs added to the default PATH.
func WithEnv(env ...string) ProcessOption {
	return func(p *Process) {
		p.Env = env
	}
}

// WithOOMScoreAdjust sets the OOM score adjustment of the process.
func WithOOMScoreAdjust(score int) ProcessOption {
	return func(p *Process) {
		p.OOMScoreAdjust = score
	}
}

// NewProcess returns a Process named name running args with resources,
// configured by options.
func NewProcess(name string, args []string, resources Resources, options ...ProcessOption) *Process {
	p := &Process{
		Name:        name,
		Args:        args,
		LimitNOFILE: defaultLimitNOFILE,
		Resources:   resources,
	}
	for _, opt := range options {
		opt(p)
	}

	return p
}

// Cgroup runs processes in child cgroups under one parent cgroup and leaves
// them running when the snapshotter exits.
type Cgroup interface {
	// Start starts the process in its child cgroup and returns once execve
	// succeeded.
	Start(ctx context.Context, process *Process) error

	// Stop sends SIGTERM to the process's cgroup, escalates to SIGKILL after
	// StopTimeout, and returns once every process in the cgroup exited and the
	// child cgroup is removed. An unknown process is not an error.
	Stop(ctx context.Context, name string) error

	// State returns the state of name, StateInactive when unknown.
	State(ctx context.Context, name string) (State, error)

	// List returns the state of every child under parent whose name starts
	// with prefix.
	List(ctx context.Context, prefix string) (map[string]State, error)

	// SetResources applies cgroup limits to a running child, returning
	// errdefs.ErrNotFound when it does not exist.
	SetResources(ctx context.Context, name string, resources Resources) error

	// SetParentResources creates the parent cgroup when absent and sets its
	// limits.
	SetParentResources(ctx context.Context, resources Resources) error

	// ParentMemoryUsage returns memory.current of the parent cgroup, or
	// math.MaxUint64 when the parent does not exist yet.
	ParentMemoryUsage(ctx context.Context) (uint64, error)

	// Close releases connections without stopping managed processes.
	Close()
}
