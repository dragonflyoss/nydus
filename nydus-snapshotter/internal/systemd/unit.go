/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package systemd

import (
	"cmp"
	"math"
	"time"

	systemddbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	// usecPerPercent is the CPU time per second of 1% of one CPU: 10ms.
	usecPerPercent = 10_000
)

// Resources are cgroup limits of a unit; 0 means no limit.
type Resources struct {
	// MemoryMax is memory.max in bytes: nil leaves the existing limit
	// unchanged, 0 removes the limit.
	MemoryMax *uint64

	// MemoryHigh is memory.high in bytes.
	MemoryHigh uint64

	// CPUs is the CPU limit in cores, rounded to systemd's 10ms (1% of one
	// CPU) granularity: an older systemd keeps whole percents only.
	CPUs float64
}

// properties returns the cgroup properties. No limit is sent as
// math.MaxUint64, systemd's CGROUP_LIMIT_MAX and USEC_INFINITY, so applying
// the resources again removes a limit set before. A nil MemoryMax is left out
// to keep an existing memory.max untouched. Memory accounting is always on, so
// MemoryCurrent has a value whatever DefaultMemoryAccounting the host sets.
func (r *Resources) properties() []systemddbus.Property {
	var cpuQuota uint64
	if r.CPUs > 0 {
		cpuQuota = uint64(math.Round(r.CPUs*100)) * usecPerPercent
	}

	properties := []systemddbus.Property{
		newProp("MemoryAccounting", true),
		newProp("MemoryHigh", cmp.Or(r.MemoryHigh, math.MaxUint64)),
		newProp("CPUQuotaPerSecUSec", cmp.Or(cpuQuota, math.MaxUint64)),
	}

	if r.MemoryMax != nil {
		properties = append(properties, newProp("MemoryMax", cmp.Or(*r.MemoryMax, math.MaxUint64)))
	}

	return properties
}

// Unit is a transient service unit.
type Unit struct {
	// Name is the unit name.
	Name string

	// Slice is the slice the unit runs in, systemd's default when empty.
	Slice string

	// ExecStart is the command line.
	ExecStart []string

	// Environment holds KEY=VALUE variables for the process.
	Environment []string

	// Before orders the unit before these units, so it stops after them.
	Before []string

	// TimeoutStop bounds the stop of the unit, systemd's default when 0.
	TimeoutStop time.Duration

	// OOMScoreAdjust is the OOM score adjustment of the process.
	OOMScoreAdjust int

	// LimitNOFILE is the open file limit, systemd's default when 0.
	LimitNOFILE uint64

	// Resources are the unit's cgroup limits.
	Resources Resources
}

// properties returns the D-Bus properties of the transient unit.
func (u *Unit) properties() []systemddbus.Property {
	properties := []systemddbus.Property{
		// A systemd older than 240 does not know exec and rejects the unit.
		systemddbus.PropType("exec"),
		// The bool is systemd's ignore-failure flag, the "-" prefix of
		// ExecStart=, whatever go-systemd names it: false makes a missing
		// command fail the start and a failed exit fail the unit, refer to
		// bus_set_transient_exec_command in
		// https://github.com/systemd/systemd/blob/v255/src/core/dbus-execute.c.
		systemddbus.PropExecStart(u.ExecStart, false),
		newProp("Restart", "no"),
		newProp("CollectMode", "inactive-or-failed"),
		newProp("KillSignal", int32(unix.SIGTERM)),
		newProp("OOMScoreAdjust", int32(u.OOMScoreAdjust)),
		newProp("StandardOutput", "null"),
		newProp("StandardError", "journal"),
		newProp("LimitCORE", uint64(0)),
		newProp("LimitCORESoft", uint64(0)),
	}

	if len(u.Environment) > 0 {
		properties = append(properties, newProp("Environment", u.Environment))
	}

	// Zero values keep systemd's defaults; a zero limit or timeout would
	// leave the process no file or no time to stop, and an empty slice is no
	// unit name.
	if u.Slice != "" {
		properties = append(properties, systemddbus.PropSlice(u.Slice))
	}

	if u.TimeoutStop > 0 {
		properties = append(properties, newProp("TimeoutStopUSec", uint64(u.TimeoutStop.Microseconds())))
	}

	if u.LimitNOFILE > 0 {
		properties = append(properties, newProp("LimitNOFILE", u.LimitNOFILE), newProp("LimitNOFILESoft", u.LimitNOFILE))
	}

	if len(u.Before) > 0 {
		properties = append(properties, systemddbus.PropBefore(u.Before...))
	}

	return append(properties, u.Resources.properties()...)
}

// newProp returns a unit property.
func newProp(name string, value any) systemddbus.Property {
	return systemddbus.Property{Name: name, Value: dbus.MakeVariant(value)}
}
