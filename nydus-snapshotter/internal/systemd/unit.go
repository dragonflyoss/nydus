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

	// Description is the unit description.
	Description string

	// Slice is the slice the unit runs in, systemd's default when empty.
	Slice string

	// ExecStart is the command line.
	ExecStart []string

	// Before orders the unit before these units, so it stops after them.
	Before []string

	// Notify makes the unit Type=notify: its start job ends once the process
	// sends READY=1. Without it the unit is Type=exec, started once its
	// binary runs.
	Notify bool

	// TimeoutStart bounds the start of the unit, which for a Notify unit is
	// the wait for READY=1; 0 keeps systemd's default.
	TimeoutStart time.Duration

	// Watchdog is how long systemd waits for the WATCHDOG=1 keep-alive of a
	// Notify unit before it kills the process, off when 0.
	Watchdog time.Duration

	// TimeoutStop bounds the stop of the unit, systemd's default when 0.
	TimeoutStop time.Duration

	// OOMScoreAdjust is the OOM score adjustment of the process.
	OOMScoreAdjust int

	// LimitNOFILE is the open file limit, systemd's default when 0.
	LimitNOFILE uint64

	// SyslogIdentifier tags the unit's journal entries, the process name when
	// empty.
	SyslogIdentifier string

	// LogExtraFields are KEY=VALUE fields added to the unit's journal entries.
	LogExtraFields []string

	// Resources are the unit's cgroup limits.
	Resources Resources
}

// serviceType returns the systemd service type of the unit: notify, started
// once the process sends READY=1, or exec, started once its binary runs. A
// systemd older than 240 does not know exec and rejects the unit.
func (u *Unit) serviceType() string {
	if u.Notify {
		return "notify"
	}

	return "exec"
}

// properties returns the D-Bus properties of the transient unit.
func (u *Unit) properties() []systemddbus.Property {
	extraFields := make([][]byte, 0, len(u.LogExtraFields))
	for _, field := range u.LogExtraFields {
		extraFields = append(extraFields, []byte(field))
	}

	properties := []systemddbus.Property{
		systemddbus.PropDescription(u.Description),
		systemddbus.PropType(u.serviceType()),
		// The bool is systemd's ignore-failure flag, the "-" prefix of
		// ExecStart=, whatever go-systemd names it: false makes a missing
		// command fail the start and a failed exit fail the unit, with its
		// status in the journal, refer to bus_set_transient_exec_command in
		// https://github.com/systemd/systemd/blob/v255/src/core/dbus-execute.c.
		systemddbus.PropExecStart(u.ExecStart, false),
		newProp("Restart", "no"),
		newProp("CollectMode", "inactive-or-failed"),
		newProp("KillSignal", int32(unix.SIGTERM)),
		newProp("OOMScoreAdjust", int32(u.OOMScoreAdjust)),
		newProp("StandardOutput", "journal"),
		newProp("StandardError", "journal"),
		newProp("LogExtraFields", extraFields),
		// Write no core file: a daemon's memory holds registry credentials.
		// A piped core_pattern handler still gets the dump; systemd-coredump
		// drops it on this limit.
		newProp("LimitCORE", uint64(0)),
		newProp("LimitCORESoft", uint64(0)),
	}

	// Only the main process may notify, systemd's default for Type=notify.
	if u.Notify {
		properties = append(properties, newProp("NotifyAccess", "main"))
	}

	// Zero values keep systemd's defaults; a zero limit or timeout would
	// leave the process no file or no time to start or stop, and an empty
	// slice is no unit name.
	if u.Slice != "" {
		properties = append(properties, systemddbus.PropSlice(u.Slice))
	}

	if u.TimeoutStart > 0 {
		properties = append(properties, newProp("TimeoutStartUSec", uint64(u.TimeoutStart.Microseconds())))
	}

	if u.Watchdog > 0 {
		properties = append(properties, newProp("WatchdogUSec", uint64(u.Watchdog.Microseconds())))
	}

	if u.TimeoutStop > 0 {
		properties = append(properties, newProp("TimeoutStopUSec", uint64(u.TimeoutStop.Microseconds())))
	}

	if u.LimitNOFILE > 0 {
		properties = append(properties, newProp("LimitNOFILE", u.LimitNOFILE), newProp("LimitNOFILESoft", u.LimitNOFILE))
	}

	if u.SyslogIdentifier != "" {
		properties = append(properties, newProp("SyslogIdentifier", u.SyslogIdentifier))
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
