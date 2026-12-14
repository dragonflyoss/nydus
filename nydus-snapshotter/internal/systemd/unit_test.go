/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package systemd

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

var mockUnit = &Unit{
	Name:           "nydusd-ab.service",
	Slice:          "system-nydusd.slice",
	ExecStart:      []string{"/opt/nydus-snapshotter/bin/3.0.0/nydus", "fuse"},
	Environment:    []string{"NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/ab/notify", "WATCHDOG_USEC=30000000"},
	Before:         []string{"containerd.service"},
	TimeoutStop:    10 * time.Second,
	OOMScoreAdjust: -999,
	LimitNOFILE:    1048576,
	Resources:      Resources{MemoryHigh: 1 << 30},
}

func TestUnit_properties(t *testing.T) {
	tests := []struct {
		name   string
		unit   *Unit
		expect func(t *testing.T, properties map[string]any)
	}{
		{
			name: "transient service properties",
			unit: mockUnit,
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal("exec", properties["Type"])
				assert.Equal("[{/opt/nydus-snapshotter/bin/3.0.0/nydus [/opt/nydus-snapshotter/bin/3.0.0/nydus fuse] false}]", fmt.Sprint(properties["ExecStart"]))
				assert.Equal("no", properties["Restart"])
				assert.Equal("inactive-or-failed", properties["CollectMode"])
				assert.Equal(int32(unix.SIGTERM), properties["KillSignal"])
				assert.Equal("null", properties["StandardOutput"])
				assert.Equal("journal", properties["StandardError"])
				assert.NotContains(properties, "StandardErrorFileToAppend")
				assert.Equal([]string{"NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/ab/notify", "WATCHDOG_USEC=30000000"}, properties["Environment"])
				assert.Equal(uint64(10_000_000), properties["TimeoutStopUSec"])
				assert.Equal(uint64(1048576), properties["LimitNOFILE"])
				assert.Equal(uint64(1048576), properties["LimitNOFILESoft"])
				assert.Equal(uint64(0), properties["LimitCORE"])
				assert.Equal(uint64(0), properties["LimitCORESoft"])
				assert.Equal(int32(-999), properties["OOMScoreAdjust"])
				assert.Equal("system-nydusd.slice", properties["Slice"])
				assert.Equal(true, properties["MemoryAccounting"])
				assert.Equal(uint64(1<<30), properties["MemoryHigh"])
				assert.NotContains(properties, "MemoryMax")
				assert.Equal(uint64(math.MaxUint64), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name: "keep systemd defaults for zero values",
			unit: &Unit{Name: "nydusd-ab.service", ExecStart: []string{"/bin/true"}},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal("exec", properties["Type"])
				assert.Equal("null", properties["StandardOutput"])
				assert.Equal("journal", properties["StandardError"])
				assert.NotContains(properties, "StandardErrorFileToAppend")
				assert.NotContains(properties, "Environment")
				assert.NotContains(properties, "Slice")
				assert.NotContains(properties, "Before")
				assert.NotContains(properties, "TimeoutStopUSec")
				assert.NotContains(properties, "LimitNOFILE")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			properties := make(map[string]any)
			for _, property := range tc.unit.properties() {
				properties[property.Name] = property.Value.Value()
			}

			tc.expect(t, properties)
		})
	}
}

func TestResources_properties(t *testing.T) {
	zero := uint64(0)
	eightGiB := uint64(8 << 30)
	tests := []struct {
		name      string
		resources *Resources
		expect    func(t *testing.T, properties map[string]any)
	}{
		{
			name:      "zero is no limit",
			resources: &Resources{MemoryMax: &zero},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal(uint64(math.MaxUint64), properties["MemoryMax"])
				assert.Equal(uint64(math.MaxUint64), properties["MemoryHigh"])
				assert.Equal(uint64(math.MaxUint64), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name:      "limits pass through",
			resources: &Resources{MemoryMax: &eightGiB, MemoryHigh: 6 << 30, CPUs: 4},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal(uint64(8<<30), properties["MemoryMax"])
				assert.Equal(uint64(6<<30), properties["MemoryHigh"])
				assert.Equal(uint64(4_000_000), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name:      "nil memory max keeps existing limit while applying other limits",
			resources: &Resources{MemoryHigh: 2 << 30, CPUs: 1},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.NotContains(properties, "MemoryMax")
				assert.Equal(uint64(2<<30), properties["MemoryHigh"])
				assert.Equal(uint64(1_000_000), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name:      "minimum cpu granularity",
			resources: &Resources{CPUs: 0.01},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal(uint64(10_000), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name:      "fractional cpu without float drift",
			resources: &Resources{CPUs: 1.1},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal(uint64(1_100_000), properties["CPUQuotaPerSecUSec"])
			},
		},
		{
			name:      "one and a half cpus",
			resources: &Resources{CPUs: 1.5},
			expect: func(t *testing.T, properties map[string]any) {
				assert := assert.New(t)
				assert.Equal(uint64(1_500_000), properties["CPUQuotaPerSecUSec"])
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			properties := make(map[string]any)
			for _, property := range tc.resources.properties() {
				properties[property.Name] = property.Value.Value()
			}

			tc.expect(t, properties)
		})
	}
}
