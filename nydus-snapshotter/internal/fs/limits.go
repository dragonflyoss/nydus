/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/containerd/log"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// reloadTimeout bounds applying the cgroup limits of a reloaded config.
	reloadTimeout = time.Minute
)

// ReloadConfig switches to a reloaded config: its cgroup limits apply now, the
// rest to daemons started later.
func (f *fileSystem) ReloadConfig(ctx context.Context, cfg *config.Config) error {
	ctx, cancel := context.WithTimeout(ctx, reloadTimeout)
	defer cancel()

	f.cfg.Store(cfg)
	return f.applyCgroupLimits(ctx)
}

// applyCgroupLimits applies the cgroup limits of the current config: the
// slice's, then every daemon's. What is deferred or fails leaves
// cgroupLimitsDeferred set, so ReconcileDaemons retries it.
func (f *fileSystem) applyCgroupLimits(ctx context.Context) error {
	f.cgroupLimitsMu.Lock()
	defer f.cgroupLimitsMu.Unlock()

	cfg := f.cfg.Load()
	deferred, err := f.limitSlice(ctx, cfg)
	if err != nil {
		f.cgroupLimitsDeferred.Store(true)
		return err
	}

	if err := f.limitDaemons(ctx, cfg); err != nil {
		f.cgroupLimitsDeferred.Store(true)
		return err
	}

	f.cgroupLimitsDeferred.Store(deferred)
	return nil
}

// limitSlice applies the total cgroup limits of cfg to the daemon slice,
// starting the transient slice if it does not exist yet. It reports whether
// the limits were deferred: a memory.max below the current usage would OOM
// kill a daemon and break its containers for good, so the slice is left as it
// is until ReconcileDaemons retries.
func (f *fileSystem) limitSlice(ctx context.Context, cfg *config.Config) (bool, error) {
	resources := systemd.Resources{
		MemoryMax:  uint64(cfg.Cgroup.MemoryMax),
		MemoryHigh: uint64(cfg.Cgroup.MemoryHigh),
		CPUs:       cfg.Cgroup.CPUs,
	}

	slice := cfg.Cgroup.Slice
	if resources.MemoryMax != 0 {
		memoryCurrent, err := f.systemd.MemoryCurrent(ctx, slice)
		if err != nil {
			return false, err
		}

		// systemd reports an unloaded slice's usage as infinity.
		if memoryCurrent != math.MaxUint64 && memoryCurrent > resources.MemoryMax {
			log.G(ctx).WithFields(log.Fields{"slice": slice, "memory_max": resources.MemoryMax, "memory_current": memoryCurrent}).Warn("memory_max is below the current usage, deferring the slice limits")
			return true, nil
		}
	}

	return false, f.systemd.StartSlice(ctx, slice, resources)
}

// limitDaemons applies the per-daemon limits of cfg to every daemon unit.
// Memory uses memory.high only: a memory.max hit is an OOM kill, and FUSE
// cannot recover.
func (f *fileSystem) limitDaemons(ctx context.Context, cfg *config.Config) error {
	daemonStates, err := f.listDaemonStates(ctx, cfg)
	if err != nil {
		return err
	}

	resources := systemd.Resources{
		MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
		CPUs:       cfg.Cgroup.Daemon.CPUs,
	}
	errs := make([]error, 0, len(daemonStates))
	for id := range daemonStates {
		errs = append(errs, f.systemd.SetResources(ctx, id.Unit(), resources))
	}

	return errors.Join(errs...)
}
