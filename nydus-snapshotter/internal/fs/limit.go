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

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

// applyCgroupLimits applies the cgroup limits of the current config: the
// parent's, then every daemon's. What is deferred or fails leaves
// cgroupLimitsDeferred set, so ReconcileDaemons retries it.
func (f *fileSystem) applyCgroupLimits(ctx context.Context) error {
	f.cgroupLimitsMu.Lock()
	defer f.cgroupLimitsMu.Unlock()

	cfg := f.cfg.Load()
	deferred, err := f.limitParent(ctx, cfg)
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

// limitParent applies the total cgroup limits of cfg to the parent cgroup,
// creating it if absent. It reports whether memory.max was deferred: a
// memory.max below current usage would OOM kill a daemon and break its
// containers, so MemoryMax is left untouched while MemoryHigh and CPUs are
// applied to help reclaim memory before ReconcileDaemons retries.
func (f *fileSystem) limitParent(ctx context.Context, cfg *config.Config) (bool, error) {
	opts := []cgroup.ResourceOption{
		cgroup.WithMemoryHigh(uint64(cfg.Cgroup.MemoryHigh)),
		cgroup.WithCPUs(cfg.Cgroup.CPUs),
	}

	memoryMax := uint64(cfg.Cgroup.MemoryMax)
	if memoryMax != 0 {
		memoryCurrent, err := f.cgroup.ParentMemoryUsage(ctx)
		if err != nil {
			return false, err
		}

		if memoryCurrent != math.MaxUint64 && memoryCurrent > memoryMax {
			log.G(ctx).WithFields(log.Fields{"parent": cfg.Cgroup.Parent, "memory_max": memoryMax, "memory_current": memoryCurrent}).Warn("memory_max is below the current usage, deferring memory_max")
			return true, f.cgroup.SetParentResources(ctx, cgroup.NewResources(opts...))
		}
	}

	opts = append(opts, cgroup.WithMemoryMax(memoryMax))
	return false, f.cgroup.SetParentResources(ctx, cgroup.NewResources(opts...))
}

// limitDaemons applies the per-daemon limits of cfg to every running daemon
// and preheat child cgroup. Memory uses memory.high only: a memory.max hit is
// an OOM kill, and FUSE cannot recover.
func (f *fileSystem) limitDaemons(ctx context.Context, cfg *config.Config) error {
	daemonStates, err := f.listDaemonStates(ctx)
	if err != nil {
		return err
	}

	preheatStates, err := f.preheater.listStates(ctx)
	if err != nil {
		return err
	}

	names := make([]string, 0, len(daemonStates)+len(preheatStates))
	for id, state := range daemonStates {
		if state.IsRunning() {
			names = append(names, id.Name())
		}
	}

	for id, state := range preheatStates {
		if state.IsRunning() {
			names = append(names, id.PreheatName())
		}
	}

	resources := cgroup.NewResources(
		cgroup.WithMemoryHigh(uint64(cfg.Cgroup.Daemon.MemoryHigh)),
		cgroup.WithCPUs(cfg.Cgroup.Daemon.CPUs),
	)
	errs := make([]error, len(names))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(names), func(i int) {
		// A process that stopped after the listing needs no limits.
		if err := f.cgroup.SetResources(ctx, names[i], resources); err != nil && !errdefs.IsNotFound(err) {
			errs[i] = err
		}
	})

	return errors.Join(errs...)
}
