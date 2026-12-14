/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package cgroupfs runs daemon and preheat processes directly in cgroup v2
// directories using CLONE_INTO_CGROUP.
package cgroupfs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/cgroups/v3/cgroup2"
	"github.com/containerd/containerd/v2/pkg/kernelversion"
	"github.com/containerd/errdefs"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
)

const (
	// unifiedMountpoint is the cgroup v2 mountpoint.
	unifiedMountpoint = "/sys/fs/cgroup"

	// defaultPATH is the fixed PATH passed to child processes, matching
	// systemd's default search path.
	defaultPATH = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

	// cpuPeriodMicroseconds is the 100ms CFS period used in cpu.max.
	cpuPeriodMicroseconds = 100_000
)

// cgroupfs runs processes directly in cgroup v2 directories under parent using
// CLONE_INTO_CGROUP.
//
// Example cgroup v2 layout (parent = "/nydusd"):
//
//	/sys/fs/cgroup/nydusd/
//	├── memory.max, memory.high, cpu.max               (shared parent budget)
//	├── nydusd-a1b2c3.../                              (daemon cgroup)
//	│   ├── cgroup.procs                               (nydus fuse PID)
//	│   ├── memory.high, cpu.max                       (per-daemon limits)
//	│   └── cgroup.kill                                (SIGKILL fallback on Stop)
//	└── nydusd-preheat-a1b2c3.../                      (preheat worker cgroup)
type cgroupfs struct {
	// parent is the parent cgroup path below the mountpoint, e.g. /nydusd.
	parent string
}

// New returns a cgroup.Cgroup backed directly by cgroup v2, failing fast
// unless the host runs unified cgroup v2 on Linux 5.7 or newer.
func New(parent string) (cgroup.Cgroup, error) {
	if cgroups.Mode() != cgroups.Unified {
		return nil, errors.New("cgroupfs requires cgroup v2 unified hierarchy")
	}

	// Linux 5.7 is the minimum version supporting CLONE_INTO_CGROUP and
	// pidfd_send_signal(2).
	ok, err := kernelversion.GreaterEqualThan(kernelversion.KernelVersion{Kernel: 5, Major: 7})
	if err != nil {
		return nil, fmt.Errorf("check kernel version for cgroupfs: %w", err)
	}

	if !ok {
		return nil, errors.New("cgroupfs requires Linux 5.7 or newer for CLONE_INTO_CGROUP")
	}

	return &cgroupfs{parent: parent}, nil
}

// Start creates the child cgroup, spawns the process directly inside it via
// CLONE_INTO_CGROUP, applies process limits synchronously before reaping so
// the kernel pins the PID against reuse, and returns once execve succeeded.
//
// Example (parent = "/nydusd", process.Name = "nydusd-a1b2c3..."):
//
//	[1] guard existing cgroup
//	    /sys/fs/cgroup/nydusd/nydusd-a1b2c3.../cgroup.procs non-empty ─▶ ErrAlreadyExists
//
//	[2] create cgroup, apply limits & exec directly into cgroup
//	    mkdir /sys/fs/cgroup/nydusd/nydusd-a1b2c3.../
//	    write memory.high, memory.max, cpu.max ─▶ open O_DIRECTORY fd
//	    cmd.Start (UseCgroupFD, Setpgid)       ─▶ clone3(CLONE_INTO_CGROUP)
//	      exec: /opt/nydus-snapshotter/bin/current/nydus fuse --bootstrap ...
//
//	[3] configure child while PID is pinned (unreaped) & spawn reaper
//	    configureProcess(pid) ─▶ RLIMIT_CORE=0, RLIMIT_NOFILE, /proc/<pid>/oom_score_adj
//	    go cmd.Wait()         ─▶ reap on exit without blocking Start
func (c *cgroupfs) Start(ctx context.Context, process *cgroup.Process) error {
	if len(process.Args) == 0 {
		return fmt.Errorf("process %s has no command: %w", process.Name, errdefs.ErrInvalidArgument)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	group := path.Join(c.parent, process.Name)
	cgroupDir := filepath.Join(unifiedMountpoint, group)

	// Check for running processes before touching limits so a duplicate Start
	// cannot overwrite an already-running daemon's cpu.max or memory.high.
	existing, err := cgroup2.Load(group)
	if err != nil {
		return fmt.Errorf("load cgroup %s: %w", group, err)
	}

	pids, err := existing.Procs(true)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read cgroup %s processes: %w", group, err)
	}

	if len(pids) > 0 {
		return fmt.Errorf("cgroup %s already has running processes: %w", group, errdefs.ErrAlreadyExists)
	}

	manager, err := cgroup2.NewManager(unifiedMountpoint, group, c.toCgroup2Resources(process.Resources))
	if err != nil {
		return fmt.Errorf("create cgroup %s: %w", group, err)
	}

	if err := c.applyUnlimitedMemoryLimits(cgroupDir, process.Resources); err != nil {
		_ = manager.Delete()
		return fmt.Errorf("apply unlimited memory on cgroup %s: %w", group, err)
	}

	runningPIDs, err := manager.Procs(true)
	if err != nil {
		_ = manager.Delete()
		return fmt.Errorf("read cgroup %s processes: %w", group, err)
	}

	if len(runningPIDs) > 0 {
		return fmt.Errorf("cgroup %s already has running processes: %w", group, errdefs.ErrAlreadyExists)
	}

	dirFile, err := os.OpenFile(cgroupDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = manager.Delete()
		return fmt.Errorf("open cgroup dir %s: %w", cgroupDir, err)
	}
	defer dirFile.Close()

	// Inherit the snapshotter's stderr so early startup failures and aborts
	// flow into the host's log manager (journald, kubelet, or supervisor)
	// without growing unbounded per-daemon files. Stdout stays nil (/dev/null).
	cmd := &exec.Cmd{
		Path:   process.Args[0],
		Args:   process.Args,
		Env:    slices.Concat([]string{defaultPATH}, process.Env),
		Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{
			UseCgroupFD: true,
			CgroupFD:    int(dirFile.Fd()),
			Setpgid:     true,
		},
	}

	if err := cmd.Start(); err != nil {
		_ = manager.Delete()
		return fmt.Errorf("start process %s: %w", process.Name, err)
	}

	// Configure limits synchronously before cmd.Wait can reap the child, so
	// the kernel keeps cmd.Process.Pid pinned even if the child exits at once.
	if err := c.configureProcess(cmd.Process.Pid, process); err != nil {
		// Tear down the half-configured child and reap it before deleting the cgroup.
		_ = manager.Kill()
		_ = cmd.Wait()
		_ = manager.Delete()
		return fmt.Errorf("configure process %s: %w", process.Name, err)
	}

	// Wait for the child, so its exit leaves no zombie under the snapshotter.
	go func() {
		// Child exit codes are logged by the process or observed via State.
		_ = cmd.Wait()
	}()

	return nil
}

// Stop sends SIGTERM to every process in the child cgroup via pidfd after
// verifying cgroup membership, escalates to SIGKILL after StopTimeout, and
// removes the cgroup once empty.
//
// Example (group = "/nydusd/nydusd-a1b2c3..."):
//
//	[1] graceful stop
//	    read /sys/fs/cgroup/nydusd/nydusd-a1b2c3.../cgroup.procs
//	    pidfd_open(pid) ─▶ verify /proc/<pid>/cgroup ─▶ pidfd_send_signal(SIGTERM, SIGCONT)
//	    waitForProcessesExit(StopTimeout)
//
//	[2] escalation & cleanup
//	    still running ─▶ write "1" to cgroup.kill (SIGKILL) ─▶ waitForProcessesExit(StopTimeout)
//	    empty         ─▶ rmdir /sys/fs/cgroup/nydusd/nydusd-a1b2c3.../
func (c *cgroupfs) Stop(ctx context.Context, name string) error {
	group := path.Join(c.parent, name)
	manager, err := cgroup2.Load(group)
	if err != nil {
		return fmt.Errorf("load cgroup %s: %w", group, err)
	}

	pids, err := manager.Procs(true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("read cgroup %s processes: %w", group, err)
	}

	if len(pids) > 0 {
		if err := c.terminateProcesses(group, pids); err != nil {
			return err
		}

		exited, err := c.waitForProcessesExit(ctx, manager)
		if err != nil {
			return fmt.Errorf("wait for cgroup %s to stop: %w", group, err)
		}

		if !exited {
			if err := manager.Kill(); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("kill cgroup %s: %w", group, err)
			}

			exited, err = c.waitForProcessesExit(ctx, manager)
			if err != nil {
				return fmt.Errorf("wait for killed cgroup %s: %w", group, err)
			}

			if !exited {
				return fmt.Errorf("cgroup %s still has running processes after SIGKILL", group)
			}
		}
	}

	if err := manager.Delete(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete cgroup %s: %w", group, err)
	}

	return nil
}

// State returns StateActive when the child cgroup has running processes and
// StateInactive otherwise.
func (c *cgroupfs) State(_ context.Context, name string) (cgroup.State, error) {
	group := path.Join(c.parent, name)
	manager, err := cgroup2.Load(group)
	if err != nil {
		return "", fmt.Errorf("load cgroup %s: %w", group, err)
	}

	pids, err := manager.Procs(true)
	if errors.Is(err, os.ErrNotExist) {
		return cgroup.StateInactive, nil
	}

	if err != nil {
		return "", fmt.Errorf("read cgroup %s processes: %w", group, err)
	}

	if len(pids) > 0 {
		return cgroup.StateActive, nil
	}

	return cgroup.StateInactive, nil
}

// List returns the state of every child directory under parent whose name
// starts with prefix.
func (c *cgroupfs) List(ctx context.Context, prefix string) (map[string]cgroup.State, error) {
	parentDir := filepath.Join(unifiedMountpoint, c.parent)
	entries, err := os.ReadDir(parentDir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]cgroup.State{}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read cgroup parent %s: %w", parentDir, err)
	}

	states := make(map[string]cgroup.State, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}

		state, err := c.State(ctx, entry.Name())
		if err != nil {
			return nil, err
		}

		states[entry.Name()] = state
	}

	return states, nil
}

// SetResources updates memory.high and cpu.max of an existing child cgroup.
func (c *cgroupfs) SetResources(_ context.Context, name string, resources cgroup.Resources) error {
	group := path.Join(c.parent, name)
	cgroupDir := filepath.Join(unifiedMountpoint, group)
	if _, err := os.Stat(cgroupDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cgroup %s not found: %w", group, errdefs.ErrNotFound)
		}

		return fmt.Errorf("stat cgroup %s: %w", group, err)
	}

	manager, err := cgroup2.Load(group)
	if err != nil {
		return fmt.Errorf("load cgroup %s: %w", group, err)
	}

	if err := manager.Update(c.toCgroup2Resources(resources)); err != nil {
		return fmt.Errorf("update cgroup %s resources: %w", group, err)
	}

	if err := c.applyUnlimitedMemoryLimits(cgroupDir, resources); err != nil {
		return fmt.Errorf("apply unlimited memory on cgroup %s: %w", group, err)
	}

	return nil
}

// SetParentResources creates the parent cgroup if absent, enables cpu and
// memory controllers in its subtree so child cgroups inherit them immediately,
// and applies the parent's resource limits.
func (c *cgroupfs) SetParentResources(_ context.Context, resources cgroup.Resources) error {
	manager, err := cgroup2.NewManager(unifiedMountpoint, c.parent, c.toCgroup2Resources(resources))
	if err != nil {
		if errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("create parent cgroup %s (move processes out of the root cgroup or pre-delegate a parent cgroup before starting nydus-snapshotter): %w", c.parent, err)
		}

		return fmt.Errorf("create parent cgroup %s: %w", c.parent, err)
	}

	parentDir := filepath.Join(unifiedMountpoint, c.parent)
	if err := c.applyUnlimitedMemoryLimits(parentDir, resources); err != nil {
		return fmt.Errorf("apply unlimited memory on parent cgroup %s: %w", c.parent, err)
	}

	// cgroup2.NewManager enables controllers on ancestors up to parent but not
	// on parent itself; enable them here so child cgroups get cpu and memory.
	if err := c.enableSubtreeControllers(manager, parentDir); err != nil {
		return fmt.Errorf("enable controllers on parent cgroup %s: %w", c.parent, err)
	}

	return nil
}

// ParentMemoryUsage returns memory.current of the parent cgroup, or
// math.MaxUint64 when the parent does not exist yet.
func (c *cgroupfs) ParentMemoryUsage(_ context.Context) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(unifiedMountpoint, c.parent, "memory.current"))
	if errors.Is(err, os.ErrNotExist) {
		return math.MaxUint64, nil
	}

	if err != nil {
		return 0, fmt.Errorf("read parent cgroup %s memory.current: %w", c.parent, err)
	}

	usage, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse parent cgroup %s memory.current: %w", c.parent, err)
	}

	return usage, nil
}

// Close is a no-op for cgroupfs.
func (c *cgroupfs) Close() {}

// configureProcess sets RLIMIT_CORE=0, RLIMIT_NOFILE, and oom_score_adj on pid.
func (c *cgroupfs) configureProcess(pid int, process *cgroup.Process) error {
	// Disable core dumps because a daemon's memory holds registry credentials.
	coreLimit := unix.Rlimit{Cur: 0, Max: 0}
	if err := unix.Prlimit(pid, unix.RLIMIT_CORE, &coreLimit, nil); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}

		return fmt.Errorf("set RLIMIT_CORE: %w", err)
	}

	if process.LimitNOFILE > 0 {
		if err := c.setLimitNOFILE(pid, process.LimitNOFILE); err != nil {
			return err
		}
	}

	// Lowering oom_score_adj requires CAP_SYS_RESOURCE; ignore EACCES and
	// EPERM in unprivileged containers, matching runc and containerd.
	oomScoreAdjPath := filepath.Join("/proc", strconv.Itoa(pid), "oom_score_adj")
	if err := os.WriteFile(oomScoreAdjPath, []byte(strconv.Itoa(process.OOMScoreAdjust)), 0o644); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil
		}

		return fmt.Errorf("write %s: %w", oomScoreAdjPath, err)
	}

	return nil
}

// setLimitNOFILE sets RLIMIT_NOFILE on pid, clamping to the process's current
// hard limit when unprivileged (matching systemd's setrlimit_closest).
func (c *cgroupfs) setLimitNOFILE(pid int, limit uint64) error {
	rlimit := unix.Rlimit{Cur: limit, Max: limit}
	err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, &rlimit, nil)
	if err == nil || errors.Is(err, unix.ESRCH) {
		return nil
	}

	if !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("set RLIMIT_NOFILE: %w", err)
	}

	var current unix.Rlimit
	if err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, nil, &current); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}

		return fmt.Errorf("get RLIMIT_NOFILE: %w", err)
	}

	clamped := min(limit, current.Max)
	rlimit = unix.Rlimit{Cur: clamped, Max: clamped}
	if err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, &rlimit, nil); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("set clamped RLIMIT_NOFILE: %w", err)
	}

	return nil
}

// terminateProcesses sends SIGTERM and SIGCONT to each pid in group via a pidfd
// after confirming /proc/<pid>/cgroup still belongs to group, preventing
// signals from hitting an unrelated process if a PID is reused.
func (c *cgroupfs) terminateProcesses(group string, pids []uint64) error {
	for _, pid := range pids {
		pidFD, err := unix.PidfdOpen(int(pid), 0)
		if err != nil {
			if errors.Is(err, unix.ESRCH) {
				continue
			}

			return fmt.Errorf("open pidfd for pid %d in %s: %w", pid, group, err)
		}

		cgroupPath, err := cgroup2.PidGroupPath(int(pid))
		if err == nil && (cgroupPath == group || strings.HasPrefix(cgroupPath, group+"/")) {
			if err := unix.PidfdSendSignal(pidFD, unix.SIGTERM, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
				// Best-effort close on error path; signal error is returned.
				_ = unix.Close(pidFD)
				return fmt.Errorf("signal pid %d in %s: %w", pid, group, err)
			}

			// Wake a stopped process so it handles SIGTERM; one that exited
			// meanwhile is gone already.
			_ = unix.PidfdSendSignal(pidFD, unix.SIGCONT, nil, 0)
		}

		// Close the pidfd immediately so many stopped processes do not accumulate fds.
		_ = unix.Close(pidFD)
	}

	return nil
}

// enableSubtreeControllers enables the available managed controllers (cpu,
// memory) in cgroupDir/cgroup.subtree_control.
func (c *cgroupfs) enableSubtreeControllers(manager *cgroup2.Manager, cgroupDir string) error {
	available, err := manager.Controllers()
	if err != nil {
		return err
	}

	var controllers []string
	for _, controller := range []string{"cpu", "memory"} {
		if slices.Contains(available, controller) {
			controllers = append(controllers, "+"+controller)
		}
	}

	if len(controllers) == 0 {
		return nil
	}

	return os.WriteFile(filepath.Join(cgroupDir, "cgroup.subtree_control"), []byte(strings.Join(controllers, " ")), 0o644)
}

// toCgroup2Resources converts resources into cgroup2 resources for finite
// limits and cpu.max. An unlimited memory limit (0) is left nil here and
// written as "max" by applyUnlimitedMemoryLimits, because cgroup2 writes memory
// limits as decimal integers only.
func (c *cgroupfs) toCgroup2Resources(resources cgroup.Resources) *cgroup2.Resources {
	cpuMax := cgroup2.NewCPUMax(nil, nil)
	if resources.CPUs > 0 {
		quota := int64(math.Round(resources.CPUs * cpuPeriodMicroseconds))
		period := uint64(cpuPeriodMicroseconds)
		cpuMax = cgroup2.NewCPUMax(&quota, &period)
	}

	memory := &cgroup2.Memory{}
	if resources.MemoryHigh > 0 {
		memoryHigh := int64(resources.MemoryHigh)
		memory.High = &memoryHigh
	}

	if resources.MemoryMax != nil && *resources.MemoryMax > 0 {
		memoryMax := int64(*resources.MemoryMax)
		memory.Max = &memoryMax
	}

	return &cgroup2.Resources{
		CPU:    &cgroup2.CPU{Max: cpuMax},
		Memory: memory,
	}
}

// applyUnlimitedMemoryLimits writes "max" to memory.high and memory.max of the
// cgroup at cgroupDir for each limit set to 0, unlimited.
func (c *cgroupfs) applyUnlimitedMemoryLimits(cgroupDir string, resources cgroup.Resources) error {
	if resources.MemoryHigh == 0 {
		if err := os.WriteFile(filepath.Join(cgroupDir, "memory.high"), []byte("max"), 0o644); err != nil {
			return err
		}
	}

	if resources.MemoryMax != nil && *resources.MemoryMax == 0 {
		if err := os.WriteFile(filepath.Join(cgroupDir, "memory.max"), []byte("max"), 0o644); err != nil {
			return err
		}
	}

	return nil
}

// waitForProcessesExit polls manager until all processes in the cgroup have
// exited, cgroup.StopTimeout expires, or ctx is done.
func (c *cgroupfs) waitForProcessesExit(ctx context.Context, manager *cgroup2.Manager) (bool, error) {
	timeout := time.NewTimer(cgroup.StopTimeout)
	defer timeout.Stop()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		pids, err := manager.Procs(true)
		if errors.Is(err, os.ErrNotExist) || (err == nil && len(pids) == 0) {
			return true, nil
		}

		if err != nil {
			return false, err
		}

		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timeout.C:
			return false, nil
		case <-ticker.C:
		}
	}
}
