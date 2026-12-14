/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package cgroupfs

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/cgroups/v3/cgroup2"
	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
)

var mockCgroupParent = "/nydustest" + strconv.Itoa(os.Getpid())

func TestCgroupfs_toCgroup2Resources(t *testing.T) {
	tests := []struct {
		name      string
		resources cgroup.Resources
		expect    func(t *testing.T, got *cgroup2.Resources)
	}{
		{
			name:      "unlimited cpu and memory",
			resources: cgroup.NewResources(cgroup.WithMemoryMax(0)),
			expect: func(t *testing.T, got *cgroup2.Resources) {
				assert := assert.New(t)
				assert.Equal(cgroup2.CPUMax("max 100000"), got.CPU.Max)
				assert.Nil(got.Memory.Max)
				assert.Nil(got.Memory.High)
			},
		},
		{
			name:      "finite limits",
			resources: cgroup.NewResources(cgroup.WithMemoryMax(8<<30), cgroup.WithMemoryHigh(6<<30), cgroup.WithCPUs(2.5)),
			expect: func(t *testing.T, got *cgroup2.Resources) {
				assert := assert.New(t)
				assert.Equal(cgroup2.CPUMax("250000 100000"), got.CPU.Max)
				if assert.NotNil(got.Memory.Max) {
					assert.Equal(int64(8<<30), *got.Memory.Max)
				}
				if assert.NotNil(got.Memory.High) {
					assert.Equal(int64(6<<30), *got.Memory.High)
				}
			},
		},
		{
			name:      "unset memory max",
			resources: cgroup.NewResources(cgroup.WithMemoryHigh(1<<30), cgroup.WithCPUs(1)),
			expect: func(t *testing.T, got *cgroup2.Resources) {
				assert := assert.New(t)
				assert.Equal(cgroup2.CPUMax("100000 100000"), got.CPU.Max)
				assert.Nil(got.Memory.Max)
				if assert.NotNil(got.Memory.High) {
					assert.Equal(int64(1<<30), *got.Memory.High)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cg := &cgroupfs{parent: mockCgroupParent}
			tc.expect(t, cg.toCgroup2Resources(tc.resources))
		})
	}
}

func TestCgroupfs_Start(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, cg *cgroupfs, sleep string)
	}{
		{
			name: "starts a process in its child cgroup and stops it",
			expect: func(t *testing.T, cg *cgroupfs, sleep string) {
				assert := assert.New(t)
				process := cgroup.NewProcess(
					"nydusd-aa",
					[]string{sleep, "300"},
					cgroup.NewResources(cgroup.WithMemoryHigh(1<<30), cgroup.WithCPUs(1)),
				)
				if !assert.NoError(cg.Start(context.Background(), process)) {
					t.FailNow()
				}

				state, err := cg.State(context.Background(), "nydusd-aa")
				assert.NoError(err)
				assert.Equal(cgroup.StateActive, state)

				dir := filepath.Join(unifiedMountpoint, cg.parent, "nydusd-aa")
				memoryHigh, err := os.ReadFile(filepath.Join(dir, "memory.high"))
				assert.NoError(err)
				assert.Equal("1073741824\n", string(memoryHigh))

				cpuMax, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
				assert.NoError(err)
				assert.Equal("100000 100000\n", string(cpuMax))

				assert.ErrorIs(cg.Start(context.Background(), cgroup.NewProcess(
					"nydusd-aa",
					[]string{sleep, "300"},
					cgroup.NewResources(cgroup.WithMemoryHigh(2<<30), cgroup.WithCPUs(2)),
				)), errdefs.ErrAlreadyExists)

				memoryHigh, err = os.ReadFile(filepath.Join(dir, "memory.high"))
				assert.NoError(err)
				assert.Equal("1073741824\n", string(memoryHigh))

				assert.NoError(cg.SetResources(context.Background(), "nydusd-aa", cgroup.NewResources(cgroup.WithCPUs(2))))

				memoryHigh, err = os.ReadFile(filepath.Join(dir, "memory.high"))
				assert.NoError(err)
				assert.Equal("max\n", string(memoryHigh))

				cpuMax, err = os.ReadFile(filepath.Join(dir, "cpu.max"))
				assert.NoError(err)
				assert.Equal("200000 100000\n", string(cpuMax))

				assert.NoError(cg.Stop(context.Background(), "nydusd-aa"))
				assert.NoDirExists(dir)

				state, err = cg.State(context.Background(), "nydusd-aa")
				assert.NoError(err)
				assert.Equal(cgroup.StateInactive, state)
			},
		},
		{
			name: "cleans up child cgroup when exec fails",
			expect: func(t *testing.T, cg *cgroupfs, sleep string) {
				assert := assert.New(t)
				err := cg.Start(context.Background(), cgroup.NewProcess("nydusd-bad", []string{"/nonexistent-nydus-binary"}, cgroup.NewResources()))
				assert.Error(err)
				assert.NoDirExists(filepath.Join(unifiedMountpoint, cg.parent, "nydusd-bad"))
			},
		},
		{
			name: "stop removes empty cgroup and honors context deadline",
			expect: func(t *testing.T, cg *cgroupfs, sleep string) {
				assert := assert.New(t)
				assert.NoError(cg.SetParentResources(context.Background(), cgroup.NewResources()))

				subtree, err := os.ReadFile(filepath.Join(unifiedMountpoint, cg.parent, "cgroup.subtree_control"))
				assert.NoError(err)
				assert.Contains(string(subtree), "cpu")
				assert.Contains(string(subtree), "memory")

				emptyDir := filepath.Join(unifiedMountpoint, cg.parent, "nydusd-empty")
				assert.NoError(os.Mkdir(emptyDir, 0o755))
				assert.NoError(cg.Stop(context.Background(), "nydusd-empty"))
				assert.NoDirExists(emptyDir)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				assert.NoError(cg.Start(ctx, cgroup.NewProcess("nydusd-quick", []string{sleep, "300"}, cgroup.NewResources())))
				assert.NoError(cg.Stop(ctx, "nydusd-quick"))
				assert.NoDirExists(filepath.Join(unifiedMountpoint, cg.parent, "nydusd-quick"))
			},
		},
		{
			name: "process without a command",
			expect: func(t *testing.T, cg *cgroupfs, sleep string) {
				assert := assert.New(t)
				err := cg.Start(context.Background(), cgroup.NewProcess("nydusd-aa", nil, cgroup.NewResources()))
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.NoDirExists(filepath.Join(unifiedMountpoint, cg.parent, "nydusd-aa"))
			},
		},
		{
			name: "stop of an unknown process",
			expect: func(t *testing.T, cg *cgroupfs, sleep string) {
				assert := assert.New(t)
				assert.NoError(cg.Stop(context.Background(), "nydusd-aa"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if os.Getuid() != 0 || cgroups.Mode() != cgroups.Unified {
				t.Skip("needs root on cgroup v2")
			}

			sleep, err := exec.LookPath("sleep")
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			cg := &cgroupfs{parent: mockCgroupParent}
			t.Cleanup(func() {
				parentDir := filepath.Join(unifiedMountpoint, cg.parent)
				entries, err := os.ReadDir(parentDir)
				if errors.Is(err, os.ErrNotExist) {
					return
				}
				assert.NoError(t, err)

				for _, entry := range entries {
					if entry.IsDir() {
						assert.NoError(t, cg.Stop(context.Background(), entry.Name()))
					}
				}
				assert.NoError(t, os.Remove(parentDir))
			})

			tc.expect(t, cg, sleep)
		})
	}
}

func TestCgroupfs_StateAndList(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, cg *cgroupfs, sleep string)
		expect func(t *testing.T, cg *cgroupfs)
	}{
		{
			name:  "missing parent returns empty list and max memory usage",
			setup: func(t *testing.T, cg *cgroupfs, sleep string) {},
			expect: func(t *testing.T, cg *cgroupfs) {
				assert := assert.New(t)
				states, err := cg.List(context.Background(), "nydusd-")
				assert.NoError(err)
				assert.Empty(states)

				state, err := cg.State(context.Background(), "nydusd-aa")
				assert.NoError(err)
				assert.Equal(cgroup.StateInactive, state)

				usage, err := cg.ParentMemoryUsage(context.Background())
				assert.NoError(err)
				assert.Equal(uint64(math.MaxUint64), usage)

				err = cg.SetResources(context.Background(), "nydusd-aa", cgroup.NewResources(cgroup.WithMemoryHigh(1<<30)))
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "lists matching children by running processes",
			setup: func(t *testing.T, cg *cgroupfs, sleep string) {
				if !assert.NoError(t, cg.SetParentResources(context.Background(), cgroup.NewResources())) {
					t.FailNow()
				}

				if !assert.NoError(t, cg.Start(context.Background(), cgroup.NewProcess("nydusd-aa", []string{sleep, "300"}, cgroup.NewResources()))) {
					t.FailNow()
				}

				for _, name := range []string{"nydusd-bb", "other-cc"} {
					if !assert.NoError(t, os.Mkdir(filepath.Join(unifiedMountpoint, cg.parent, name), 0o755)) {
						t.FailNow()
					}
				}
			},
			expect: func(t *testing.T, cg *cgroupfs) {
				assert := assert.New(t)
				states, err := cg.List(context.Background(), "nydusd-")
				assert.NoError(err)
				assert.Equal(map[string]cgroup.State{
					"nydusd-aa": cgroup.StateActive,
					"nydusd-bb": cgroup.StateInactive,
				}, states)

				usage, err := cg.ParentMemoryUsage(context.Background())
				assert.NoError(err)
				assert.Less(usage, uint64(math.MaxUint64))

				memoryHigh, err := os.ReadFile(filepath.Join(unifiedMountpoint, cg.parent, "memory.high"))
				assert.NoError(err)
				assert.Equal("max\n", string(memoryHigh))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if os.Getuid() != 0 || cgroups.Mode() != cgroups.Unified {
				t.Skip("needs root on cgroup v2")
			}

			sleep, err := exec.LookPath("sleep")
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			cg := &cgroupfs{parent: mockCgroupParent}
			t.Cleanup(func() {
				parentDir := filepath.Join(unifiedMountpoint, cg.parent)
				entries, err := os.ReadDir(parentDir)
				if errors.Is(err, os.ErrNotExist) {
					return
				}
				assert.NoError(t, err)

				for _, entry := range entries {
					if entry.IsDir() {
						assert.NoError(t, cg.Stop(context.Background(), entry.Name()))
					}
				}
				assert.NoError(t, os.Remove(parentDir))
			})

			tc.setup(t, cg, sleep)
			tc.expect(t, cg)
		})
	}
}

func TestCgroupfs_configureProcess(t *testing.T) {
	if os.Getenv("NYDUS_TEST_UNPRIV_OOM") == "1" {
		cg := &cgroupfs{parent: mockCgroupParent}
		assert.NoError(t, cg.configureProcess(os.Getpid(), cgroup.NewProcess("nydusd-aa", nil, cgroup.NewResources(), cgroup.WithOOMScoreAdjust(-999))))
		return
	}

	tests := []struct {
		name   string
		expect func(t *testing.T, cg *cgroupfs)
	}{
		{
			name: "missing process is ignored",
			expect: func(t *testing.T, cg *cgroupfs) {
				assert := assert.New(t)
				assert.NoError(cg.configureProcess(1<<22, cgroup.NewProcess("nydusd-aa", nil, cgroup.NewResources(), cgroup.WithOOMScoreAdjust(-999))))
			},
		},
		{
			name: "unprivileged oom_score_adj write is ignored",
			expect: func(t *testing.T, cg *cgroupfs) {
				assert := assert.New(t)
				if os.Geteuid() != 0 {
					assert.NoError(cg.configureProcess(os.Getpid(), cgroup.NewProcess("nydusd-aa", nil, cgroup.NewResources(), cgroup.WithOOMScoreAdjust(-999))))
					return
				}

				binPath := filepath.Join(t.TempDir(), "cgroupfs.test")
				src, err := os.Open(os.Args[0])
				if !assert.NoError(err) {
					t.FailNow()
				}

				dst, err := os.OpenFile(binPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
				if !assert.NoError(err) {
					_ = src.Close()
					t.FailNow()
				}

				_, copyErr := io.Copy(dst, src)
				closeDstErr := dst.Close()
				closeSrcErr := src.Close()
				if !assert.NoError(copyErr) || !assert.NoError(closeDstErr) || !assert.NoError(closeSrcErr) {
					t.FailNow()
				}

				cmd := exec.Command(binPath, "-test.run=^TestCgroupfs_configureProcess$")
				cmd.Env = append(os.Environ(), "NYDUS_TEST_UNPRIV_OOM=1")
				cmd.SysProcAttr = &syscall.SysProcAttr{
					Cloneflags:  syscall.CLONE_NEWUSER,
					UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1}},
					GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1}},
				}
				out, err := cmd.CombinedOutput()
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) {
					t.Skip("user namespaces are unavailable")
				}

				assert.NoError(err, string(out))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, &cgroupfs{parent: mockCgroupParent})
		})
	}
}
