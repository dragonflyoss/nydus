/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	cgroupmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

var (
	mockPreheatName = preheatNamePrefix + mockID

	mockOtherPreheatName = preheatNamePrefix + mockOtherID

	mockPreheatCredential = &PreheatCredential{Username: "user", Password: "pass"}

	mockPreheatToken = &PreheatCredential{BearerToken: "token"}

	mockPreheatSucceeded = &Preheat{
		State: PreheatStateSucceeded,
		Blobs: []PreheatBlob{
			{Digest: "sha256:" + mockBlobID, ContentLength: 512, FinishedContentLength: 512, IsFinished: true},
			{Digest: "sha256:" + mockOtherBlobID, ContentLength: 512, FinishedContentLength: 512, IsFinished: true},
		},
		UpdatedAt: time.Now(),
	}

	mockPreheatFailed = &Preheat{
		State: PreheatStateFailed,
		Blobs: []PreheatBlob{
			{Digest: "sha256:" + mockBlobID, ContentLength: 512, FinishedContentLength: 512, IsFinished: true},
			{Digest: "sha256:" + mockOtherBlobID, ContentLength: 512},
		},
		Description: "blob sha256:" + mockOtherBlobID + ": 401 Unauthorized",
		UpdatedAt:   time.Now(),
	}

	mockPreheatRunning = &Preheat{
		State: PreheatStateRunning,
		Blobs: []PreheatBlob{
			{Digest: "sha256:" + mockBlobID, ContentLength: 512, FinishedContentLength: 512, IsFinished: true},
			{Digest: "sha256:" + mockOtherBlobID, ContentLength: 512},
		},
		UpdatedAt: time.Now(),
	}
)

func writeMockPreheatState(dir string, progress *Preheat) error {
	data, err := json.Marshal(progress)
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(dir, preheatStateFile), data, 0o600)
}

func newTestPreheatFS(t *testing.T, cg cgroup.Cgroup) (*fileSystem, *Image) {
	t.Helper()

	root := t.TempDir()
	cfg := config.New()
	cfg.RootDir = filepath.Join(root, "lib")
	cfg.RuntimeDir = filepath.Join(root, "run")
	cfg.Registry.ConfigPath = ""
	cfg.Nydusd.Binary = filepath.Join(root, "nydus")
	cfg.Nydusd.MountTimeout = 2 * time.Second
	assert.NoError(t, os.CopyFS(root, mockRootFS))
	assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

	f := &fileSystem{
		cgroup: cg,
	}
	f.cfg.Store(cfg)
	f.preheater = newPreheater(&f.cfg, f.cgroup)

	image := &Image{
		ChainID:       mockChainID,
		Ref:           mockImageRef,
		SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"),
		PrefetchScope: "all",
	}
	return f, image
}

func TestPreheatCredential_option(t *testing.T) {
	tests := []struct {
		name       string
		credential *PreheatCredential
		expect     func(t *testing.T, cfg *config.NydusConfig)
	}{
		{
			name:       "basic credential",
			credential: mockPreheatCredential,
			expect: func(t *testing.T, cfg *config.NydusConfig) {
				assert := assert.New(t)
				assert.Equal(mockCredential, cfg.Backend.Config.Auth)
				assert.Empty(cfg.Backend.Config.RegistryToken)
			},
		},
		{
			name:       "bearer token",
			credential: mockPreheatToken,
			expect: func(t *testing.T, cfg *config.NydusConfig) {
				assert := assert.New(t)
				assert.Equal("token", cfg.Backend.Config.RegistryToken)
				assert.Empty(cfg.Backend.Config.Auth)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, config.New().NewNydusConfig("https://registry.example.com", "team/app", false, nil, tc.credential.option()))
		})
	}
}

func TestFileSystem_PreheatImage(t *testing.T) {
	releaseFirst := make(chan struct{})
	tests := []struct {
		name    string
		running bool
		mock    func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem)
		expect  func(t *testing.T, f *fileSystem, image *Image)
	}{
		{
			name:    "download every blob of an image and remove logs on success",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatSucceeded)
				}).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateInactive, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.PreheatCount)
				failures := testutil.ToFloat64(metrics.PreheatFailureCount)
				var before dto.Metric
				assert.NoError(metrics.PreheatDuration.(prometheus.Metric).Write(&before))

				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateSucceeded
				}, time.Second, time.Millisecond)

				f.Close()

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateSucceeded, preheat.State)
				assert.Equal(mockPreheatSucceeded.Blobs, preheat.Blobs)
				assert.Empty(preheat.Description)
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
				assert.NoDirExists(f.cfg.Load().PreheatRootDir(mockID))

				var after dto.Metric
				assert.NoError(metrics.PreheatDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total+1, testutil.ToFloat64(metrics.PreheatCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.PreheatFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount()+1, after.GetHistogram().GetSampleCount())
			},
		},
		{
			name: "keep the running preheat of the same image and stop it on close",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatRunning)
				}).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateActive, nil).AnyTimes()
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateRunning && len(preheat.Blobs) > 0
				}, time.Second, time.Millisecond)
				first, err := f.StatPreheat(mockChainID)
				assert.NoError(err)

				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatToken))
				second, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateRunning, second.State)
				assert.Equal(first.CreatedAt, second.CreatedAt)
				assert.Equal(mockPreheatRunning.Blobs, second.Blobs)

				f.Close()
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
			},
		},
		{
			name: "wipe credential and keep marker directory when stopping preheat on close fails",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateActive, nil).AnyTimes()
				m.Stop(gomock.Any(), mockPreheatName).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				dir := f.cfg.Load().PreheatRuntimeDir(mockID)
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateRunning
				}, time.Second, time.Millisecond)
				assert.FileExists(filepath.Join(dir, "config.yaml"))

				f.Close()
				assert.NoFileExists(filepath.Join(dir, "config.yaml"))
				assert.DirExists(dir)
			},
		},
		{
			name:    "reject when max concurrent preheats are active",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, proc *cgroup.Process) error {
					id := mockID
					if proc.Name == mockOtherPreheatName {
						id = mockOtherID
					}

					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(id), mockPreheatSucceeded)
				}).Times(2)
				m.State(gomock.Any(), mockPreheatName).DoAndReturn(func(context.Context, string) (cgroup.State, error) {
					select {
					case <-releaseFirst:
						return cgroup.StateInactive, nil
					default:
						return cgroup.StateActive, nil
					}
				}).AnyTimes()
				m.State(gomock.Any(), mockOtherPreheatName).Return(cgroup.StateInactive, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
				m.Stop(gomock.Any(), mockOtherPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				other := *image
				other.ChainID = "sha256:" + mockOtherID
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.ErrorIs(f.PreheatImage(t.Context(), &other, mockPreheatCredential), errdefs.ErrResourceExhausted)
				close(releaseFirst)

				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateSucceeded
				}, time.Second, time.Millisecond)

				assert.Eventually(func() bool {
					return f.PreheatImage(t.Context(), &other, mockPreheatCredential) == nil
				}, time.Second, time.Millisecond)
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(other.ChainID)
					return err == nil && preheat.State == PreheatStateSucceeded
				}, time.Second, time.Millisecond)
			},
		},
		{
			name:    "process that reports a failed blob retains log dir",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatFailed)
				}).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.State(""), errors.New("foo")).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateFailed, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				total := testutil.ToFloat64(metrics.PreheatCount)
				failures := testutil.ToFloat64(metrics.PreheatFailureCount)
				var before dto.Metric
				assert.NoError(metrics.PreheatDuration.(prometheus.Metric).Write(&before))

				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateFailed
				}, time.Second, time.Millisecond)

				f.Close()

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateFailed, preheat.State)
				assert.Equal(mockPreheatFailed.Description, preheat.Description)
				assert.Equal(mockPreheatFailed.Blobs, preheat.Blobs)
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
				assert.DirExists(f.cfg.Load().PreheatLogDir(mockID))

				var after dto.Metric
				assert.NoError(metrics.PreheatDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total+1, testutil.ToFloat64(metrics.PreheatCount))
				assert.Equal(failures+1, testutil.ToFloat64(metrics.PreheatFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
			},
		},
		{
			name:    "process that exits without a result",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateInactive, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateFailed
				}, time.Second, time.Millisecond)

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateFailed, preheat.State)
				assert.Equal("preheat process exited without a result, see "+f.cfg.Load().PreheatLogDir(mockID), preheat.Description)
			},
		},
		{
			name:    "process that does not start",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateFailed
				}, time.Second, time.Millisecond)

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateFailed, preheat.State)
				assert.Equal("start preheat: foo, see "+f.cfg.Load().PreheatLogDir(mockID), preheat.Description)
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
			},
		},
		{
			name:    "bootstrap layer without a bootstrap",
			running: true,
			mock:    func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				assert.NoError(os.Remove(filepath.Join(image.SnapshotFSDir, "image", bootstrapFile)))
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateFailed
				}, time.Second, time.Millisecond)

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateFailed, preheat.State)
				assert.Contains(preheat.Description, "start preheat: stat ")
			},
		},
		{
			name:    "replace a finished preheat and evict expired ones",
			running: true,
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *cgroup.Process) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatSucceeded)
				}).Times(1)
				m.State(gomock.Any(), mockPreheatName).Return(cgroup.StateInactive, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				f.preheater.mu.Lock()
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:     PreheatStateFailed,
					CreatedAt: time.Now().Add(-time.Hour),
					UpdatedAt: time.Now().Add(-time.Minute),
				}
				f.preheater.jobs[daemonID(mockOtherID)] = &Preheat{
					State:     PreheatStateFailed,
					CreatedAt: time.Now().Add(-preheatRetention - time.Hour),
					UpdatedAt: time.Now().Add(-preheatRetention - time.Minute),
				}
				f.preheater.mu.Unlock()

				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateSucceeded
				}, time.Second, time.Millisecond)

				_, err := f.StatPreheat("sha256:" + mockOtherID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "chain id that is invalid",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				image.ChainID = "foo"
				assert.ErrorIs(f.PreheatImage(t.Context(), image, mockPreheatCredential), errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "reference that is invalid",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				image.Ref = mockInvalidRef
				assert.Error(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
			},
		},
		{
			name: "request with canceled context",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				assert.ErrorIs(f.PreheatImage(ctx, image, mockPreheatCredential), context.Canceled)
				_, err := f.StatPreheat(mockChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "request after preheater stops",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				f.Close()
				assert.ErrorIs(f.PreheatImage(t.Context(), image, mockPreheatCredential), errdefs.ErrUnavailable)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)

			f, image := newTestPreheatFS(t, mockCgroup)
			f.preheater.pollInterval = time.Millisecond
			tc.mock(mockCgroup.EXPECT(), f)
			if tc.running {
				t.Cleanup(f.Close)
			}

			tc.expect(t, f, image)
		})
	}
}

func TestPreheater_startJob(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(m *cgroupmocks.MockCgroupMockRecorder, started *atomic.Pointer[cgroup.Process])
		expect func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process])
	}{
		{
			name: "start the process of a preheat read with a basic credential",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, started *atomic.Pointer[cgroup.Process]) {
				m.Start(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, proc *cgroup.Process) error {
					started.Store(proc)
					return nil
				}).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				runtimeDir := cfg.PreheatRuntimeDir(mockID)
				logDir := cfg.PreheatLogDir(mockID)
				ref, err := registry.ParseReference(image.Ref)
				assert.NoError(err)

				assert.NoError(f.preheater.startJob(t.Context(), cfg, daemonID(mockID), image, ref, mockPreheatCredential))
				assert.FileExists(filepath.Join(cfg.CacheDir(), mockBlobID+config.CacheBlobMetaSuffix))

				configPath := filepath.Join(runtimeDir, "config.yaml")
				info, err := os.Stat(configPath)
				assert.NoError(err)
				assert.Equal(os.FileMode(0o600), info.Mode().Perm())

				rendered, err := os.ReadFile(configPath)
				assert.NoError(err)
				assert.Contains(string(rendered), "auth: "+mockCredential)
				assert.Contains(string(rendered), "repository: team/app")
				assert.NotContains(string(rendered), "registry_token:")

				proc := started.Load()
				assert.Equal(mockPreheatName, proc.Name)
				assert.Equal(cgroup.Resources{
					MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
					CPUs:       cfg.Cgroup.Daemon.CPUs,
				}, proc.Resources)
				assert.Equal(cfg.Nydusd.Binary, proc.Args[0])
				assert.Equal([]string{
					"preheat",
					"--bootstrap", filepath.Join(image.SnapshotFSDir, "image", bootstrapFile),
					"--config", configPath,
					"--state-file", filepath.Join(runtimeDir, preheatStateFile),
					"--log-level", cfg.Nydusd.Log.Level,
					"--log-dir", logDir,
					"--log-max-files", "1",
					"--console=false",
				}, proc.Args[1:])
				assert.NotContains(strings.Join(proc.Args, " "), mockCredential)
			},
		},
		{
			name: "render a bearer token",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder, started *atomic.Pointer[cgroup.Process]) {
				m.Start(gomock.Any(), gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[cgroup.Process]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				runtimeDir := cfg.PreheatRuntimeDir(mockID)
				ref, err := registry.ParseReference(image.Ref)
				assert.NoError(err)

				assert.NoError(f.preheater.startJob(t.Context(), cfg, daemonID(mockID), image, ref, mockPreheatToken))
				rendered, err := os.ReadFile(filepath.Join(runtimeDir, "config.yaml"))
				assert.NoError(err)
				assert.Contains(string(rendered), "registry_token: token")
				assert.NotContains(string(rendered), "auth:")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			var started atomic.Pointer[cgroup.Process]
			tc.mock(mockCgroup.EXPECT(), &started)

			f, image := newTestPreheatFS(t, mockCgroup)
			tc.expect(t, f, image, &started)
		})
	}
}

func TestFileSystem_StatPreheat(t *testing.T) {
	tests := []struct {
		name    string
		chainID string
		prepare func(t *testing.T, f *fileSystem)
		expect  func(t *testing.T, preheat *Preheat, err error)
	}{
		{
			name:    "chain id that is invalid",
			chainID: "foo",
			prepare: func(t *testing.T, f *fileSystem) {},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
			},
		},
		{
			name:    "preheat that does not exist",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name:    "finished preheat",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {
				createdAt := time.Now().Add(-2 * time.Hour)
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:       PreheatStateFailed,
					Blobs:       mockPreheatFailed.Blobs,
					Description: mockPreheatFailed.Description,
					CreatedAt:   createdAt,
					UpdatedAt:   time.Now().Add(-time.Hour),
				}
			},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(PreheatStateFailed, preheat.State)
				assert.Equal(mockPreheatFailed.Description, preheat.Description)
				assert.True(preheat.UpdatedAt.After(preheat.CreatedAt))
			},
		},
		{
			name:    "finished preheat that expired",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:     PreheatStateSucceeded,
					CreatedAt: time.Now().Add(-preheatRetention - time.Hour),
					UpdatedAt: time.Now().Add(-preheatRetention - time.Minute),
				}
			},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name:    "pending preheat",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {
				now := time.Now()
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:     PreheatStatePending,
					CreatedAt: now,
					UpdatedAt: now,
				}
			},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(PreheatStatePending, preheat.State)
				assert.Equal(preheat.CreatedAt, preheat.UpdatedAt)
				assert.Empty(preheat.Blobs)
			},
		},
		{
			name:    "running preheat without state file yet",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {
				now := time.Now()
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:     PreheatStateRunning,
					CreatedAt: now,
					UpdatedAt: now,
				}
			},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(PreheatStateRunning, preheat.State)
				assert.Empty(preheat.Blobs)
			},
		},
		{
			name:    "running preheat with live progress",
			chainID: mockChainID,
			prepare: func(t *testing.T, f *fileSystem) {
				f.preheater.jobs[daemonID(mockID)] = &Preheat{
					State:     PreheatStateRunning,
					Blobs:     mockPreheatRunning.Blobs,
					CreatedAt: time.Now().Add(-time.Minute),
					UpdatedAt: mockPreheatRunning.UpdatedAt,
				}
			},
			expect: func(t *testing.T, preheat *Preheat, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(PreheatStateRunning, preheat.State)
				assert.Equal(mockPreheatRunning.Blobs, preheat.Blobs)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			f, _ := newTestPreheatFS(t, cgroupmocks.NewMockCgroup(ctl))

			tc.prepare(t, f)
			preheat, err := f.StatPreheat(tc.chainID)
			tc.expect(t, preheat, err)
		})
	}
}

func TestPreheater_cleanupStale(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(m *cgroupmocks.MockCgroupMockRecorder)
		expect func(t *testing.T, f *fileSystem)
	}{
		{
			name: "nothing left by a previous run",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{}, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				f.preheater.cleanupStale(t.Context())
			},
		},
		{
			name: "stop running processes, remove stale runtime dirs and prune expired log dirs",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{
					mockPreheatName:         cgroup.StateActive,
					mockOtherPreheatName:    cgroup.StateInactive,
					"nydusd-preheat-helper": cgroup.StateActive,
				}, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
				m.Stop(gomock.Any(), mockOtherPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockID), 0o700))
				assert.NoError(os.WriteFile(filepath.Join(cfg.PreheatRuntimeDir(mockID), "config.yaml"), nil, 0o600))
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockOtherID), 0o700))
				assert.NoError(os.MkdirAll(filepath.Join(cfg.PreheatRuntimesDir(), "foo"), 0o700))

				oldTime := time.Now().Add(-preheatRetention - time.Hour)
				assert.NoError(os.MkdirAll(cfg.PreheatLogDir(mockID), 0o700))
				assert.NoError(os.Chtimes(cfg.PreheatRootDir(mockID), oldTime, oldTime))
				assert.NoError(os.MkdirAll(cfg.PreheatLogDir(mockOtherID), 0o700))

				f.preheater.cleanupStale(t.Context())
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockID))
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockOtherID))
				assert.DirExists(filepath.Join(cfg.PreheatRuntimesDir(), "foo"))
				assert.NoDirExists(cfg.PreheatRootDir(mockID))
				assert.DirExists(cfg.PreheatRootDir(mockOtherID))
			},
		},
		{
			name: "remove stale directories even when listing processes fails",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.List(gomock.Any(), preheatNamePrefix).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockID), 0o700))

				f.preheater.cleanupStale(t.Context())
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockID))
			},
		},
		{
			name: "stop stale processes when preheat directory cannot be read",
			mock: func(m *cgroupmocks.MockCgroupMockRecorder) {
				m.List(gomock.Any(), preheatNamePrefix).Return(map[string]cgroup.State{
					mockPreheatName: cgroup.StateActive,
				}, nil).Times(1)
				m.Stop(gomock.Any(), mockPreheatName).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(filepath.Dir(cfg.PreheatRuntimesDir()), 0o700))
				assert.NoError(os.WriteFile(cfg.PreheatRuntimesDir(), nil, 0o600))

				f.preheater.cleanupStale(t.Context())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			tc.mock(mockCgroup.EXPECT())

			f, _ := newTestPreheatFS(t, mockCgroup)
			tc.expect(t, f)
		})
	}
}
