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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	storemocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
)

var (
	mockPreheatUnit = "nydusd-preheat-" + mockID + ".service"

	mockOtherPreheatUnit = "nydusd-preheat-" + mockOtherID + ".service"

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

func newTestPreheatFS(t *testing.T, mockSystemd systemd.Systemd) (*fileSystem, *Image) {
	t.Helper()

	root := t.TempDir()
	cfg := config.New()
	cfg.RootDir = filepath.Join(root, "lib")
	cfg.RuntimeDir = filepath.Join(root, "run")
	cfg.Registry.ConfigPath = ""
	cfg.Nydusd.Binary = filepath.Join(root, "nydus")
	cfg.Nydusd.MountTimeout = 2 * time.Second
	cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
	assert.NoError(t, os.CopyFS(root, mockRootFS))
	assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

	s, err := store.New(filepath.Join(root, "nydusd.db"))
	assert.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	f := &fileSystem{
		systemd: mockSystemd,
		store:   s,
		gcLock:  &sync.Mutex{},
	}
	f.cfg.Store(cfg)
	f.preheater = newPreheater(&f.cfg, f.systemd, f.store, f.gcLock)

	image := &Image{
		ChainID:       mockChainID,
		Ref:           mockImageRef,
		SnapshotFSDir: filepath.Join(root, "bootstrap", "fs"),
		PrefetchScope: "all",
	}
	return f, image
}

func TestPreheatCredential_apply(t *testing.T) {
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
			cfg := &config.NydusConfig{}
			tc.credential.apply(cfg)
			tc.expect(t, cfg)
		})
	}
}

func TestFileSystem_PreheatImage(t *testing.T) {
	releaseFirst := make(chan struct{})
	tests := []struct {
		name    string
		running bool
		mock    func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem)
		expect  func(t *testing.T, f *fileSystem, image *Image)
	}{
		{
			name:    "download every blob of an image",
			running: true,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatSucceeded)
				}).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.Eventually(func() bool {
					preheat, err := f.StatPreheat(mockChainID)
					return err == nil && preheat.State == PreheatStateSucceeded
				}, time.Second, time.Millisecond)

				preheat, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateSucceeded, preheat.State)
				assert.Equal(mockPreheatSucceeded.Blobs, preheat.Blobs)
				assert.Empty(preheat.Description)
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))

				blobs, err := f.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 2)
				for _, blob := range blobs {
					assert.Equal(uint64(512), blob.ContentLength)
					assert.True(mockPreheatSucceeded.UpdatedAt.Equal(blob.PreheatedAt))
					assert.True(mockPreheatSucceeded.UpdatedAt.Equal(blob.UpdatedAt))
					assert.True(blob.FailedAt.IsZero())
				}
			},
		},
		{
			name: "keep the running preheat of the same image and stop it on close",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatRunning)
				}).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateActive, nil).AnyTimes()
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, daemonUnitPattern).Return(map[string]systemd.ActiveState{}, nil).Times(2)
				m.StopUnit(gomock.Any(), mockPreheatUnit).Return(nil).Times(1)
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

				runningBlobs, err := f.ListRunningBlobs(t.Context())
				assert.NoError(err)
				assert.Equal(map[string]struct{}{mockBlobID: {}}, runningBlobs)

				assert.NoError(f.PreheatImage(t.Context(), image, mockPreheatToken))
				second, err := f.StatPreheat(mockChainID)
				assert.NoError(err)
				assert.Equal(PreheatStateRunning, second.State)
				assert.Equal(first.CreatedAt, second.CreatedAt)
				assert.Equal(mockPreheatRunning.Blobs, second.Blobs)

				f.Close()
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
				runningBlobs, err = f.ListRunningBlobs(t.Context())
				assert.NoError(err)
				assert.Empty(runningBlobs)
			},
		},
		{
			name: "wipe credential and keep marker directory when stopping preheat on close fails",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateActive, nil).AnyTimes()
				m.StopUnit(gomock.Any(), mockPreheatUnit).Return(errors.New("foo")).Times(1)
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, unit *systemd.Unit) error {
					id := mockID
					if unit.Name == mockOtherPreheatUnit {
						id = mockOtherID
					}

					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(id), mockPreheatSucceeded)
				}).Times(2)
				m.ActiveState(gomock.Any(), mockPreheatUnit).DoAndReturn(func(context.Context, string) (systemd.ActiveState, error) {
					select {
					case <-releaseFirst:
						return systemd.ActiveStateInactive, nil
					default:
						return systemd.ActiveStateActive, nil
					}
				}).AnyTimes()
				m.ActiveState(gomock.Any(), mockOtherPreheatUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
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
			name:    "process that reports a failed blob",
			running: true,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatFailed)
				}).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveState(""), errors.New("foo")).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateFailed, nil).Times(1)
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
				assert.Equal(mockPreheatFailed.Description, preheat.Description)
				assert.Equal(mockPreheatFailed.Blobs, preheat.Blobs)
				blobs, err := f.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 2)
				for _, blob := range blobs {
					assert.Equal(uint64(512), blob.ContentLength)
					assert.Equal(blob.ID == mockBlobID, mockPreheatFailed.UpdatedAt.Equal(blob.PreheatedAt))
					assert.Equal(blob.ID == mockOtherBlobID, mockPreheatFailed.UpdatedAt.Equal(blob.FailedAt))
				}
			},
		},
		{
			name:    "process that exits without a result",
			running: true,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).Return(nil).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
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
				assert.Equal("preheat process exited without a result, see journalctl -u "+mockPreheatUnit, preheat.Description)
			},
		},
		{
			name:    "unit that does not start",
			running: true,
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).Return(errors.New("foo")).Times(1)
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
				assert.Equal("start preheat: foo, see journalctl -u "+mockPreheatUnit, preheat.Description)
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
			},
		},
		{
			name:    "bootstrap layer without a bootstrap",
			running: true,
			mock:    func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {},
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(context.Context, *systemd.Unit) error {
					return writeMockPreheatState(f.cfg.Load().PreheatRuntimeDir(mockID), mockPreheatSucceeded)
				}).Times(1)
				m.ActiveState(gomock.Any(), mockPreheatUnit).Return(systemd.ActiveStateInactive, nil).Times(1)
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
					State:     PreheatStateSucceeded,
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				image.ChainID = "foo"
				assert.ErrorIs(f.PreheatImage(t.Context(), image, mockPreheatCredential), errdefs.ErrInvalidArgument)
			},
		},
		{
			name: "reference that is invalid",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {},
			expect: func(t *testing.T, f *fileSystem, image *Image) {
				assert := assert.New(t)
				image.Ref = mockInvalidRef
				assert.Error(f.PreheatImage(t.Context(), image, mockPreheatCredential))
				assert.NoDirExists(f.cfg.Load().PreheatRuntimeDir(mockID))
			},
		},
		{
			name: "request with canceled context",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {},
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
			mock: func(m *systemdmocks.MockSystemdMockRecorder, f *fileSystem) {},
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
			mockSystemd := systemdmocks.NewMockSystemd(ctl)

			f, image := newTestPreheatFS(t, mockSystemd)
			prevPollInterval := preheatPollInterval
			preheatPollInterval = time.Millisecond
			t.Cleanup(func() { preheatPollInterval = prevPollInterval })
			tc.mock(mockSystemd.EXPECT(), f)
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
		mock   func(m *systemdmocks.MockSystemdMockRecorder, started *atomic.Pointer[systemd.Unit])
		expect func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit])
	}{
		{
			name: "start the unit of a preheat read with a basic credential",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, started *atomic.Pointer[systemd.Unit]) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, unit *systemd.Unit) error {
					started.Store(unit)
					return nil
				}).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				dir := cfg.PreheatRuntimeDir(mockID)
				ref, err := registry.ParseReference(image.Ref)
				assert.NoError(err)

				job := &Preheat{}
				assert.NoError(f.preheater.startJob(t.Context(), cfg, daemonID(mockID), image, ref, mockPreheatCredential, dir, job))
				assert.Equal([]string{mockBlobID}, job.blobIDs)
				assert.FileExists(filepath.Join(cfg.CacheDir(), mockBlobID+config.CacheBlobMetaSuffix))

				rendered, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
				assert.NoError(err)
				assert.Contains(string(rendered), "auth: "+mockCredential)
				assert.Contains(string(rendered), "repository: team/app")
				assert.NotContains(string(rendered), "registry_token:")

				unit := started.Load()
				assert.Equal(mockPreheatUnit, unit.Name)
				assert.Equal(cfg.Cgroup.Slice, unit.Slice)
				assert.False(unit.Notify)
				assert.Equal(systemd.Resources{
					MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
					CPUs:       cfg.Cgroup.Daemon.CPUs,
				}, unit.Resources)
				assert.Equal(cfg.Nydusd.Binary, unit.ExecStart[0])
				assert.Equal([]string{
					"preheat",
					"--bootstrap", filepath.Join(image.SnapshotFSDir, "image", bootstrapFile),
					"--config", filepath.Join(dir, "config.yaml"),
					"--state-file", filepath.Join(dir, preheatStateFile),
					"--log-level", cfg.Nydusd.Log.Level,
					"--log-journald",
				}, unit.ExecStart[1:])
				assert.NotContains(strings.Join(unit.ExecStart, " "), mockCredential)
			},
		},
		{
			name: "render a bearer token",
			mock: func(m *systemdmocks.MockSystemdMockRecorder, started *atomic.Pointer[systemd.Unit]) {
				m.StartTransientUnit(gomock.Any(), gomock.Any()).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem, image *Image, started *atomic.Pointer[systemd.Unit]) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				dir := cfg.PreheatRuntimeDir(mockID)
				ref, err := registry.ParseReference(image.Ref)
				assert.NoError(err)

				assert.NoError(f.preheater.startJob(t.Context(), cfg, daemonID(mockID), image, ref, mockPreheatToken, dir, &Preheat{}))
				rendered, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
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
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			var started atomic.Pointer[systemd.Unit]
			tc.mock(mockSystemd.EXPECT(), &started)

			f, image := newTestPreheatFS(t, mockSystemd)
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
			f, _ := newTestPreheatFS(t, systemdmocks.NewMockSystemd(ctl))

			tc.prepare(t, f)
			preheat, err := f.StatPreheat(tc.chainID)
			tc.expect(t, preheat, err)
		})
	}
}

func TestPreheater_finishJobKeepsProgressVisibleUntilPublished(t *testing.T) {
	assert := assert.New(t)
	ctl := gomock.NewController(t)
	defer ctl.Finish()

	f, _ := newTestPreheatFS(t, systemdmocks.NewMockSystemd(ctl))
	records := storemocks.NewMockStore(ctl)
	f.preheater.store = records
	dir := f.cfg.Load().PreheatRuntimeDir(mockID)
	assert.NoError(os.MkdirAll(dir, 0o700))
	assert.NoError(os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("secret"), 0o600))
	assert.NoError(writeMockPreheatState(dir, mockPreheatSucceeded))

	job := &Preheat{
		State:     PreheatStateRunning,
		Blobs:     mockPreheatRunning.Blobs,
		CreatedAt: time.Now().Add(-time.Minute),
		UpdatedAt: mockPreheatRunning.UpdatedAt,
	}
	f.preheater.jobs[daemonID(mockID)] = job

	records.EXPECT().UpdateBlobs([]string{mockBlobID, mockOtherBlobID}, gomock.Any()).DoAndReturn(func([]string, func(*store.Blob)) error {
		assert.NoDirExists(dir)
		preheat, err := f.StatPreheat(mockChainID)
		assert.NoError(err)
		assert.Equal(PreheatStateRunning, preheat.State)
		assert.Equal(mockPreheatRunning.Blobs, preheat.Blobs)
		return nil
	}).Times(1)

	f.preheater.finishJob(t.Context(), daemonID(mockID), job, dir, nil)

	preheat, err := f.StatPreheat(mockChainID)
	assert.NoError(err)
	assert.Equal(PreheatStateSucceeded, preheat.State)
	assert.Equal(mockPreheatSucceeded.Blobs, preheat.Blobs)
}

func TestFileSystem_cleanupStalePreheats(t *testing.T) {
	tests := []struct {
		name   string
		mock   func(m *systemdmocks.MockSystemdMockRecorder)
		expect func(t *testing.T, f *fileSystem)
	}{
		{
			name: "nothing left by a previous run",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {},
			expect: func(t *testing.T, f *fileSystem) {
				f.cleanupStalePreheats(t.Context())
			},
		},
		{
			name: "stop running units and remove stale directories",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{
					mockPreheatUnit:                 systemd.ActiveStateActive,
					mockOtherPreheatUnit:            systemd.ActiveStateInactive,
					"nydusd-preheat-helper.service": systemd.ActiveStateActive,
				}, nil).Times(1)
				m.StopUnit(gomock.Any(), mockPreheatUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockID), 0o700))
				assert.NoError(os.WriteFile(filepath.Join(cfg.PreheatRuntimeDir(mockID), "config.yaml"), nil, 0o600))
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockOtherID), 0o700))
				assert.NoError(os.MkdirAll(filepath.Join(cfg.PreheatRuntimesDir(), "foo"), 0o700))

				f.cleanupStalePreheats(t.Context())
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockID))
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockOtherID))
				assert.DirExists(filepath.Join(cfg.PreheatRuntimesDir(), "foo"))
			},
		},
		{
			name: "remove stale directories even when listing units fails",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(cfg.PreheatRuntimeDir(mockID), 0o700))

				f.cleanupStalePreheats(t.Context())
				assert.NoDirExists(cfg.PreheatRuntimeDir(mockID))
			},
		},
		{
			name: "stop stale units when preheat directory cannot be read",
			mock: func(m *systemdmocks.MockSystemdMockRecorder) {
				m.ListUnits(gomock.Any(), config.DefaultCgroupSlice, preheatUnitPattern).Return(map[string]systemd.ActiveState{
					mockPreheatUnit: systemd.ActiveStateActive,
				}, nil).Times(1)
				m.StopUnit(gomock.Any(), mockPreheatUnit).Return(nil).Times(1)
			},
			expect: func(t *testing.T, f *fileSystem) {
				assert := assert.New(t)
				cfg := f.cfg.Load()
				assert.NoError(os.MkdirAll(filepath.Dir(cfg.PreheatRuntimesDir()), 0o700))
				assert.NoError(os.WriteFile(cfg.PreheatRuntimesDir(), nil, 0o600))

				f.cleanupStalePreheats(t.Context())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			mockSystemd := systemdmocks.NewMockSystemd(ctl)
			tc.mock(mockSystemd.EXPECT())

			f, _ := newTestPreheatFS(t, mockSystemd)
			tc.expect(t, f)
		})
	}
}
