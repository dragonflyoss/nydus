/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/testsuite"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/errdefs"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

var (
	mockBlobID = strings.Repeat("aa", 32)

	mockBlobChainID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	mockBootstrapChainID = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

	mockImageRef = "registry.example.com/team/app:v1-nydus-v3"

	mockMountpoint = "/var/lib/nydus-snapshotter/nydusd/2222/mnt"

	mockBlobLabels = map[string]string{
		labelSnapshotRef: mockBlobChainID,
		labelNydusBlob:   labelTrue,
	}

	mockBootstrapLabels = map[string]string{
		labelSnapshotRef:            mockBootstrapChainID,
		labelNydusBootstrap:         labelTrue,
		labelNydusFSVersion:         nydusfs.Version,
		snapshotters.TargetRefLabel: mockImageRef,
	}

	mockBlobExtractKey = "k8s.io/1/extract-1 " + mockBlobChainID

	mockBootstrapExtractKey = "k8s.io/1/extract-2 " + mockBootstrapChainID

	mockBootstrapSnapshot = "k8s.io/1/" + mockBootstrapChainID

	mockBootstrapLayer = fstest.MapFS{
		"image/image.boot":                   &fstest.MapFile{},
		"image/" + mockBlobID + ".blob.meta": &fstest.MapFile{},
	}
)

func TestSnapshotter_Suite(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("overlay mounts need root")
	}

	testsuite.SnapshotterSuite(t, "overlayfs", func(ctx context.Context, root string) (snapshots.Snapshotter, func() error, error) {
		sn, err := New(root, nil)
		if err != nil {
			return nil, nil, err
		}

		return sn, sn.Close, nil
	})
}

func TestSnapshotter_New(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, root string)
		expect  func(t *testing.T, root string, sn Snapshotter, err error)
	}{
		{
			name:    "create the snapshots directory",
			prepare: func(t *testing.T, root string) {},
			expect: func(t *testing.T, root string, sn Snapshotter, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(filepath.Join(root, snapshotsDirName))
				assert.NoError(sn.Close())
			},
		},
		{
			name: "root that cannot be created",
			prepare: func(t *testing.T, root string) {
				assert.NoError(t, os.WriteFile(root, nil, 0o644))
			},
			expect: func(t *testing.T, root string, sn Snapshotter, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, syscall.ENOTDIR)
				assert.Nil(sn)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "root")
			tc.prepare(t, root)
			sn, err := New(root, nil)
			tc.expect(t, root, sn, err)
		})
	}
}

func TestSnapshotter_Prepare(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, sn Snapshotter)
	}{
		{
			name: "commit nydus data layer and report it exists",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+mockBlobChainID, "", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)

				info, err := sn.Stat(ctx, mockBlobChainID)
				assert.NoError(err)
				assert.Equal(snapshots.KindCommitted, info.Kind)
				assert.Equal(mockBlobChainID, info.Labels[labelSnapshotRef])
			},
		},
		{
			name: "drop a duplicate commit of the same layer",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+mockBlobChainID, "", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)
				_, err = sn.Prepare(ctx, "default/2/extract-2 "+mockBlobChainID, "", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)

				_, err = sn.Stat(ctx, "default/2/extract-2 "+mockBlobChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)

				entries, err := os.ReadDir(sn.(*snapshotter).snapshotsDir())
				assert.NoError(err)
				assert.Len(entries, 1)
			},
		},
		{
			name: "commit nydus data layer above namespaced parents across namespaces",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				ociChainID := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
				ociLabels := snapshots.WithLabels(map[string]string{labelSnapshotRef: ociChainID})

				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+ociChainID, "", ociLabels)
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "k8s.io/2/"+ociChainID, "k8s.io/1/extract-1 "+ociChainID, ociLabels))

				_, err = sn.Prepare(ctx, "default/1/extract-1 "+ociChainID, "", ociLabels)
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "default/2/"+ociChainID, "default/1/extract-1 "+ociChainID, ociLabels))

				_, err = sn.Prepare(ctx, "k8s.io/3/extract-2 "+mockBlobChainID, "k8s.io/2/"+ociChainID, snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)
				_, err = sn.Prepare(ctx, "default/3/extract-2 "+mockBlobChainID, "default/2/"+ociChainID, snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)
				_, err = sn.Prepare(ctx, "default/4/extract-3 "+mockBlobChainID, "default/2/"+ociChainID, snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)

				for _, bparent := range []string{"k8s.io/2/" + ociChainID, "default/2/" + ociChainID} {
					var matched []snapshots.Info
					filter := fmt.Sprintf(`labels.%q==%s,parent==%q`, labelSnapshotRef, mockBlobChainID, bparent)
					assert.NoError(sn.Walk(ctx, func(_ context.Context, info snapshots.Info) error {
						if info.Kind == snapshots.KindCommitted {
							matched = append(matched, info)
						}

						return nil
					}, filter))
					assert.Len(matched, 1)
					assert.Equal(bparent, matched[0].Parent)
					assert.Equal(mockBlobChainID, matched[0].Labels[labelSnapshotRef])
				}

				entries, err := os.ReadDir(sn.(*snapshotter).snapshotsDir())
				assert.NoError(err)
				assert.Len(entries, 4)
			},
		},
		{
			name: "reject incompatible remote snapshot collision and remove active directory",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				ociChainID := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
				ociLabels := snapshots.WithLabels(map[string]string{labelSnapshotRef: ociChainID})

				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+ociChainID, "", ociLabels)
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "k8s.io/2/"+ociChainID, "k8s.io/1/extract-1 "+ociChainID, ociLabels))

				forgedLabels := map[string]string{
					labelSnapshotRef: ociChainID,
					labelNydusBlob:   labelTrue,
				}
				_, err = sn.Prepare(ctx, "k8s.io/3/extract-2 "+ociChainID, "k8s.io/2/"+ociChainID, snapshots.WithLabels(forgedLabels))
				assert.ErrorIs(err, errdefs.ErrFailedPrecondition)
				assert.NotErrorIs(err, errdefs.ErrAlreadyExists)

				entries, err := os.ReadDir(sn.(*snapshotter).snapshotsDir())
				assert.NoError(err)
				assert.Len(entries, 1)
			},
		},
		{
			name: "ignore a bootstrap label committed from a container key",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "k8s.io/9/container", "", snapshots.WithLabels(mockBootstrapLabels))
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "k8s.io/10/forged", "k8s.io/9/container", snapshots.WithLabels(mockBootstrapLabels)))

				info, err := sn.Stat(ctx, "k8s.io/10/forged")
				assert.NoError(err)
				assert.NotContains(info.Labels, labelNydusBootstrap)

				mounts, err := sn.Prepare(ctx, "k8s.io/11/child", "k8s.io/10/forged")
				assert.NoError(err)
				assert.Equal("overlay", mounts[0].Type)
			},
		},
		{
			name: "ignore remote labels on a container key",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "k8s.io/3/container", "", snapshots.WithLabels(mockBlobLabels))
				assert.NoError(err)
				assert.Equal("bind", mounts[0].Type)

				_, err = sn.Stat(ctx, mockBlobChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "nydus data layer on a parent that does not exist",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+mockBlobChainID, "missing", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(err, errdefs.ErrNotFound)
				_, err = sn.Stat(ctx, mockBlobChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "uid mapping label that does not parse",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "container", "", snapshots.WithLabels(map[string]string{snapshots.LabelSnapshotUIDMapping: "root"}))
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				_, err = sn.Stat(ctx, "container")
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "honour uid mapping on a client key named like an unpack key only",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				idMap := map[string]string{
					snapshots.LabelSnapshotUIDMapping: fmt.Sprintf("0:%d:1", os.Getuid()),
					snapshots.LabelSnapshotGIDMapping: fmt.Sprintf("0:%d:1", os.Getgid()),
				}
				_, err := sn.Prepare(ctx, "default/1/extract-1", "", snapshots.WithLabels(idMap))
				assert.NoError(err)
				info, err := sn.Stat(ctx, "default/1/extract-1")
				assert.NoError(err)
				assert.Equal(idMap[snapshots.LabelSnapshotUIDMapping], info.Labels[snapshots.LabelSnapshotUIDMapping])

				_, err = sn.Prepare(ctx, "default/2/extract-2 "+mockBlobChainID, "", snapshots.WithLabels(idMap), snapshots.WithLabels(map[string]string{labelSnapshotRef: mockBlobChainID}))
				assert.NoError(err)
				info, err = sn.Stat(ctx, "default/2/extract-2 "+mockBlobChainID)
				assert.NoError(err)
				assert.NotContains(info.Labels, snapshots.LabelSnapshotUIDMapping)
			},
		},
		{
			name: "option that fails",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "container", "", func(*snapshots.Info) error { return errors.New("foo") })
				assert.EqualError(err, "foo")
				_, err = sn.Stat(ctx, "container")
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "parent that does not exist",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "container", "missing")
				assert.ErrorIs(err, errdefs.ErrNotFound)
				_, err = sn.View(ctx, "view", "missing")
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "key that exists",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "container", "")
				assert.NoError(err)
				_, err = sn.Prepare(ctx, "container", "")
				assert.ErrorIs(err, errdefs.ErrAlreadyExists)
			},
		},
		{
			name: "walk on a fresh empty store",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				var count int
				err := sn.Walk(t.Context(), func(context.Context, snapshots.Info) error {
					count++
					return nil
				})
				assert.NoError(err)
				assert.Zero(count)
			},
		},
		{
			name: "mounts, usage and commit of a snapshot that does not exist",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Mounts(ctx, "missing")
				assert.ErrorIs(err, errdefs.ErrNotFound)
				_, err = sn.Usage(ctx, "missing")
				assert.ErrorIs(err, errdefs.ErrNotFound)
				assert.ErrorIs(sn.Commit(ctx, "layer", "missing"), errdefs.ErrNotFound)
				assert.ErrorIs(sn.Remove(ctx, "missing"), errdefs.ErrNotFound)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sn, err := New(t.TempDir(), nil)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, sn.Close()) }()

			tc.expect(t, sn)
		})
	}
}

func TestSnapshotter_PrepareFetchToken(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		labels map[string]string
		mock   func(m *mocks.MockFileSystemMockRecorder)
	}{
		{
			name:   "nydus bootstrap layer",
			key:    mockBootstrapExtractKey,
			labels: mockBootstrapLabels,
			mock: func(m *mocks.MockFileSystemMockRecorder) {
				m.FetchToken(gomock.Any(), mockImageRef).Do(func(ctx context.Context, _ string) {
					<-time.After(time.Second)
					assert.NoError(t, ctx.Err())
				}).Times(1)
			},
		},
		{
			name:   "oci layer",
			key:    "k8s.io/1/extract-1 " + mockBlobChainID,
			labels: map[string]string{labelSnapshotRef: mockBlobChainID, snapshotters.TargetRefLabel: mockImageRef},
			mock:   func(m *mocks.MockFileSystemMockRecorder) {},
		},
		{
			name:   "container with the labels of a bootstrap",
			key:    "k8s.io/1/container",
			labels: mockBootstrapLabels,
			mock:   func(m *mocks.MockFileSystemMockRecorder) {},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctl := gomock.NewController(t)
				fileSystem := mocks.NewMockFileSystem(ctl)
				tc.mock(fileSystem.EXPECT())

				sn, err := New(t.TempDir(), fileSystem)
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				defer func() { assert.NoError(t, sn.Close()) }()

				ctx, cancel := context.WithCancel(t.Context())
				_, err = sn.Prepare(ctx, tc.key, "", snapshots.WithLabels(tc.labels))
				assert.NoError(t, err)
				cancel()
				time.Sleep(2 * time.Second)
			})
		})
	}
}

func TestSnapshotter_Cleanup(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, sn Snapshotter, root string)
	}{
		{
			name: "remove directories of removed snapshots only",
			expect: func(t *testing.T, sn Snapshotter, root string) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "removed", "")
				assert.NoError(err)
				_, err = sn.Prepare(ctx, "kept", "")
				assert.NoError(err)
				assert.NoError(sn.Remove(ctx, "removed"))
				entries, err := os.ReadDir(filepath.Join(root, snapshotsDirName))
				assert.NoError(err)
				assert.Len(entries, 2)

				assert.NoError(sn.Cleanup(ctx))
				entries, err = os.ReadDir(filepath.Join(root, snapshotsDirName))
				assert.NoError(err)
				assert.Len(entries, 1)
				_, err = sn.Mounts(ctx, "kept")
				assert.NoError(err)
			},
		},
		{
			name: "snapshots directory that cannot be read",
			expect: func(t *testing.T, sn Snapshotter, root string) {
				assert := assert.New(t)
				ctx := t.Context()
				_, err := sn.Prepare(ctx, "active", "")
				assert.NoError(err)
				assert.NoError(os.RemoveAll(filepath.Join(root, snapshotsDirName)))
				assert.ErrorIs(sn.Cleanup(ctx), os.ErrNotExist)
			},
		},
		{
			name: "metadata store that holds no snapshot yet",
			expect: func(t *testing.T, sn Snapshotter, root string) {
				assert := assert.New(t)
				orphan := filepath.Join(root, snapshotsDirName, "orphan")
				assert.NoError(os.MkdirAll(orphan, 0o700))
				assert.NoError(sn.Cleanup(t.Context()))
				assert.NoDirExists(orphan)
			},
		},
		{
			name: "keep going past a directory that cannot be removed",
			expect: func(t *testing.T, sn Snapshotter, root string) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "busy", "")
				assert.NoError(err)
				_, err = sn.Prepare(ctx, "removed", "")
				assert.NoError(err)
				if os.Geteuid() != 0 {
					t.Skip("mounts as root")
				}

				err = syscall.Mount("tmpfs", mounts[0].Source, "tmpfs", 0, "")
				if errors.Is(err, syscall.EPERM) {
					t.Skip("mounts with CAP_SYS_ADMIN")
				}
				assert.NoError(err)
				defer func() { assert.NoError(syscall.Unmount(mounts[0].Source, syscall.MNT_DETACH)) }()
				assert.NoError(sn.Remove(ctx, "busy"))
				assert.NoError(sn.Remove(ctx, "removed"))

				assert.NoError(sn.Cleanup(ctx))
				entries, err := os.ReadDir(filepath.Join(root, snapshotsDirName))
				assert.NoError(err)
				assert.Len(entries, 1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sn, err := New(root, nil)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, sn.Close()) }()

			tc.expect(t, sn, root)
		})
	}
}

func TestSnapshotter_Usage(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, sn Snapshotter)
	}{
		{
			name: "measure an active snapshot and keep a committed one's",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "active", "")
				assert.NoError(err)
				assert.NoError(os.WriteFile(filepath.Join(mounts[0].Source, "file"), make([]byte, 8192), 0o644))

				usage, err := sn.Usage(ctx, "active")
				assert.NoError(err)
				assert.Positive(usage.Inodes)
				assert.Positive(usage.Size)

				assert.NoError(sn.Commit(ctx, "committed", "active"))
				committed, err := sn.Usage(ctx, "committed")
				assert.NoError(err)
				assert.Equal(usage, committed)
			},
		},
		{
			name: "active snapshot whose directory is gone",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "active", "")
				assert.NoError(err)
				assert.NoError(os.RemoveAll(filepath.Dir(mounts[0].Source)))

				_, err = sn.Usage(ctx, "active")
				assert.ErrorIs(err, os.ErrNotExist)
				assert.ErrorIs(sn.Commit(ctx, "committed", "active"), os.ErrNotExist)
			},
		},
		{
			name: "child of a parent whose directory is gone",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "active", "")
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "parent", "active"))
				assert.NoError(os.RemoveAll(filepath.Dir(mounts[0].Source)))

				_, err = sn.Prepare(ctx, "child", "parent")
				assert.ErrorContains(err, "stat parent")
				_, err = sn.Stat(ctx, "child")
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "snapshots directory that is gone",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "active", "")
				assert.NoError(err)
				assert.NoError(os.RemoveAll(filepath.Dir(filepath.Dir(mounts[0].Source))))

				_, err = sn.Prepare(ctx, "other", "")
				assert.ErrorContains(err, "create snapshot directory")
			},
		},
		{
			name: "directory of the snapshot that is taken",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				mounts, err := sn.Prepare(ctx, "first", "")
				assert.NoError(err)
				snapshotsDir := filepath.Dir(filepath.Dir(mounts[0].Source))
				assert.NoError(os.MkdirAll(filepath.Join(snapshotsDir, "2", "taken"), 0o755))

				_, err = sn.Prepare(ctx, "second", "")
				assert.ErrorContains(err, "rename snapshot directory")
				entries, err := os.ReadDir(snapshotsDir)
				assert.NoError(err)
				assert.Len(entries, 1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sn, err := New(t.TempDir(), nil)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, sn.Close()) }()

			tc.expect(t, sn)
		})
	}
}

func TestSnapshotter_OperationMetrics(t *testing.T) {
	tests := []struct {
		name      string
		operation string
		run       func(t *testing.T, sn Snapshotter, root string)
		wantFail  bool
		check     func(t *testing.T)
	}{
		{
			name:      "prepare success",
			operation: metrics.SnapshotOperationPrepare,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
			},
		},
		{
			name:      "prepare remote nydus data layer counts as success without double-counting stat or commit",
			operation: metrics.SnapshotOperationPrepare,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				statBefore := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationStat))
				commitBefore := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationCommit))
				_, err := sn.Prepare(t.Context(), mockBlobExtractKey, "", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(t, err, errdefs.ErrAlreadyExists)
				assert.Equal(t, statBefore, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationStat)))
				assert.Equal(t, commitBefore, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationCommit)))
			},
		},
		{
			name:      "prepare duplicate active key counts as failure",
			operation: metrics.SnapshotOperationPrepare,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				total := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationPrepare))
				failures := testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare))
				var before dto.Metric
				assert.NoError(t, metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationPrepare).(prometheus.Metric).Write(&before))

				_, err = sn.Prepare(t.Context(), "active", "")
				assert.ErrorIs(t, err, errdefs.ErrAlreadyExists)
				var after dto.Metric
				assert.NoError(t, metrics.SnapshotOperationDuration.WithLabelValues(metrics.SnapshotOperationPrepare).(prometheus.Metric).Write(&after))
				assert.Equal(t, total+1, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationPrepare)))
				assert.Equal(t, failures+1, testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare)))
				assert.Equal(t, before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
			},
			check: func(t *testing.T) {},
		},
		{
			name:      "prepare mount failure rolls back without counting remove",
			operation: metrics.SnapshotOperationPrepare,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				ctx := t.Context()
				_, err := sn.Prepare(ctx, mockBlobExtractKey, "", snapshots.WithLabels(mockBlobLabels))
				assert.ErrorIs(t, err, errdefs.ErrAlreadyExists)

				removeBefore := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationRemove))
				total := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationPrepare))
				failures := testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare))

				_, err = sn.Prepare(ctx, "container", mockBlobChainID)
				assert.ErrorIs(t, err, errdefs.ErrFailedPrecondition)
				assert.Equal(t, removeBefore, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationRemove)))
				assert.Equal(t, total+1, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(metrics.SnapshotOperationPrepare)))
				assert.Equal(t, failures+1, testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(metrics.SnapshotOperationPrepare)))
			},
			check: func(t *testing.T) {},
		},
		{
			name:      "stat success",
			operation: metrics.SnapshotOperationStat,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				_, err = sn.Stat(t.Context(), "active")
				assert.NoError(t, err)
			},
		},
		{
			name:      "stat failure",
			operation: metrics.SnapshotOperationStat,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Stat(t.Context(), "missing")
				assert.ErrorIs(t, err, errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "update success",
			operation: metrics.SnapshotOperationUpdate,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				_, err = sn.Update(t.Context(), snapshots.Info{Name: "active", Labels: map[string]string{"k": "v"}}, "labels")
				assert.NoError(t, err)
			},
		},
		{
			name:      "update failure",
			operation: metrics.SnapshotOperationUpdate,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Update(t.Context(), snapshots.Info{Name: "missing"}, "labels")
				assert.ErrorIs(t, err, errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "usage success",
			operation: metrics.SnapshotOperationUsage,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				_, err = sn.Usage(t.Context(), "active")
				assert.NoError(t, err)
			},
		},
		{
			name:      "usage failure",
			operation: metrics.SnapshotOperationUsage,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Usage(t.Context(), "missing")
				assert.ErrorIs(t, err, errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "view success",
			operation: metrics.SnapshotOperationView,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.View(t.Context(), "view", "")
				assert.NoError(t, err)
			},
		},
		{
			name:      "view failure",
			operation: metrics.SnapshotOperationView,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.View(t.Context(), "view", "missing")
				assert.ErrorIs(t, err, errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "mounts success",
			operation: metrics.SnapshotOperationMounts,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				_, err = sn.Mounts(t.Context(), "active")
				assert.NoError(t, err)
			},
		},
		{
			name:      "mounts failure",
			operation: metrics.SnapshotOperationMounts,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Mounts(t.Context(), "missing")
				assert.ErrorIs(t, err, errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "commit success",
			operation: metrics.SnapshotOperationCommit,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				assert.NoError(t, sn.Commit(t.Context(), "committed", "active"))
			},
		},
		{
			name:      "commit failure",
			operation: metrics.SnapshotOperationCommit,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				assert.ErrorIs(t, sn.Commit(t.Context(), "committed", "missing"), errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "remove success",
			operation: metrics.SnapshotOperationRemove,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				assert.NoError(t, sn.Remove(t.Context(), "active"))
			},
		},
		{
			name:      "remove failure",
			operation: metrics.SnapshotOperationRemove,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				assert.ErrorIs(t, sn.Remove(t.Context(), "missing"), errdefs.ErrNotFound)
			},
			wantFail: true,
		},
		{
			name:      "walk success",
			operation: metrics.SnapshotOperationWalk,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				assert.NoError(t, sn.Walk(t.Context(), func(context.Context, snapshots.Info) error { return nil }))
			},
		},
		{
			name:      "walk failure",
			operation: metrics.SnapshotOperationWalk,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				_, err := sn.Prepare(t.Context(), "active", "")
				assert.NoError(t, err)
				assert.EqualError(t, sn.Walk(t.Context(), func(context.Context, snapshots.Info) error { return errors.New("foo") }), "foo")
			},
			wantFail: true,
		},
		{
			name:      "cleanup success",
			operation: metrics.SnapshotOperationCleanup,
			run: func(t *testing.T, sn Snapshotter, _ string) {
				assert.NoError(t, sn.Cleanup(t.Context()))
			},
		},
		{
			name:      "cleanup failure",
			operation: metrics.SnapshotOperationCleanup,
			run: func(t *testing.T, sn Snapshotter, root string) {
				assert.NoError(t, os.RemoveAll(filepath.Join(root, snapshotsDirName)))
				assert.ErrorIs(t, sn.Cleanup(t.Context()), os.ErrNotExist)
			},
			wantFail: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			root := t.TempDir()
			sn, err := New(root, nil)
			if !assert.NoError(err) {
				t.FailNow()
			}
			defer func() { assert.NoError(sn.Close()) }()

			if tc.check != nil {
				tc.run(t, sn, root)
				tc.check(t)
				return
			}

			total := testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(tc.operation))
			failures := testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(tc.operation))
			var before dto.Metric
			assert.NoError(metrics.SnapshotOperationDuration.WithLabelValues(tc.operation).(prometheus.Metric).Write(&before))

			tc.run(t, sn, root)

			var after dto.Metric
			assert.NoError(metrics.SnapshotOperationDuration.WithLabelValues(tc.operation).(prometheus.Metric).Write(&after))
			assert.Equal(total+1, testutil.ToFloat64(metrics.SnapshotOperationCount.WithLabelValues(tc.operation)))
			if tc.wantFail {
				assert.Equal(failures+1, testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(tc.operation)))
				assert.Equal(before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
				return
			}

			assert.Equal(failures, testutil.ToFloat64(metrics.SnapshotOperationFailureCount.WithLabelValues(tc.operation)))
			assert.Equal(before.GetHistogram().GetSampleCount()+1, after.GetHistogram().GetSampleCount())
		})
	}
}

func TestSnapshotter_BootstrapPullMetrics(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, sn Snapshotter)
	}{
		{
			name: "committed bootstrap pull observes duration and count",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				total := testutil.ToFloat64(metrics.BootstrapPullCount)
				failures := testutil.ToFloat64(metrics.BootstrapPullFailureCount)
				var before dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&before))

				_, err := sn.Prepare(ctx, mockBootstrapExtractKey, "", snapshots.WithLabels(mockBootstrapLabels))
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, mockBootstrapSnapshot, mockBootstrapExtractKey, snapshots.WithLabels(mockBootstrapLabels)))

				var after dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total+1, testutil.ToFloat64(metrics.BootstrapPullCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.BootstrapPullFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount()+1, after.GetHistogram().GetSampleCount())

				assert.NoError(sn.Remove(ctx, mockBootstrapSnapshot))
				assert.Equal(total+1, testutil.ToFloat64(metrics.BootstrapPullCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.BootstrapPullFailureCount))
			},
		},
		{
			name: "removed active bootstrap pull counts failure",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				total := testutil.ToFloat64(metrics.BootstrapPullCount)
				failures := testutil.ToFloat64(metrics.BootstrapPullFailureCount)
				var before dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&before))

				_, err := sn.Prepare(ctx, mockBootstrapExtractKey, "", snapshots.WithLabels(mockBootstrapLabels))
				assert.NoError(err)
				assert.NoError(sn.Remove(ctx, mockBootstrapExtractKey))

				var after dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total+1, testutil.ToFloat64(metrics.BootstrapPullCount))
				assert.Equal(failures+1, testutil.ToFloat64(metrics.BootstrapPullFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
			},
		},
		{
			name: "plain oci unpack does not touch bootstrap pull metrics",
			expect: func(t *testing.T, sn Snapshotter) {
				assert := assert.New(t)
				ctx := t.Context()
				total := testutil.ToFloat64(metrics.BootstrapPullCount)
				failures := testutil.ToFloat64(metrics.BootstrapPullFailureCount)
				var before dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&before))

				ociChainID := "sha256:3333333333333333333333333333333333333333333333333333333333333333"
				ociOpts := snapshots.WithLabels(map[string]string{labelSnapshotRef: ociChainID})
				_, err := sn.Prepare(ctx, "k8s.io/1/extract-1 "+ociChainID, "", ociOpts)
				assert.NoError(err)
				assert.NoError(sn.Commit(ctx, "k8s.io/1/"+ociChainID, "k8s.io/1/extract-1 "+ociChainID, ociOpts))

				_, err = sn.Prepare(ctx, "k8s.io/2/extract-2 "+ociChainID, "", ociOpts)
				assert.NoError(err)
				assert.NoError(sn.Remove(ctx, "k8s.io/2/extract-2 "+ociChainID))

				var after dto.Metric
				assert.NoError(metrics.BootstrapPullDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total, testutil.ToFloat64(metrics.BootstrapPullCount))
				assert.Equal(failures, testutil.ToFloat64(metrics.BootstrapPullFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			fileSystem := mocks.NewMockFileSystem(ctl)
			fileSystem.EXPECT().FetchToken(gomock.Any(), mockImageRef).AnyTimes()

			sn, err := New(t.TempDir(), fileSystem)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer func() { assert.NoError(t, sn.Close()) }()

			tc.expect(t, sn)
		})
	}
}

func TestSnapshotter_ConcurrentPrepareAndCleanup(t *testing.T) {
	assert := assert.New(t)
	sn, err := New(t.TempDir(), nil)
	if !assert.NoError(err) {
		t.FailNow()
	}
	defer func() { assert.NoError(sn.Close()) }()

	ctx := t.Context()
	const containers = 64

	_, err = sn.Prepare(ctx, "k8s.io/1/extract-base", "")
	if !assert.NoError(err) {
		t.FailNow()
	}
	if !assert.NoError(sn.Commit(ctx, "k8s.io/2/base", "k8s.io/1/extract-base")) {
		t.FailNow()
	}

	stopCleanup := make(chan struct{})
	cleanupErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stopCleanup:
				cleanupErr <- nil
				return
			default:
				if err := sn.Cleanup(ctx); err != nil {
					cleanupErr <- err
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make([]error, containers)
	for i := range containers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("k8s.io/%d/container-%d", idx+10, idx)
			_, errs[idx] = sn.Prepare(ctx, key, "k8s.io/2/base")
		}(i)
	}
	wg.Wait()

	close(stopCleanup)
	assert.NoError(<-cleanupErr)

	for i, err := range errs {
		assert.NoErrorf(err, "container %d", i)
	}

	for i := range containers {
		key := fmt.Sprintf("k8s.io/%d/container-%d", i+10, i)
		assert.NoError(sn.Remove(ctx, key))
	}
	assert.NoError(sn.Cleanup(ctx))

	entries, err := os.ReadDir(sn.(*snapshotter).snapshotsDir())
	assert.NoError(err)
	assert.Len(entries, 1)
}

func TestSnapshotter_ConcurrentPrepareRemoteSnapshot(t *testing.T) {
	assert := assert.New(t)
	sn, err := New(t.TempDir(), nil)
	if !assert.NoError(err) {
		t.FailNow()
	}
	defer func() { assert.NoError(sn.Close()) }()

	ctx := t.Context()
	const pullers = 16
	layer1 := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	layer2 := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	layer1Opts := snapshots.WithLabels(map[string]string{
		labelSnapshotRef: layer1,
		labelNydusBlob:   labelTrue,
	})
	layer2Opts := snapshots.WithLabels(map[string]string{
		labelSnapshotRef: layer2,
		labelNydusBlob:   labelTrue,
	})

	// Multiple pullers prepare the same two-layer chain concurrently; layer 2
	// must never stat layer 1's directory before layer 1's rename completes.
	var wg sync.WaitGroup
	errs := make([]error, pullers)
	for i := range pullers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key1 := fmt.Sprintf("k8s.io/%d/extract-1 %s", idx+1, layer1)
			if _, err := sn.Prepare(ctx, key1, "", layer1Opts); !errdefs.IsAlreadyExists(err) {
				errs[idx] = fmt.Errorf("layer1: %w", err)
				return
			}

			key2 := fmt.Sprintf("k8s.io/%d/extract-2 %s", idx+1, layer2)
			if _, err := sn.Prepare(ctx, key2, layer1, layer2Opts); !errdefs.IsAlreadyExists(err) {
				errs[idx] = fmt.Errorf("layer2: %w", err)
			}
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		assert.NoErrorf(err, "puller %d", i)
	}

	entries, err := os.ReadDir(sn.(*snapshotter).snapshotsDir())
	assert.NoError(err)
	assert.Len(entries, 2)
}
