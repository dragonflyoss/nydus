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
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/testsuite"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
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
