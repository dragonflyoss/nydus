/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package preheat

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	contentapi "github.com/containerd/containerd/api/services/content/v1"
	imagesapi "github.com/containerd/containerd/api/services/images/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/snapshot"
)

var (
	mockDiffID1 = digest.Digest("sha256:" + strings.Repeat("11", 32))
	mockDiffID2 = digest.Digest("sha256:" + strings.Repeat("22", 32))
)

type mockSnapshotter struct {
	snapshot.Snapshotter
	gotChainIDs []string
	image       *fs.Image
	err         error
}

func (m *mockSnapshotter) FindNydusImage(_ context.Context, chainIDs []string) (*fs.Image, error) {
	m.gotChainIDs = chainIDs
	if m.err != nil {
		return nil, m.err
	}

	copied := *m.image
	return &copied, nil
}

type mockImagesServer struct {
	imagesapi.UnimplementedImagesServer
	images map[string]map[string]*imagesapi.Image
}

func (s *mockImagesServer) Get(ctx context.Context, req *imagesapi.GetImageRequest) (*imagesapi.GetImageResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	ns := ""
	if values := md.Get("containerd-namespace"); len(values) > 0 {
		ns = values[0]
	}

	img, ok := s.images[ns][req.GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "image not found")
	}

	return &imagesapi.GetImageResponse{Image: img}, nil
}

type mockContentServer struct {
	contentapi.UnimplementedContentServer
	blobs map[string][]byte
}

func (s *mockContentServer) Info(_ context.Context, req *contentapi.InfoRequest) (*contentapi.InfoResponse, error) {
	data, ok := s.blobs[req.GetDigest()]
	if !ok {
		return nil, status.Error(codes.NotFound, "blob not found")
	}

	return &contentapi.InfoResponse{
		Info: &contentapi.Info{
			Digest: req.GetDigest(),
			Size:   int64(len(data)),
		},
	}, nil
}

func (s *mockContentServer) Read(req *contentapi.ReadContentRequest, stream contentapi.Content_ReadServer) error {
	data, ok := s.blobs[req.GetDigest()]
	if !ok {
		return status.Error(codes.NotFound, "blob not found")
	}

	offset := req.GetOffset()
	if offset < 0 || offset > int64(len(data)) {
		return status.Error(codes.OutOfRange, "offset out of range")
	}

	end := int64(len(data))
	if req.GetSize() > 0 && offset+req.GetSize() < end {
		end = offset + req.GetSize()
	}

	return stream.Send(&contentapi.ReadContentResponse{
		Offset: offset,
		Data:   data[offset:end],
	})
}

func startMockContainerd(t *testing.T, imgs map[string]map[string]*imagesapi.Image, blobs map[string][]byte) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "containerd.sock")
	listener, err := net.Listen("unix", sock)
	assert.NoError(t, err)

	server := grpc.NewServer()
	imagesapi.RegisterImagesServer(server, &mockImagesServer{images: imgs})
	contentapi.RegisterContentServer(server, &mockContentServer{blobs: blobs})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})

	return sock
}

func mockOCIImage(t *testing.T, diffIDs []digest.Digest) (*types.Descriptor, map[string][]byte) {
	t.Helper()
	cfgBytes, err := json.Marshal(ocispec.Image{
		RootFS: ocispec.RootFS{Type: "layers", DiffIDs: diffIDs},
	})
	assert.NoError(t, err)
	cfgDigest := digest.FromBytes(cfgBytes)

	manifestBytes, err := json.Marshal(ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config: ocispec.Descriptor{
			MediaType: ocispec.MediaTypeImageConfig,
			Digest:    cfgDigest,
			Size:      int64(len(cfgBytes)),
		},
	})
	assert.NoError(t, err)
	manifestDigest := digest.FromBytes(manifestBytes)

	return &types.Descriptor{
			MediaType: ocispec.MediaTypeImageManifest,
			Digest:    manifestDigest.String(),
			Size:      int64(len(manifestBytes)),
		}, map[string][]byte{
			manifestDigest.String(): manifestBytes,
			cfgDigest.String():      cfgBytes,
		}
}

func TestResolver_Resolve(t *testing.T) {
	diffIDs := []digest.Digest{mockDiffID1, mockDiffID2}
	chainDigests := identity.ChainIDs([]digest.Digest{mockDiffID1, mockDiffID2})
	expectedChainIDs := []string{chainDigests[0].String(), chainDigests[1].String()}

	tests := []struct {
		name      string
		namespace string
		ref       string
		setup     func(t *testing.T) (string, *mockSnapshotter)
		expect    func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error)
	}{
		{
			name:      "resolve a nydus image twice",
			namespace: "k8s.io",
			ref:       "alpine:latest",
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				target, blobs := mockOCIImage(t, diffIDs)
				imgs := map[string]map[string]*imagesapi.Image{
					"k8s.io": {
						"docker.io/library/alpine:latest": {Name: "docker.io/library/alpine:latest", Target: target},
					},
				}

				return startMockContainerd(t, imgs, blobs), &mockSnapshotter{
					image: &fs.Image{ChainID: mockChainID, SnapshotFSDir: "/snapshots/2/fs"},
				}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(expectedChainIDs, snap.gotChainIDs)
				assert.Equal(&fs.Image{
					ChainID:       mockChainID,
					Ref:           "docker.io/library/alpine:latest",
					SnapshotFSDir: "/snapshots/2/fs",
				}, img)

				second, err := r.Resolve(t.Context(), "k8s.io", "alpine:latest")
				assert.NoError(err)
				assert.Equal(img, second)
			},
		},
		{
			name:      "invalid image reference",
			namespace: "k8s.io",
			ref:       "INVALID::REF",
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				return startMockContainerd(t, nil, nil), &mockSnapshotter{}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.Nil(img)
			},
		},
		{
			name:      "image absent from namespace",
			namespace: "default",
			ref:       mockImageRef,
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				return startMockContainerd(t, nil, nil), &mockSnapshotter{}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrNotFound)
				assert.ErrorContains(err, "get image "+mockImageRef+" in namespace default")
				assert.Nil(img)
			},
		},
		{
			name:      "missing image manifest content",
			namespace: "k8s.io",
			ref:       mockImageRef,
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				target, _ := mockOCIImage(t, diffIDs)
				imgs := map[string]map[string]*imagesapi.Image{
					"k8s.io": {
						mockImageRef: {Name: mockImageRef, Target: target},
					},
				}

				return startMockContainerd(t, imgs, nil), &mockSnapshotter{}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "read the layers of image "+mockImageRef)
				assert.Nil(img)
			},
		},
		{
			name:      "image not unpacked by nydus snapshotter",
			namespace: "k8s.io",
			ref:       mockImageRef,
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				target, blobs := mockOCIImage(t, diffIDs)
				imgs := map[string]map[string]*imagesapi.Image{
					"k8s.io": {
						mockImageRef: {Name: mockImageRef, Target: target},
					},
				}

				return startMockContainerd(t, imgs, blobs), &mockSnapshotter{err: errdefs.ErrNotFound}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrFailedPrecondition)
				assert.ErrorContains(err, "not a nydus image")
				assert.Nil(img)
			},
		},
		{
			name:      "snapshotter lookup error",
			namespace: "k8s.io",
			ref:       mockImageRef,
			setup: func(t *testing.T) (string, *mockSnapshotter) {
				target, blobs := mockOCIImage(t, diffIDs)
				imgs := map[string]map[string]*imagesapi.Image{
					"k8s.io": {
						mockImageRef: {Name: mockImageRef, Target: target},
					},
				}

				return startMockContainerd(t, imgs, blobs), &mockSnapshotter{err: errors.New("foo")}
			},
			expect: func(t *testing.T, r Resolver, snap *mockSnapshotter, img *fs.Image, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.Nil(img)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, snap := tc.setup(t)
			r, err := NewResolver(addr, snap)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			t.Cleanup(func() { assert.NoError(t, r.Close()) })

			img, err := r.Resolve(t.Context(), tc.namespace, tc.ref)
			tc.expect(t, r, snap, img, err)
		})
	}
}

func TestResolver_Close(t *testing.T) {
	tests := []struct {
		name    string
		connect bool
	}{
		{
			name:    "close before connecting",
			connect: false,
		},
		{
			name:    "close a connected client",
			connect: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			r, err := NewResolver(startMockContainerd(t, nil, nil), &mockSnapshotter{})
			if !assert.NoError(err) {
				t.FailNow()
			}

			if tc.connect {
				_, _ = r.Resolve(t.Context(), "k8s.io", mockImageRef)
			}

			assert.NoError(r.Close())
		})
	}
}
