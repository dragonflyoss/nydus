/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package preheat serves the NydusSnapshotter gRPC API, which downloads
// every blob of an image containerd has pulled to the node.
package preheat

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/containerd/errdefs/pkg/errgrpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	nydussnapshotterv1 "d7y.io/api/v2/pkg/apis/nydussnapshotter/v1"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

const (
	// defaultNamespace is the containerd namespace of the images kubelet
	// pulls.
	defaultNamespace = "k8s.io"
)

// Server is the NydusSnapshotter gRPC server, served on the snapshotter's
// socket next to containerd's snapshots service, refer to the Preheat section
// of docs/design/snapshotter.md.
//
// # Prerequisite
//
// containerd must have pulled the image with this snapshotter:
//
//	ctr -n k8s.io images pull --snapshotter nydus <ref>
//	nerdctl --snapshotter nydus pull <ref>
//	crictl pull <ref>          (or kubelet), with nydus as the CRI snapshotter
//
// Only the manifest, the config and the Nydus Bootstrap Layer land on the
// node; the Nydus Data Layers are skipped (Prepare returns ErrAlreadyExists)
// and are what the preheat downloads. An image pulled with another snapshotter
// resolves to FailedPrecondition.
//
//	containerd image store     registry.example.com/org/app:v1 ─▶ manifest digest (else NotFound)
//	containerd content store   manifest + config (diff IDs)
//	/var/lib/nydus-snapshotter/snapshots/12/fs/image/
//	├── image.boot             committed Nydus Bootstrap Layer (else FailedPrecondition)
//	└── 9f8e....blob.meta      chunk group table of each Nydus Data Layer blob
//
// # Flow
//
//	[1] pull (before any preheat, no auth here)
//	    pull --snapshotter nydus ─▶ manifest, config, bootstrap on the node
//
//	[2] PreheatImage("registry.example.com/org/app:v1", "k8s.io", basic_auth | bearer_token)
//	    req.Validate()             auth is required, used by this preheat only
//	    resolver.Resolve           local reads only, over /run/containerd/containerd.sock
//	      GetImage ─▶ RootFS (diff IDs) ─▶ chain IDs ─▶ FindNydusImage
//	      ─▶ *fs.Image{ChainID: "sha256:a1b2c3...", SnapshotFSDir: ".../snapshots/12/fs"}
//	    fileSystem.PreheatImage(image, credential)
//	      link 9f8e....blob.meta ─▶ /var/lib/nydus-snapshotter/cache/9f8e....blob.meta
//	      credential.apply       ─▶ /run/nydus-snapshotter/preheat/a1b2c3.../config.yaml (tmpfs)
//	      cgroup.Start nydusd-preheat-a1b2c3...
//	        registry ─▶ every chunk group ─▶ /var/lib/nydus-snapshotter/cache/9f8e....blob.data
//
//	[3] StatPreheatImage(image) ─▶ resolve ─▶ StatPreheat("sha256:a1b2c3...")
//	    /run/nydus-snapshotter/preheat/a1b2c3.../state.json ─▶ live blob progress
//
//	[4] container start
//	    nydusd-a1b2c3... reads /var/lib/nydus-snapshotter/cache/9f8e....blob.data
//	    (a cache hit never reaches the registry)
type Server struct {
	// UnimplementedNydusSnapshotterServer answers an RPC a newer API adds
	// with Unimplemented.
	nydussnapshotterv1.UnimplementedNydusSnapshotterServer

	// resolver resolves the image a call names.
	resolver Resolver

	// fileSystem runs the preheats.
	fileSystem fs.FileSystem
}

// NewServer returns the NydusSnapshotter gRPC server.
func NewServer(resolver Resolver, fileSystem fs.FileSystem) *Server {
	return &Server{resolver: resolver, fileSystem: fileSystem}
}

// PreheatImage resolves an image containerd has pulled and starts its
// preheat. The credential of the request is used by this preheat only; no
// error names it.
func (s *Server) PreheatImage(ctx context.Context, req *nydussnapshotterv1.PreheatImageRequest) (*emptypb.Empty, error) {
	start := time.Now()
	metrics.PreheatRequestCount.WithLabelValues(metrics.PreheatOperationPreheatImage).Inc()
	if err := req.Validate(); err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationPreheatImage).Inc()
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	credential := &fs.PreheatCredential{
		Username:    req.GetBasicAuth().GetUsername(),
		Password:    req.GetBasicAuth().GetPassword(),
		BearerToken: req.GetBearerToken(),
	}

	// A colon ends the username of a basic credential.
	if strings.Contains(credential.Username, ":") {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationPreheatImage).Inc()
		return nil, status.Error(codes.InvalidArgument, "invalid PreheatImageRequest.BasicAuth.Username: value must not contain a colon")
	}

	image, err := s.resolver.Resolve(ctx, cmp.Or(req.GetNamespace(), defaultNamespace), req.GetImage())
	if err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationPreheatImage).Inc()
		return nil, errgrpc.ToGRPC(err)
	}

	if err := s.fileSystem.PreheatImage(ctx, image, credential); err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationPreheatImage).Inc()
		return nil, errgrpc.ToGRPC(err)
	}

	metrics.PreheatRequestDuration.WithLabelValues(metrics.PreheatOperationPreheatImage).Observe(float64(time.Since(start).Milliseconds()))
	return &emptypb.Empty{}, nil
}

// StatPreheatImage resolves an image containerd has pulled and returns the
// state of its preheat and of every blob of the image.
func (s *Server) StatPreheatImage(ctx context.Context, req *nydussnapshotterv1.StatPreheatImageRequest) (*nydussnapshotterv1.StatPreheatImageResponse, error) {
	start := time.Now()
	metrics.PreheatRequestCount.WithLabelValues(metrics.PreheatOperationStatPreheatImage).Inc()
	if err := req.Validate(); err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationStatPreheatImage).Inc()
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	image, err := s.resolver.Resolve(ctx, cmp.Or(req.GetNamespace(), defaultNamespace), req.GetImage())
	if err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationStatPreheatImage).Inc()
		return nil, errgrpc.ToGRPC(err)
	}

	preheat, err := s.fileSystem.StatPreheat(image.ChainID)
	if err != nil {
		metrics.PreheatRequestFailureCount.WithLabelValues(metrics.PreheatOperationStatPreheatImage).Inc()
		return nil, errgrpc.ToGRPC(err)
	}

	resp := &nydussnapshotterv1.StatPreheatImageResponse{
		State:     nydussnapshotterv1.ImageState_PENDING,
		CreatedAt: timestamppb.New(preheat.CreatedAt),
		UpdatedAt: timestamppb.New(preheat.UpdatedAt),
	}

	for _, blob := range preheat.Blobs {
		resp.Blobs = append(resp.Blobs, &nydussnapshotterv1.Blob{
			Digest:                blob.Digest,
			ContentLength:         blob.ContentLength,
			FinishedContentLength: blob.FinishedContentLength,
			IsFinished:            blob.IsFinished,
		})
	}

	switch preheat.State {
	case fs.PreheatStateRunning:
		resp.State = nydussnapshotterv1.ImageState_RUNNING
	case fs.PreheatStateSucceeded:
		resp.State = nydussnapshotterv1.ImageState_SUCCEEDED
	case fs.PreheatStateFailed:
		resp.State = nydussnapshotterv1.ImageState_FAILED
	}

	if preheat.Description != "" {
		resp.Description = &preheat.Description
	}

	metrics.PreheatRequestDuration.WithLabelValues(metrics.PreheatOperationStatPreheatImage).Observe(float64(time.Since(start).Milliseconds()))
	return resp, nil
}
