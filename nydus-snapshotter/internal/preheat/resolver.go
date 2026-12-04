/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/resolver_mock.go -source resolver.go -package mocks

package preheat

import (
	"context"
	"fmt"
	"sync"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/image-spec/identity"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/snapshot"
)

// Resolver resolves the image a preheat names.
type Resolver interface {
	// Resolve returns the nydus image of a reference containerd has pulled
	// into a namespace: its normalized reference and the bootstrap layer
	// this snapshotter unpacked.
	Resolve(ctx context.Context, namespace, ref string) (*fs.Image, error)

	// Close closes the containerd connection.
	Close() error
}

// resolver asks containerd for the layers of an image and the snapshotter for
// the bootstrap layer among them.
//
//	reference ─▶ image ─▶ diff IDs ─▶ chain IDs ─▶ bootstrap snapshot
//	      containerd                             snapshotter
type resolver struct {
	// addr is containerd's socket.
	addr string

	// snapshotter finds the bootstrap layer.
	snapshotter snapshot.Snapshotter

	// mu guards client.
	mu sync.Mutex

	// client is the shared containerd client, nil until first use.
	client *containerd.Client
}

// NewResolver returns a resolver asking the containerd at addr.
func NewResolver(addr string, snapshotter snapshot.Snapshotter) Resolver {
	return &resolver{addr: addr, snapshotter: snapshotter}
}

// Resolve returns the nydus image of a reference containerd has pulled into
// a namespace: its normalized reference and the bootstrap layer this
// snapshotter unpacked.
//
//	[1] parse image reference & connect to containerd
//	    ParseReference(ref) ─▶ containerd.New(<containerd.addr>)
//
//	[2] fetch image layers & compute chain IDs
//	    GetImage(namespace, name) ─▶ RootFS (diffIDs) ─▶ identity.ChainIDs
//
//	[3] locate unpacked bootstrap snapshot in local metastore
//	    snapshotter.NydusImage(chainIDs) ─▶ *fs.Image (ChainID, SnapshotFSDir)
func (r *resolver) Resolve(ctx context.Context, namespace, ref string) (*fs.Image, error) {
	named, err := registry.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", err, errdefs.ErrInvalidArgument) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	client, err := r.containerdClient()
	if err != nil {
		return nil, err
	}

	// The namespace is set on the context: the client's default is skipped
	// when the incoming request carries a namespace, which is not forwarded
	// to containerd.
	ctx = namespaces.WithNamespace(ctx, namespace)
	image, err := client.GetImage(ctx, named.Name)
	if err != nil {
		return nil, fmt.Errorf("get image %s in namespace %s: %w", named.Name, namespace, err)
	}

	diffIDs, err := image.RootFS(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the layers of image %s: %w", named.Name, err)
	}

	digests := identity.ChainIDs(diffIDs)
	chainIDs := make([]string, 0, len(digests))
	for _, digest := range digests {
		chainIDs = append(chainIDs, digest.String())
	}

	nydusImage, err := r.snapshotter.NydusImage(ctx, chainIDs)
	if errdefs.IsNotFound(err) {
		return nil, fmt.Errorf("image %s is not a nydus image this snapshotter unpacked: %w", named.Name, errdefs.ErrFailedPrecondition)
	}

	if err != nil {
		return nil, err
	}
	nydusImage.Ref = named.Name

	return nydusImage, nil
}

// Close closes the containerd connection.
func (r *resolver) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.client == nil {
		return nil
	}

	err := r.client.Close()
	r.client = nil
	return err
}

// containerdClient returns the shared containerd client, connecting on first
// use. The underlying gRPC connection is safe for concurrent calls and
// reconnects across containerd restarts.
func (r *resolver) containerdClient() (*containerd.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.client != nil {
		return r.client, nil
	}

	client, err := containerd.New(r.addr)
	if err != nil {
		return nil, fmt.Errorf("connect to containerd at %s: %v: %w", r.addr, err, errdefs.ErrUnavailable) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	r.client = client
	return client, nil
}
