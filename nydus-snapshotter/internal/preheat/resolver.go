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
	// into a namespace: its normalized reference and the Nydus Bootstrap Layer
	// this snapshotter unpacked.
	Resolve(ctx context.Context, namespace, ref string) (*fs.Image, error)

	// Close closes the containerd connection.
	Close() error
}

// resolver asks containerd for the layers of an image and the snapshotter for
// the Nydus Bootstrap Layer among them.
//
//	reference ─▶ image ─▶ diff IDs ─▶ chain IDs ─▶ bootstrap snapshot
//	      containerd                             snapshotter
type resolver struct {
	// client is the containerd client. It connects on its first call and
	// reconnects across containerd restarts.
	client *containerd.Client

	// snapshotter finds the Nydus Bootstrap Layer.
	snapshotter snapshot.Snapshotter
}

// NewResolver returns a resolver asking the containerd at addr.
func NewResolver(addr string, snapshotter snapshot.Snapshotter) (Resolver, error) {
	client, err := containerd.New(addr)
	if err != nil {
		return nil, fmt.Errorf("create containerd client of %s: %w", addr, err)
	}

	return &resolver{client: client, snapshotter: snapshotter}, nil
}

// Resolve returns the nydus image of a reference containerd has pulled into
// a namespace: its normalized reference and the Nydus Bootstrap Layer this
// snapshotter unpacked.
//
//	[1] parse image reference
//	    ParseReference(ref)
//
//	[2] fetch image layers & compute chain IDs
//	    GetImage(namespace, name) ─▶ RootFS (diffIDs) ─▶ identity.ChainIDs
//
//	[3] locate unpacked bootstrap snapshot in local metastore
//	    snapshotter.FindNydusImage(chainIDs) ─▶ *fs.Image (ChainID, SnapshotFSDir)
func (r *resolver) Resolve(ctx context.Context, namespace, ref string) (*fs.Image, error) {
	named, err := registry.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", err, errdefs.ErrInvalidArgument) //nolint:errorlint // the cause is named, only the class is wrapped
	}

	// The namespace is set on the context: the client's default is skipped
	// when the incoming request carries a namespace, which is not forwarded
	// to containerd.
	ctx = namespaces.WithNamespace(ctx, namespace)
	image, err := r.client.GetImage(ctx, named.Name)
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

	nydusImage, err := r.snapshotter.FindNydusImage(ctx, chainIDs)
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
	return r.client.Close()
}
