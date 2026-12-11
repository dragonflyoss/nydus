/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package uninstaller removes what the installers left in the cluster.
package uninstaller

import (
	"context"
	"errors"

	"github.com/containerd/log"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/installer"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/kube"
)

// Uninstaller removes what the installers left in the cluster: the
// installer.NodeLabel label of the nodes. A host keeps its snapshotter,
// which containers still run on.
type Uninstaller struct {
	// kubeClient is the client of the API server the nodes are listed and
	// patched through.
	kubeClient *kube.Client
}

// New returns an uninstaller that reaches the API server with the service
// account of the Pod. A client that cannot be built stops the uninstaller
// before it touches the cluster.
func New(cfg *config.Config) (*Uninstaller, error) {
	kubeClient, err := kube.New(cfg.Installer.ServiceAccountPath)
	if err != nil {
		return nil, err
	}

	return &Uninstaller{kubeClient: kubeClient}, nil
}

// Run removes installer.NodeLabel from every node that carries it. It is the
// post-delete hook of the chart: an installer that stops keeps its label, so
// the uninstall removes them.
//
//	installer stops ─▶ label kept, the next installer Pod takes it over
//	helm uninstall ──▶ post-delete hook ─▶ Run ─▶ label removed
func (u *Uninstaller) Run(ctx context.Context) error {
	// A node that fails does not hold up the others.
	var errs []error
	if err := u.kubeClient.WalkLabeledNodes(ctx, installer.NodeLabel, func(name string) error {
		if err := u.removeNodeLabel(ctx, name); err != nil {
			errs = append(errs, err)
		}

		return nil
	}); err != nil {
		return err
	}

	return errors.Join(errs...)
}

// removeNodeLabel removes installer.NodeLabel from a node. A node deleted
// since it was listed has no label left to remove.
func (u *Uninstaller) removeNodeLabel(ctx context.Context, name string) error {
	if err := u.kubeClient.RemoveNodeLabel(ctx, name, installer.NodeLabel); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}

		return err
	}

	log.G(ctx).WithFields(log.Fields{"node": name, "label": installer.NodeLabel}).Info("removed node label")
	return nil
}
