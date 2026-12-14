/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package kube holds the Kubernetes API client that the installer and the
// uninstaller share.
package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/pager"
)

const (
	// NodeLabel is the label of a node whose Pods can use the snapshotter,
	// for Pods and RuntimeClasses to select.
	NodeLabel = "d7y.io/nydus-snapshotter"

	// defaultQPS is the default rate of requests to the API server, kubelet's
	// default, so the uninstaller clears 5000 nodes within the five minutes
	// helm gives a hook.
	defaultQPS = 50

	// defaultBurst is the default burst of requests to the API server,
	// kubelet's default.
	defaultBurst = 100

	// defaultRequestTimeout is the default timeout for a call to the API server.
	defaultRequestTimeout = 10 * time.Second
)

// Client talks to the Kubernetes API server for node label management.
type Client struct {
	// clientset is the underlying Kubernetes clientset.
	clientset kubernetes.Interface
}

// New returns a Client for the Pod's service account, whose token and CA are
// in serviceAccountPath, as rest.InClusterConfig builds one for the default
// directory.
func New(serviceAccountPath string) (*Client, error) {
	server, err := APIServer()
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(&rest.Config{
		Host:            server,
		BearerTokenFile: filepath.Join(serviceAccountPath, "token"),
		TLSClientConfig: rest.TLSClientConfig{CAFile: filepath.Join(serviceAccountPath, "ca.crt")},
		QPS:             defaultQPS,
		Burst:           defaultBurst,
		Timeout:         defaultRequestTimeout,
	})
	if err != nil {
		return nil, err
	}

	return NewWithClientset(clientset), nil
}

// NewWithClientset returns a Client backed by clientset.
func NewWithClientset(clientset kubernetes.Interface) *Client {
	return &Client{clientset: clientset}
}

// APIServer returns the address of the API server a Pod is given.
func APIServer() (string, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return "", errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
	}

	return "https://" + net.JoinHostPort(host, port), nil
}

// NodeLabel returns the value of key on node name and whether the node carries
// it. A read at resource version 0 is answered from the API server's watch
// cache; a stale answer costs one patch that changes nothing.
func (c *Client) NodeLabel(ctx context.Context, name, key string) (string, bool, error) {
	node, err := c.clientset.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return "", false, fmt.Errorf("get node %s: %w", name, err)
	}

	value, labeled := node.Labels[key]

	return value, labeled, nil
}

// AddNodeLabel sets label key to value on node name with a JSON merge patch.
func (c *Client) AddNodeLabel(ctx context.Context, name, key, value string) error {
	return c.patchNodeLabel(ctx, name, key, value)
}

// RemoveNodeLabel removes label key from node name with a JSON merge patch,
// which a node without the label accepts.
func (c *Client) RemoveNodeLabel(ctx context.Context, name, key string) error {
	return c.patchNodeLabel(ctx, name, key, nil)
}

// WalkLabeledNodes calls fn for every node matching labelSelector, listing in
// pages so a large cluster's nodes are never held in memory at once.
func (c *Client) WalkLabeledNodes(ctx context.Context, labelSelector string, fn func(name string) error) error {
	nodes := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return c.clientset.CoreV1().Nodes().List(ctx, opts)
	})

	if err := nodes.EachListItem(ctx, metav1.ListOptions{LabelSelector: labelSelector}, func(obj runtime.Object) error {
		node, err := meta.Accessor(obj)
		if err != nil {
			return err
		}

		return fn(node.GetName())
	}); err != nil {
		return fmt.Errorf("list labeled nodes: %w", err)
	}

	return nil
}

// patchNodeLabel applies a JSON merge patch setting label key to value (or
// deleting it when value is nil) on node name.
func (c *Client) patchNodeLabel(ctx context.Context, name, key string, value any) error {
	// A map of strings and string/nil always marshals.
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"labels": map[string]any{key: value}}})
	if _, err := c.clientset.CoreV1().Nodes().Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch node %s: %w", name, err)
	}

	return nil
}
