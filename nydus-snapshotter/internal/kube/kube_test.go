/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package kube

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

var (
	mockNodeName = "node-1"

	mockLabelKey = "example.com/label"

	mockNode = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: mockNodeName, Labels: map[string]string{"kept": "yes"}}}

	mockLabeledNode = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: mockNodeName, Labels: map[string]string{"kept": "yes", mockLabelKey: "false"}}}

	mockOtherLabeledNode = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-2", Labels: map[string]string{"kept": "yes", mockLabelKey: "true"}}}

	mockUnlabeledNode = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-3", Labels: map[string]string{"kept": "yes"}}}
)

func TestAPIServer(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		port   string
		expect func(t *testing.T, server string, err error)
	}{
		{
			name: "ipv4 host",
			host: "10.96.0.1",
			port: "443",
			expect: func(t *testing.T, server string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("https://10.96.0.1:443", server)
			},
		},
		{
			name: "ipv6 host",
			host: "fd00::1",
			port: "443",
			expect: func(t *testing.T, server string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("https://[fd00::1]:443", server)
			},
		},
		{
			name: "pod without a host",
			port: "443",
			expect: func(t *testing.T, server string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
				assert.Empty(server)
			},
		},
		{
			name: "pod without a port",
			host: "10.96.0.1",
			expect: func(t *testing.T, server string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
				assert.Empty(server)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", tc.host)
			t.Setenv("KUBERNETES_SERVICE_PORT", tc.port)
			server, err := APIServer()
			tc.expect(t, server, err)
		})
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		dir    string
		expect func(t *testing.T, client *Client, err error)
	}{
		{
			name: "client of the pod's api server",
			host: "10.96.0.1",
			dir:  filepath.Join("testdata", "serviceaccount"),
			expect: func(t *testing.T, client *Client, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NotNil(client)
			},
		},
		{
			name: "ca that is no certificate",
			host: "10.96.0.1",
			dir:  filepath.Join("testdata", "serviceaccount-invalid-ca"),
			expect: func(t *testing.T, client *Client, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "unable to load root certificates")
				assert.Nil(client)
			},
		},
		{
			name: "pod without an api server",
			dir:  filepath.Join("testdata", "serviceaccount"),
			expect: func(t *testing.T, client *Client, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
				assert.Nil(client)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", tc.host)
			t.Setenv("KUBERNETES_SERVICE_PORT", "443")
			client, err := New(tc.dir)
			tc.expect(t, client, err)
		})
	}
}

func TestClient_NodeLabel(t *testing.T) {
	tests := []struct {
		name   string
		nodes  []runtime.Object
		expect func(t *testing.T, value string, labeled bool, err error)
	}{
		{
			name:  "labeled node",
			nodes: []runtime.Object{mockLabeledNode},
			expect: func(t *testing.T, value string, labeled bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(labeled)
				assert.Equal("false", value)
			},
		},
		{
			name:  "unlabeled node",
			nodes: []runtime.Object{mockNode},
			expect: func(t *testing.T, value string, labeled bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(labeled)
				assert.Empty(value)
			},
		},
		{
			name: "missing node",
			expect: func(t *testing.T, value string, labeled bool, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "get node "+mockNodeName)
				assert.True(apierrors.IsNotFound(err))
				assert.False(labeled)
				assert.Empty(value)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &Client{Clientset: fake.NewClientset(tc.nodes...)}
			value, labeled, err := client.NodeLabel(t.Context(), mockNodeName, mockLabelKey)
			tc.expect(t, value, labeled, err)
		})
	}
}

func TestClient_AddNodeLabel(t *testing.T) {
	tests := []struct {
		name   string
		nodes  []runtime.Object
		expect func(t *testing.T, clientset *fake.Clientset, err error)
	}{
		{
			name:  "add the label to a node without it",
			nodes: []runtime.Object{mockNode},
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				node, err := clientset.CoreV1().Nodes().Get(t.Context(), mockNodeName, metav1.GetOptions{})
				assert.NoError(err)
				assert.Equal(map[string]string{"kept": "yes", mockLabelKey: "true"}, node.Labels)
			},
		},
		{
			name:  "replace another value of the label",
			nodes: []runtime.Object{mockLabeledNode},
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				node, err := clientset.CoreV1().Nodes().Get(t.Context(), mockNodeName, metav1.GetOptions{})
				assert.NoError(err)
				assert.Equal(map[string]string{"kept": "yes", mockLabelKey: "true"}, node.Labels)
			},
		},
		{
			name: "node that is missing",
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "patch node "+mockNodeName)
				assert.True(apierrors.IsNotFound(err))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fake.NewClientset(tc.nodes...)
			client := &Client{Clientset: clientset}

			tc.expect(t, clientset, client.AddNodeLabel(t.Context(), mockNodeName, mockLabelKey, "true"))
		})
	}
}

func TestClient_RemoveNodeLabel(t *testing.T) {
	tests := []struct {
		name   string
		nodes  []runtime.Object
		expect func(t *testing.T, clientset *fake.Clientset, err error)
	}{
		{
			name:  "remove the label from a node that carries it",
			nodes: []runtime.Object{mockLabeledNode},
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				node, err := clientset.CoreV1().Nodes().Get(t.Context(), mockNodeName, metav1.GetOptions{})
				assert.NoError(err)
				assert.Equal(map[string]string{"kept": "yes"}, node.Labels)
			},
		},
		{
			name:  "accept a node without the label",
			nodes: []runtime.Object{mockNode},
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				node, err := clientset.CoreV1().Nodes().Get(t.Context(), mockNodeName, metav1.GetOptions{})
				assert.NoError(err)
				assert.Equal(map[string]string{"kept": "yes"}, node.Labels)
			},
		},
		{
			name: "node that is missing",
			expect: func(t *testing.T, clientset *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "patch node "+mockNodeName)
				assert.True(apierrors.IsNotFound(err))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fake.NewClientset(tc.nodes...)
			client := &Client{Clientset: clientset}

			tc.expect(t, clientset, client.RemoveNodeLabel(t.Context(), mockNodeName, mockLabelKey))
		})
	}
}

func TestClient_WalkLabeledNodes(t *testing.T) {
	tests := []struct {
		name   string
		nodes  []runtime.Object
		mock   func(clientset *fake.Clientset)
		fn     func(visited *[]string) func(string) error
		expect func(t *testing.T, visited []string, err error)
	}{
		{
			name:  "visit every node matching selector",
			nodes: []runtime.Object{mockLabeledNode, mockOtherLabeledNode, mockUnlabeledNode},
			mock:  func(clientset *fake.Clientset) {},
			fn: func(visited *[]string) func(string) error {
				return func(name string) error {
					*visited = append(*visited, name)
					return nil
				}
			},
			expect: func(t *testing.T, visited []string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.ElementsMatch([]string{mockNodeName, "node-2"}, visited)
			},
		},
		{
			name:  "propagate list error",
			nodes: []runtime.Object{mockLabeledNode},
			mock: func(clientset *fake.Clientset) {
				clientset.PrependReactor("list", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("foo")
				})
			},
			fn: func(visited *[]string) func(string) error {
				return func(name string) error {
					*visited = append(*visited, name)
					return nil
				}
			},
			expect: func(t *testing.T, visited []string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "list labeled nodes: foo")
				assert.Empty(visited)
			},
		},
		{
			name:  "propagate callback error",
			nodes: []runtime.Object{mockLabeledNode},
			mock:  func(clientset *fake.Clientset) {},
			fn: func(visited *[]string) func(string) error {
				return func(string) error {
					return errors.New("stop")
				}
			},
			expect: func(t *testing.T, visited []string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "list labeled nodes: stop")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fake.NewClientset(tc.nodes...)
			tc.mock(clientset)
			client := &Client{Clientset: clientset}

			var visited []string
			err := client.WalkLabeledNodes(t.Context(), mockLabelKey, tc.fn(&visited))
			tc.expect(t, visited, err)
		})
	}
}
