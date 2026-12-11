/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

var (
	mockRegistryTarget registryKey = "registry.example.com/team/app"

	mockUpdatedAt = metav1.NewTime(time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
)

func mockSecret(namespace, name, resourceVersion, registry, username string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       namespace,
			Name:            name,
			ResourceVersion: resourceVersion,
			Labels:          map[string]string{"app": "nydus"},
		},
		Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{
			corev1.DockerConfigJsonKey: fmt.Appendf(nil, `{"auths":{%q:{"username":%q,"password":"pass"}}}`, registry, username),
		},
	}
}

func mockUpdatedSecret(namespace, name, resourceVersion, registry, username string) *corev1.Secret {
	s := mockSecret(namespace, name, resourceVersion, registry, username)
	s.ManagedFields = []metav1.ManagedFieldsEntry{
		{Manager: "kubectl", Time: &mockUpdatedAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{}}`)}},
	}
	return s
}

func TestKubeSecretProvider_lookup(t *testing.T) {
	tests := []struct {
		name   string
		events func(k *kubeSecretProvider)
		expect func(t *testing.T, k *kubeSecretProvider, changed int)
	}{
		{
			name: "ties in namespace/name order",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("b", "x", "1", "registry.example.com", "b"))
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				creds := k.lookup(mockRegistryTarget)
				assert.Len(creds, 2)
				assert.Equal("a", creds[0].Username)
				assert.Equal("secret a/y", creds[0].source)
				assert.Equal("b", creds[1].Username)
			},
		},
		{
			name: "secret updated last wins",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				k.onAdd(mockUpdatedSecret("b", "x", "1", "registry.example.com", "b"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Equal("b", k.lookup(mockRegistryTarget)[0].Username)
			},
		},
		{
			name: "updated secret wins",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				k.onAdd(mockSecret("b", "x", "1", "registry.example.com", "b"))
				k.onUpdate(mockSecret("b", "x", "1", "registry.example.com", "b"), mockUpdatedSecret("b", "x", "2", "registry.example.com", "b2"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Equal("b2", k.lookup(mockRegistryTarget)[0].Username)
				assert.Equal(3, changed)
			},
		},
		{
			name: "skip update of the same resource version",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				k.onUpdate(mockSecret("a", "y", "1", "registry.example.com", "a"), mockSecret("a", "y", "1", "registry.example.com", "a"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Equal(1, changed)
			},
		},
		{
			name: "forget deleted secret",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				k.onDelete(mockSecret("a", "y", "1", "registry.example.com", "a"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Empty(k.lookup(mockRegistryTarget))
				assert.Equal(2, changed)
			},
		},
		{
			name: "forget secret deleted while unwatched",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				k.onDelete(cache.DeletedFinalStateUnknown{Key: "a/y", Obj: mockSecret("a", "y", "1", "registry.example.com", "a")})
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Empty(k.lookup(mockRegistryTarget))
			},
		},
		{
			name: "skip malformed secret",
			events: func(k *kubeSecretProvider) {
				malformed := mockSecret("a", "y", "1", "registry.example.com", "a")
				malformed.Data[corev1.DockerConfigJsonKey] = []byte(`{"auths":`)
				k.onAdd(malformed)
				k.onAdd(mockSecret("b", "x", "1", "registry.example.com", "b"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				creds := k.lookup(mockRegistryTarget)
				assert.Len(creds, 1)
				assert.Equal("b", creds[0].Username)
			},
		},
		{
			name: "forget secret updated to malformed",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "y", "1", "registry.example.com", "a"))
				malformed := mockSecret("a", "y", "2", "registry.example.com", "a")
				malformed.Data[corev1.DockerConfigJsonKey] = []byte(`{"auths":`)
				k.onUpdate(mockSecret("a", "y", "1", "registry.example.com", "a"), malformed)
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Empty(k.lookup(mockRegistryTarget))
			},
		},
		{
			name: "skip an object that is no secret",
			events: func(k *kubeSecretProvider) {
				k.onAdd("no secret")
				k.onUpdate("no secret", mockSecret("a", "y", "2", "registry.example.com", "a"))
				k.onUpdate(mockSecret("a", "y", "1", "registry.example.com", "a"), "no secret")
				k.onDelete("no secret")
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Empty(k.lookup(mockRegistryTarget))
				assert.Zero(changed)
			},
		},
		{
			name: "skip secret of another type",
			events: func(k *kubeSecretProvider) {
				opaque := mockSecret("a", "y", "1", "registry.example.com", "a")
				opaque.Type = corev1.SecretTypeOpaque
				k.onAdd(opaque)
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Empty(k.lookup(mockRegistryTarget))
			},
		},
		{
			name: "secrets of other registries do not multiply",
			events: func(k *kubeSecretProvider) {
				k.onAdd(mockSecret("a", "x", "1", "one.example.com", "a"))
				k.onAdd(mockSecret("a", "y", "1", "two.example.com", "b"))
				k.onAdd(mockSecret("a", "z", "1", "registry.example.com", "c"))
			},
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Len(k.lookup("one.example.com/app"), 1)
				assert.Len(k.lookup("two.example.com/app"), 1)
				assert.Len(k.lookup(mockRegistryTarget), 1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var changed int
			k := &kubeSecretProvider{
				secrets:            make(map[string]*secret),
				synced:             func() bool { return true },
				onCredentialChange: func() { changed++ },
			}

			tc.events(k)
			tc.expect(t, k, changed)
		})
	}
}

func TestKubeSecretProvider_setSecret(t *testing.T) {
	tests := []struct {
		name   string
		synced bool
		expect func(t *testing.T, k *kubeSecretProvider, changed int)
	}{
		{
			name:   "report a secret that changed after the initial list",
			synced: true,
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Equal(1, changed)
				assert.Len(k.lookup(mockRegistryTarget), 1)
			},
		},
		{
			name:   "report no secret of the initial list",
			synced: false,
			expect: func(t *testing.T, k *kubeSecretProvider, changed int) {
				assert := assert.New(t)
				assert.Zero(changed)
				assert.Len(k.lookup(mockRegistryTarget), 1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var changed int
			k := &kubeSecretProvider{
				secrets:            make(map[string]*secret),
				synced:             func() bool { return tc.synced },
				onCredentialChange: func() { changed++ },
			}

			k.setSecret("a/y", &secret{key: "a/y", auths: map[string]authConfig{"registry.example.com": mockAuthConfig}})
			tc.expect(t, k, changed)
		})
	}
}

func TestKubeSecretProvider_updatedAt(t *testing.T) {
	createdAt := metav1.NewTime(time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC))
	laterAt := metav1.NewTime(time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC))

	tests := []struct {
		name   string
		secret func() *corev1.Secret
		expect func(t *testing.T, updatedAt time.Time)
	}{
		{
			name: "ignore non-data managers",
			secret: func() *corev1.Secret {
				s := mockSecret("a", "y", "1", "registry.example.com", "a")
				s.CreationTimestamp = createdAt
				s.ManagedFields = []metav1.ManagedFieldsEntry{
					{Manager: "creator", Time: &mockUpdatedAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{".":{}},"f:type":{}}`)}},
					{Manager: "labeler", Time: &laterAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:labels":{"f:data":{}}}}`)}},
				}
				return s
			},
			expect: func(t *testing.T, updatedAt time.Time) {
				assert := assert.New(t)
				assert.Equal(mockUpdatedAt.Time, updatedAt)
			},
		},
		{
			name: "fall back to creation timestamp",
			secret: func() *corev1.Secret {
				s := mockSecret("a", "y", "1", "registry.example.com", "a")
				s.CreationTimestamp = createdAt
				s.ManagedFields = []metav1.ManagedFieldsEntry{
					{Manager: "labeler", Time: &laterAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:labels":{}}}`)}},
				}
				return s
			},
			expect: func(t *testing.T, updatedAt time.Time) {
				assert := assert.New(t)
				assert.Equal(createdAt.Time, updatedAt)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, (&kubeSecretProvider{}).updatedAt(tc.secret()))
		})
	}
}

func TestKubeSecretProvider_hasDataFields(t *testing.T) {
	tests := []struct {
		name   string
		fields *metav1.FieldsV1
		expect func(t *testing.T, has bool)
	}{
		{
			name:   "owner of data",
			fields: &metav1.FieldsV1{Raw: []byte(`{"f:data":{}}`)},
			expect: func(t *testing.T, has bool) {
				assert := assert.New(t)
				assert.True(has)
			},
		},
		{
			name:   "owner of string data",
			fields: &metav1.FieldsV1{Raw: []byte(`{"f:stringData":{}}`)},
			expect: func(t *testing.T, has bool) {
				assert := assert.New(t)
				assert.True(has)
			},
		},
		{
			name:   "owner of a label named data",
			fields: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:labels":{"f:data":{}}}}`)},
			expect: func(t *testing.T, has bool) {
				assert := assert.New(t)
				assert.False(has)
			},
		},
		{
			name: "nil field set",
			expect: func(t *testing.T, has bool) {
				assert := assert.New(t)
				assert.False(has)
			},
		},
		{
			name:   "field set that does not decode",
			fields: &metav1.FieldsV1{Raw: []byte(`{"f:data":`)},
			expect: func(t *testing.T, has bool) {
				assert := assert.New(t)
				assert.False(has)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, (&kubeSecretProvider{}).hasDataFields(tc.fields))
		})
	}
}

func TestKubeSecretProvider_transformSecret(t *testing.T) {
	createdAt := metav1.NewTime(time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC))

	tests := []struct {
		name   string
		obj    any
		expect func(t *testing.T, got any, err error)
	}{
		{
			name: "strip annotations labels non-data managedFields and extra data",
			obj: func() *corev1.Secret {
				s := mockSecret("a", "y", "7", "registry.example.com", "a")
				s.CreationTimestamp = createdAt
				s.Annotations = map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "{}"}
				s.Finalizers = []string{"example.com/finalizer"}
				s.Data["extra"] = []byte("unused")
				s.ManagedFields = []metav1.ManagedFieldsEntry{
					{Manager: "creator", Time: &mockUpdatedAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{}}`)}},
					{Manager: "labeler", Time: &mockUpdatedAt, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:labels":{}}}`)}},
				}
				return s
			}(),
			expect: func(t *testing.T, got any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				s, ok := got.(*corev1.Secret)
				if !assert.True(ok) {
					return
				}

				assert.Equal("a", s.Namespace)
				assert.Equal("y", s.Name)
				assert.Equal("7", s.ResourceVersion)
				assert.Equal(createdAt, s.CreationTimestamp)
				assert.Equal(corev1.SecretTypeDockerConfigJson, s.Type)
				assert.Nil(s.Annotations)
				assert.Nil(s.Labels)
				assert.Nil(s.Finalizers)
				assert.Len(s.Data, 1)
				assert.Contains(s.Data, corev1.DockerConfigJsonKey)
				assert.Len(s.ManagedFields, 1)
				assert.Equal("creator", s.ManagedFields[0].Manager)
			},
		},
		{
			name: "pass through non-secret objects",
			obj:  "not a secret",
			expect: func(t *testing.T, got any, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("not a secret", got)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (&kubeSecretProvider{}).transformSecret(tc.obj)
			tc.expect(t, got, err)
		})
	}
}

func TestNewKubeSecretProvider(t *testing.T) {
	tests := []struct {
		name          string
		labelSelector string
		objects       func() []*corev1.Secret
		expect        func(t *testing.T, k *kubeSecretProvider, client *fake.Clientset, err error)
	}{
		{
			name:          "watch labelled secrets and trim cached objects",
			labelSelector: "app=nydus",
			objects: func() []*corev1.Secret {
				labelled := mockUpdatedSecret("a", "y", "1", "registry.example.com", "a")
				labelled.Annotations = map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "{}"}
				labelled.Data["extra"] = []byte("unused")
				labelled.ManagedFields = append(labelled.ManagedFields, metav1.ManagedFieldsEntry{
					Manager:  "labeler",
					Time:     &mockUpdatedAt,
					FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:labels":{}}}`)},
				})
				unlabelled := mockSecret("a", "z", "1", "registry.example.com", "z")
				unlabelled.Labels = nil
				return []*corev1.Secret{labelled, unlabelled}
			},
			expect: func(t *testing.T, k *kubeSecretProvider, client *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Eventually(k.synced, 5*time.Second, 10*time.Millisecond)
				creds := k.lookup(mockRegistryTarget)
				assert.Len(creds, 1)
				assert.Equal("a", creds[0].Username)

				obj, exists, err := k.informer.GetStore().GetByKey("a/y")
				assert.NoError(err)
				if assert.True(exists) {
					cached := obj.(*corev1.Secret)
					assert.Nil(cached.Annotations)
					assert.Nil(cached.Labels)
					assert.Len(cached.Data, 1)
					assert.Len(cached.ManagedFields, 1)
				}
			},
		},
		{
			name:          "secret updated after the initial list wins",
			labelSelector: "app=nydus",
			objects: func() []*corev1.Secret {
				return []*corev1.Secret{mockSecret("a", "y", "1", "registry.example.com", "a")}
			},
			expect: func(t *testing.T, k *kubeSecretProvider, client *fake.Clientset, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Eventually(k.synced, 5*time.Second, 10*time.Millisecond)
				_, err = client.CoreV1().Secrets("z").Create(t.Context(), mockUpdatedSecret("z", "z", "", "registry.example.com", "z"), metav1.CreateOptions{})
				assert.NoError(err)
				assert.Eventually(func() bool {
					creds := k.lookup(mockRegistryTarget)
					return len(creds) == 2 && creds[0].Username == "z"
				}, 5*time.Second, 10*time.Millisecond)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewClientset()
			for _, secret := range tc.objects() {
				_, err := client.CoreV1().Secrets(secret.Namespace).Create(t.Context(), secret, metav1.CreateOptions{})
				assert.NoError(t, err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			k, err := newKubeSecretProvider(client, tc.labelSelector, func() {})
			if err == nil {
				go k.informer.RunWithContext(ctx)
			}

			tc.expect(t, k, client, err)
		})
	}
}
