/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/containerd/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// secret is a parsed dockerconfigjson secret.
type secret struct {
	// key is the secret's namespace/name.
	key string

	// auths holds the credentials by registry.
	auths map[string]authConfig

	// updatedAt is when the secret last changed.
	updatedAt time.Time
}

// kubeSecretProvider provides the credentials of the
// kubernetes.io/dockerconfigjson secrets of every namespace.
type kubeSecretProvider struct {
	// informer watches the secrets.
	informer cache.SharedIndexInformer

	// hasSynced reports whether the handler received the initial list.
	hasSynced cache.InformerSynced

	// onCredentialChange is called for a secret that changed after the initial
	// list, once lookups see the change.
	onCredentialChange func()

	// mu guards secrets and keyring.
	mu sync.Mutex

	// secrets holds the parsed secrets by namespace/name.
	secrets map[string]*secret

	// keyring indexes secrets, nil until a lookup rebuilds it.
	keyring *keyring
}

// newKubeSecretProvider returns a provider whose informer starts with
// informer.RunWithContext. The label selector is validated by config.
// onCredentialChange is called from the informer's handler goroutine.
func newKubeSecretProvider(client kubernetes.Interface, labelSelector string, onCredentialChange func()) (*kubeSecretProvider, error) {
	provider := &kubeSecretProvider{
		onCredentialChange: onCredentialChange,
		secrets:            make(map[string]*secret),
	}

	factory := informers.NewSharedInformerFactoryWithOptions(client, 0,
		informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.FieldSelector = fields.OneTermEqualSelector("type", string(corev1.SecretTypeDockerConfigJson)).String()
			options.LabelSelector = labelSelector
		}),
		informers.WithTransform(provider.transformSecret),
	)
	provider.informer = factory.Core().V1().Secrets().Informer()

	registration, err := provider.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    provider.onAdd,
		UpdateFunc: provider.onUpdate,
		DeleteFunc: provider.onDelete,
	})
	if err != nil {
		return nil, fmt.Errorf("add secret event handler: %w", err)
	}

	provider.hasSynced = registration.HasSynced

	return provider, nil
}

// transformSecret trims a Secret before it enters the informer cache: it drops
// annotations, labels, non-data managedFields entries and data keys other than
// .dockerconfigjson. It is idempotent as required by client-go.
func (k *kubeSecretProvider) transformSecret(obj any) (any, error) {
	kubeSecret, ok := obj.(*corev1.Secret)
	if !ok {
		return obj, nil
	}

	var data map[string][]byte
	if raw, ok := kubeSecret.Data[corev1.DockerConfigJsonKey]; ok {
		data = map[string][]byte{corev1.DockerConfigJsonKey: raw}
	}

	var managedFields []metav1.ManagedFieldsEntry
	for _, entry := range kubeSecret.ManagedFields {
		if k.hasDataFields(entry.FieldsV1) {
			managedFields = append(managedFields, entry)
		}
	}

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:              kubeSecret.Name,
			Namespace:         kubeSecret.Namespace,
			ResourceVersion:   kubeSecret.ResourceVersion,
			CreationTimestamp: kubeSecret.CreationTimestamp,
			ManagedFields:     managedFields,
		},
		Type: kubeSecret.Type,
		Data: data,
	}, nil
}

// hasDataFields reports whether a managedFields field set owns the secret's
// data: it has data or stringData at the top level, not a label or an
// annotation of that name.
func (k *kubeSecretProvider) hasDataFields(fields *metav1.FieldsV1) bool {
	if fields == nil {
		return false
	}

	var owned map[string]json.RawMessage
	if err := json.Unmarshal(fields.Raw, &owned); err != nil {
		return false
	}

	_, hasData := owned["f:data"]
	_, hasStringData := owned["f:stringData"]

	return hasData || hasStringData
}

// onUpdate adds an updated secret, skipping relists of an unchanged one.
func (k *kubeSecretProvider) onUpdate(oldObj, newObj any) {
	oldSecret, ok := oldObj.(*corev1.Secret)
	if !ok {
		return
	}

	newSecret, ok := newObj.(*corev1.Secret)
	if !ok || oldSecret.ResourceVersion == newSecret.ResourceVersion {
		return
	}

	k.onAdd(newObj)
}

// onDelete forgets a deleted secret.
func (k *kubeSecretProvider) onDelete(obj any) {
	key, err := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
	if err != nil {
		log.L.WithError(err).Warn("skip deleted secret without a key")
		return
	}

	k.setSecret(key, nil)
}

// onAdd parses a secret and keeps it, or forgets it when malformed.
func (k *kubeSecretProvider) onAdd(obj any) {
	kubeSecret, ok := obj.(*corev1.Secret)
	if !ok {
		return
	}

	key := kubeSecret.Namespace + "/" + kubeSecret.Name
	data, ok := kubeSecret.Data[corev1.DockerConfigJsonKey]
	if !ok || kubeSecret.Type != corev1.SecretTypeDockerConfigJson {
		log.L.WithFields(log.Fields{"secret": key, "key": corev1.DockerConfigJsonKey}).Warn("skip secret without key")
		k.setSecret(key, nil)
		return
	}

	// Decode each secret into its own config and skip malformed ones without
	// affecting other secrets.
	var cfg dockerConfigJSON
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.L.WithError(err).WithField("secret", key).Warn("skip malformed secret")
		k.setSecret(key, nil)
		return
	}

	k.setSecret(key, &secret{
		key:       key,
		auths:     cfg.Auths,
		updatedAt: k.updatedAt(kubeSecret),
	})
}

// updatedAt returns when a secret's data last changed: the newest time of
// managedFields entries that own data or stringData, which unlike event order
// survives a restart, or its creation when no manager tracks it.
func (k *kubeSecretProvider) updatedAt(secret *corev1.Secret) time.Time {
	updatedAt := secret.CreationTimestamp.Time
	for _, entry := range secret.ManagedFields {
		if !k.hasDataFields(entry.FieldsV1) {
			continue
		}

		if entry.Time != nil && entry.Time.After(updatedAt) {
			updatedAt = entry.Time.Time
		}
	}

	return updatedAt
}

// setSecret replaces the secret of a namespace/name key, nil to forget it, and
// calls onCredentialChange. The secrets of the initial list are reported
// together once it is complete, by whoever waits for hasSynced.
func (k *kubeSecretProvider) setSecret(key string, entry *secret) {
	k.mu.Lock()
	previous := k.secrets[key]
	if entry == nil {
		delete(k.secrets, key)
	} else {
		k.secrets[key] = entry
	}

	k.keyring = nil
	k.mu.Unlock()

	if k.hasSynced() {
		switch {
		case entry != nil:
			log.L.WithFields(log.Fields{"secret": key, "registries": slices.Sorted(maps.Keys(entry.auths))}).Info("registry credential updated")
		case previous != nil:
			log.L.WithFields(log.Fields{"secret": key, "registries": slices.Sorted(maps.Keys(previous.auths))}).Info("registry credential deleted")
		}

		k.onCredentialChange()
	}
}

// lookup returns the credentials matching target. Among equal keys, the
// secret updated last comes first, ties in namespace/name order.
func (k *kubeSecretProvider) lookup(target registryKey) []credential {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.keyring == nil {
		secrets := slices.SortedFunc(maps.Values(k.secrets), func(a, b *secret) int {
			return cmp.Or(b.updatedAt.Compare(a.updatedAt), strings.Compare(a.key, b.key))
		})

		k.keyring = newKeyring()
		for _, secret := range secrets {
			k.keyring.add("secret "+secret.key, secret.auths)
		}
	}

	return k.keyring.lookup(target)
}
