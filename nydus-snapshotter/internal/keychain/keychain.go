/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/keychain_mock.go -source keychain.go -package mocks

// Package keychain resolves registry credentials from Kubernetes secrets and the
// docker config with kubelet's keyring semantics.
package keychain

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/log"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

// kubeconfigPollInterval is how often Run retries loading the kubeconfig.
const kubeconfigPollInterval = 5 * time.Second

// Keychain resolves registry credentials for image references.
type Keychain interface {
	// Run watches the kube_secret provider until ctx is done and calls
	// onCredentialChange when a credential may have changed: once the
	// secrets are synced, then on every secret change. The caller runs it
	// only with kube_secret enabled. A changed docker config is read by the
	// next Resolve and reported by no call. It returns an error when the
	// secrets cannot be watched.
	Run(ctx context.Context, onCredentialChange func()) error

	// Resolve returns the base64 username:password credential for ref, "" for
	// anonymous access.
	Resolve(ctx context.Context, ref *registry.Reference) (string, error)

	// IsSynced reports whether every provider finished its initial sync.
	// Without kube_secret there is none to wait for.
	IsSynced() bool
}

// keychain looks up the kube_secret provider, then the docker config
// provider.
type keychain struct {
	// cfg is the kube_secret config.
	cfg config.KeychainKubeSecretConfig

	// kubeClient returns the API client once the kubeconfig loads.
	kubeClient func(ctx context.Context) (kubernetes.Interface, error)

	// kubeSecretProvider is the kube_secret provider, nil until Run connects.
	kubeSecretProvider atomic.Pointer[kubeSecretProvider]

	// dockerConfigProvider is the docker config provider.
	dockerConfigProvider *dockerConfigProvider
}

// New returns a keychain. Nothing is watched until Run.
func New(cfg *config.Config) Keychain {
	kc := &keychain{
		cfg:                  cfg.Keychain.KubeSecret,
		dockerConfigProvider: newDockerConfigProvider(cfg.Keychain.DockerConfig.Path),
	}

	kc.kubeClient = kc.waitForKubeClient

	return kc
}

// Run watches the kube_secret provider until ctx is done and calls
// onCredentialChange when a credential may have changed: once the secrets are
// synced, then on every secret change. The caller runs it only with
// kube_secret enabled. A changed docker config is read by the next Resolve and
// reported by no call. It returns an error when the secrets cannot be watched.
func (k *keychain) Run(ctx context.Context, onCredentialChange func()) error {
	// connect fails only once ctx is done.
	client, err := k.kubeClient(ctx)
	if err != nil {
		return nil
	}

	provider, err := newKubeSecretProvider(client, k.cfg.LabelSelector, onCredentialChange)
	if err != nil {
		return fmt.Errorf("watch registry secrets: %w", err)
	}

	k.kubeSecretProvider.Store(provider)
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { provider.informer.RunWithContext(ctx) })

	// The secrets listed first are reported in one call, as they may have
	// changed while nothing watched them.
	if cache.WaitForCacheSync(ctx.Done(), provider.hasSynced) {
		onCredentialChange()
	}

	return nil
}

// Resolve returns the base64 username:password credential for ref (e.g.
// registry.example.com/org/app), or "" for anonymous access.
//
//	target = registry.example.com/org/app
//	  ├─ [1] Kubernetes imagePullSecrets (when kube_secret.enable)
//	  ├─ [2] docker config (e.g. /etc/docker/config.json)
//	  └─ first entry with username:password ─▶ base64 auth, else "" (anonymous)
func (k *keychain) Resolve(ctx context.Context, ref *registry.Reference) (string, error) {
	target := newRegistryKey(ref.Registry, "/"+ref.Repository)
	var creds []credential
	if provider := k.kubeSecretProvider.Load(); provider != nil {
		creds = provider.lookup(target)
	}

	dockerCreds, err := k.dockerConfigProvider.lookup(ctx, target)
	if err != nil {
		return "", err
	}

	creds = append(creds, dockerCreds...)
	for _, cred := range creds {
		if auth := cred.basic(); auth != "" {
			return auth, nil
		}
	}

	if len(creds) > 0 {
		log.G(ctx).WithFields(log.Fields{"target": target, "entries": len(creds)}).Warn("skip matching credential entries without username:password, falling back to anonymous access")
	}

	return "", nil
}

// IsSynced reports whether every provider finished its initial sync. Without
// kube_secret there is none to wait for.
func (k *keychain) IsSynced() bool {
	provider := k.kubeSecretProvider.Load()

	return !k.cfg.Enable || provider != nil && provider.hasSynced()
}

// waitForKubeClient returns the API client once the kubeconfig loads. The
// installer keeps the kubeconfig on tmpfs, so after a reboot it appears only
// once the installer Pod runs again, which needs this snapshotter serving.
func (k *keychain) waitForKubeClient(ctx context.Context) (kubernetes.Interface, error) {
	var client kubernetes.Interface
	err := wait.PollUntilContextCancel(ctx, kubeconfigPollInterval, true, func(context.Context) (bool, error) {
		restConfig, err := clientcmd.BuildConfigFromFlags("", k.cfg.Kubeconfig)
		if err != nil {
			log.G(ctx).WithError(err).WithField("kubeconfig", k.cfg.Kubeconfig).Warn("load kubeconfig, retrying")
			return false, nil
		}

		client, err = kubernetes.NewForConfig(restConfig)
		if err != nil {
			log.G(ctx).WithError(err).Warn("connect kubernetes, retrying")
			return false, nil
		}

		return true, nil
	})

	return client, err
}
