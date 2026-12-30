package snapshotter

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

func TestCacheGC(t *testing.T) {
	t.Parallel()
	node := newTestNode(t, func(n *testNode) {
		n.gcInterval = "1s"
		n.blobTTL = "1s"
	})
	reg := registry.Start(t)
	activeImg := buildTestImage(t, reg, "snapshotter/cache-gc-active")
	orphanImg := buildTestImage(t, reg, "snapshotter/cache-gc-orphan")

	activePulled := node.pullImage(t, activeImg.nydus)
	orphanPulled := node.pullImage(t, orphanImg.nydus)
	activeDaemon := "nydusd-" + node.imageChainID(t, activePulled)
	orphanDaemon := "nydusd-" + node.imageChainID(t, orphanPulled)

	activeCtr := node.startContainer(t, activePulled)
	orphanCtr := node.startContainer(t, orphanPulled)
	activeImg.assertFiles(t, activeCtr)
	orphanImg.assertFiles(t, orphanCtr)

	listBlobs := func(img containerd.Image) map[string]struct{} {
		manifest, err := images.Manifest(node.ctx, node.client.ContentStore(), img.Target(), img.Platform())
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		ids := map[string]struct{}{}
		for _, layer := range manifest.Layers {
			if layer.Annotations[registry.LayerAnnotationNydusBlob] == "true" {
				ids[layer.Digest.Encoded()] = struct{}{}
			}
		}

		return ids
	}

	activeBlobs := listBlobs(activePulled)
	orphanBlobs := listBlobs(orphanPulled)

	var uniqueOrphans []string
	for id := range orphanBlobs {
		if _, shared := activeBlobs[id]; !shared {
			uniqueOrphans = append(uniqueOrphans, id)
		}
	}

	if !assert.NotEmpty(t, uniqueOrphans) {
		t.FailNow()
	}

	orphanCtr.remove(t)
	assert.NoError(t, node.client.ImageService().Delete(node.ctx, orphanImg.nydus, images.SynchronousDelete()))
	node.triggerGC(t)
	node.waitDaemonStopped(t, orphanDaemon, gcTimeout)

	cacheDir := filepath.Join(node.rootDir, "cache")
	for id := range activeBlobs {
		assert.FileExists(t, filepath.Join(cacheDir, id+mount.GCLockSuffix))
	}

	expiredTime := time.Now().Add(-time.Hour)
	entries, err := os.ReadDir(cacheDir)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	for _, entry := range entries {
		_ = os.Chtimes(filepath.Join(cacheDir, entry.Name()), expiredTime, expiredTime)
	}

	assert.Eventually(t, func() bool {
		for _, id := range uniqueOrphans {
			if _, err := os.Stat(filepath.Join(cacheDir, id+mount.CacheDataSuffix)); !os.IsNotExist(err) {
				return false
			}
		}

		return true
	}, gcTimeout, 200*time.Millisecond)

	assert.Regexp(t, `(?m)^nydus_snapshotter_cache_evicted_bytes_total\{reason="orphan"\} [1-9]`, node.getMetrics(t, "/metrics"))
	for id := range activeBlobs {
		assert.FileExists(t, filepath.Join(cacheDir, id+mount.CacheDataSuffix))
		assert.FileExists(t, filepath.Join(cacheDir, id+mount.GCLockSuffix))
	}

	node.assertDaemonRunning(t, activeDaemon)
	activeImg.assertFiles(t, activeCtr)
}
