package snapshotter

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func TestSharedDaemon(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/shared")
	pulled := n.pull(t, img.nydus)
	unit := n.unit(t, pulled)

	first := n.start(t, pulled)
	invocation := n.assertRunning(t, unit)
	second := n.start(t, pulled)
	assert.Equal(t, invocation, n.assertRunning(t, unit))
	assert.Equal(t, []string{unit}, n.units(t))
	assertFiles(t, first, img)
	assertFiles(t, second, img)

	first.remove(t)
	n.gc(t)
	assertFiles(t, second, img)
	assert.Never(t, func() bool { return unitProperty(unit, "InvocationID") != invocation }, 2*time.Second, 200*time.Millisecond)

	second.remove(t)
	n.gc(t)
	waitStopped(t, unit, gcTimeout)
	assert.Empty(t, n.units(t))
}

func TestSharedAcrossNamespaces(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	other := n.in(n.namespace + "-other")
	t.Cleanup(func() {
		other.removeContainers(t)
		_ = os.Remove(filepath.Join("/sys/fs/cgroup", other.namespace))
	})

	img := newImage(t, registry.Start(t), "snapshotter/namespaces")
	pulled := n.pull(t, img.nydus, containerd.WithPullSnapshotter(plugin, snapshots.WithLabels(map[string]string{labelPrefetch: "none"})))
	unit := n.unit(t, pulled)
	first := n.start(t, pulled)
	invocation := n.assertRunning(t, unit)
	second := other.start(t, other.pull(t, img.nydus))
	assert.Equal(t, invocation, n.assertRunning(t, unit))
	assert.Equal(t, []string{unit}, n.units(t))
	assertFiles(t, second, image{files: map[string]string{"/id": img.files["/id"]}})

	first.remove(t)
	assert.NoError(t, n.client.ImageService().Delete(n.ctx, img.nydus, images.SynchronousDelete()))
	n.gc(t)
	assertFiles(t, second, img)
	assert.Never(t, func() bool { return unitProperty(unit, "InvocationID") != invocation }, 2*time.Second, 200*time.Millisecond)

	second.remove(t)
	other.gc(t)
	waitStopped(t, unit, gcTimeout)
	assert.Empty(t, n.units(t))
}

func TestDaemonKill(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/daemon-kill")
	pulled := n.pull(t, img.nydus)
	unit := n.unit(t, pulled)
	first := n.start(t, pulled)
	killed := n.assertRunning(t, unit)
	assertFiles(t, first, img)
	pid := strconv.FormatUint(uint64(first.task.Pid()), 10)
	if !assert.Eventually(t, func() bool {
		comm, err := os.ReadFile(filepath.Join("/proc", pid, "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "busybox" {
			return false
		}

		data, err := os.ReadFile(filepath.Join("/proc", pid, "syscall"))
		if err != nil {
			return false
		}

		nr, _, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
		return nr == strconv.Itoa(unix.SYS_CLOCK_NANOSLEEP) || nr == strconv.Itoa(unix.SYS_NANOSLEEP)
	}, startTimeout, 20*time.Millisecond) {
		t.FailNow()
	}

	env.Run(t, "systemctl", "kill", "--signal=SIGKILL", unit)
	waitStopped(t, unit, startTimeout)

	_, err := first.exec(busybox, "cat", "/id")
	assert.ErrorContains(t, err, "transport endpoint is not connected")

	snapshots := n.client.SnapshotService(plugin)
	_, err = snapshots.Prepare(n.ctx, "daemon-kill", "")
	assert.NoError(t, err)
	assert.NoError(t, snapshots.Remove(n.ctx, "daemon-kill"))

	n.gc(t)
	assert.Eventually(t, func() bool {
		return strings.Contains(n.metrics(t), "nydus_snapshotter_daemon_unexpected_exit_total 1\n")
	}, gcTimeout, 100*time.Millisecond)

	second := n.start(t, pulled)
	assertFiles(t, second, img)
	assert.NotEqual(t, killed, n.assertRunning(t, unit))
}

func TestConcurrentDaemons(t *testing.T) {
	t.Parallel()
	count := env.Int(t, "NYDUS_E2E_DAEMONS", 16)
	if !assert.Positive(t, count) {
		t.FailNow()
	}

	n := newNode(t)
	reg := registry.Start(t)
	images := make([]image, count)
	pulled := make([]containerd.Image, count)
	t.Run("pull", func(t *testing.T) {
		for i := range count {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				images[i] = newImage(t, reg, fmt.Sprintf("snapshotter/concurrent-%d", i))
				pulled[i] = n.pull(t, images[i].nydus)
			})
		}
	})
	if t.Failed() {
		t.FailNow()
	}

	containers := make([]*container, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			containers[i], errs[i] = n.tryStart(pulled[i])
		})
	}
	wg.Wait()
	for _, err := range errs {
		if !assert.NoError(t, err) {
			t.FailNow()
		}
	}

	units := n.units(t)
	assert.Len(t, units, count)
	assertFiles(t, containers[0], images[0])
	assertFiles(t, containers[count-1], images[count-1])
	assert.Contains(t, n.metrics(t), "nydus_snapshotter_daemon_start_failure_total 0")

	n.removeContainers(t)
	n.gc(t)
	for _, unit := range units {
		waitStopped(t, unit, gcTimeout)
	}
}

func TestDaemonMetrics(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/daemon-metrics")
	pulled := n.pull(t, img.nydus)
	c := n.start(t, pulled)
	assertFiles(t, c, img)

	metrics := n.metrics(t)
	assert.Contains(t, metrics, "nydus_snapshotter_unresponsive_daemons 0")
	assert.Regexp(t, `(?m)^nydus_backend_read_total\{.*chain_id="sha256:`+n.chainID(t, pulled)+`".*image="`+regexp.QuoteMeta(img.nydus)+`"`, metrics)
}

func TestHealth(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	assert.Eventually(t, func() bool {
		resp, err := grpc_health_v1.NewHealthClient(n.snapshotterConn).Check(n.ctx, &grpc_health_v1.HealthCheckRequest{})
		return err == nil && resp.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING
	}, startTimeout, 100*time.Millisecond)
}

func TestConfigReload(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/config-reload")
	pulled := n.pull(t, img.nydus)
	unit := n.unit(t, pulled)
	c := n.start(t, pulled)
	assertFiles(t, c, img)
	invocation := n.assertRunning(t, unit)
	assert.Equal(t, "1073741824", unitProperty(unit, "MemoryHigh"))

	n.memoryHigh = "2GiB"
	n.writeConfig(t)
	assert.Eventually(t, func() bool { return unitProperty(unit, "MemoryHigh") == "2147483648" }, reloadTimeout, 500*time.Millisecond)
	assert.Equal(t, invocation, n.assertRunning(t, unit))
	assertFiles(t, c, img)
}

func TestForeignSlice(t *testing.T) {
	t.Parallel()
	foreignSlice := fmt.Sprintf("system-nydusforeign%08x.slice", rand.Uint32())
	foreign := fmt.Sprintf("nydusd-%064x.service", rand.Uint64())
	env.Run(t, env.LookPath(t, "systemd-run"), "--unit", foreign, "--slice", foreignSlice, "--collect", "sleep", "infinity")
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", foreign, foreignSlice).Run()
	})

	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/foreign-slice")
	pulled := n.pull(t, img.nydus)
	unit := n.unit(t, pulled)
	c := n.start(t, pulled)
	assertFiles(t, c, img)
	assert.Equal(t, []string{unit}, n.units(t))

	c.remove(t)
	n.gc(t)
	waitStopped(t, unit, gcTimeout)
	assert.Equal(t, "active", unitProperty(foreign, "ActiveState"))
}

func TestSnapshotterRestart(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/restart")
	pulled := n.pull(t, img.nydus)
	unit := n.unit(t, pulled)
	first := n.start(t, pulled)
	invocation := n.assertRunning(t, unit)

	if !assert.True(t, n.snapshotter.Stop()) {
		t.FailNow()
	}

	assertFiles(t, first, img)
	n.startSnapshotter(t, "snapshotter-restarted")
	t.Cleanup(func() { n.removeContainers(t) })

	assertFiles(t, first, img)
	second := n.start(t, pulled)
	assertFiles(t, second, img)
	assert.Equal(t, invocation, n.assertRunning(t, unit))
}

func TestCacheGC(t *testing.T) {
	t.Parallel()
	n := newNode(t, func(n *node) { n.gcInterval = "1s" })
	reg := registry.Start(t)
	activeImg := newImage(t, reg, "snapshotter/cache-gc-active")
	orphanImg := newImage(t, reg, "snapshotter/cache-gc-orphan")

	activePulled := n.pull(t, activeImg.nydus)
	orphanPulled := n.pull(t, orphanImg.nydus)
	activeUnit := n.unit(t, activePulled)
	orphanUnit := n.unit(t, orphanPulled)

	activeContainer := n.start(t, activePulled)
	orphanContainer := n.start(t, orphanPulled)
	assertFiles(t, activeContainer, activeImg)
	assertFiles(t, orphanContainer, orphanImg)

	nydusBlobs := func(img containerd.Image) map[string]struct{} {
		manifest, err := images.Manifest(n.ctx, n.client.ContentStore(), img.Target(), img.Platform())
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		ids := map[string]struct{}{}
		for _, layer := range manifest.Layers {
			if layer.Annotations[labelNydusBlob] == "true" {
				ids[layer.Digest.Encoded()] = struct{}{}
			}
		}

		return ids
	}

	activeBlobs := nydusBlobs(activePulled)
	orphanBlobs := nydusBlobs(orphanPulled)

	var uniqueOrphans []string
	for id := range orphanBlobs {
		if _, shared := activeBlobs[id]; !shared {
			uniqueOrphans = append(uniqueOrphans, id)
		}
	}

	if !assert.NotEmpty(t, uniqueOrphans) {
		t.FailNow()
	}

	orphanContainer.remove(t)
	assert.NoError(t, n.client.ImageService().Delete(n.ctx, orphanImg.nydus, images.SynchronousDelete()))
	n.gc(t)
	waitStopped(t, orphanUnit, gcTimeout)

	cacheDir := filepath.Join(n.root, "cache")
	old := time.Now().Add(-time.Hour)
	entries, err := os.ReadDir(cacheDir)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	for _, entry := range entries {
		_ = os.Chtimes(filepath.Join(cacheDir, entry.Name()), old, old)
	}

	assert.Eventually(t, func() bool {
		for _, id := range uniqueOrphans {
			if _, err := os.Stat(filepath.Join(cacheDir, id+".blob.data")); !os.IsNotExist(err) {
				return false
			}
		}

		return true
	}, gcTimeout, 200*time.Millisecond)

	assert.Regexp(t, `(?m)^nydus_snapshotter_cache_evicted_bytes_total\{reason="orphan"\} [1-9]`, n.metrics(t))
	for id := range activeBlobs {
		assert.FileExists(t, filepath.Join(cacheDir, id+".blob.data"))
	}

	n.assertRunning(t, activeUnit)
	assertFiles(t, activeContainer, activeImg)
}
