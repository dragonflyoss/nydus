package snapshotter

import (
	"context"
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
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

func TestSharedDaemon(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/shared")
	pulled := node.pullImage(t, img.nydus)
	chainID := node.imageChainID(t, pulled)
	daemonName := "nydusd-" + chainID

	first := node.startContainer(t, pulled)
	instance := node.assertDaemonRunning(t, daemonName)
	assert.NoFileExists(t, filepath.Join(node.rootDir, "nydusd.db"))
	assert.FileExists(t, filepath.Join(node.rootDir, "nydusd", chainID, "log", "nydus.log"))

	second := node.startContainer(t, pulled)
	assert.Equal(t, instance, node.assertDaemonRunning(t, daemonName))
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))
	img.assertFiles(t, first)
	img.assertFiles(t, second)

	first.remove(t)
	node.triggerGC(t)
	img.assertFiles(t, second)
	assert.Never(t, func() bool { return node.daemonInstance(daemonName) != instance }, 2*time.Second, 200*time.Millisecond)

	second.remove(t)
	node.triggerGC(t)
	node.waitDaemonStopped(t, daemonName, gcTimeout)
	assert.Empty(t, node.runningDaemons(t))
}

func TestSharedAcrossNamespaces(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	other := node.withNamespace(node.namespace + "-other")
	t.Cleanup(func() {
		other.removeContainers(t)
		_ = os.Remove(filepath.Join("/sys/fs/cgroup", other.namespace))
	})

	img := buildTestImage(t, registry.Start(t), "snapshotter/namespaces")
	pulled := node.pullImage(t, img.nydus, containerd.WithPullSnapshotter(snapshotterPlugin, snapshots.WithLabels(map[string]string{labelPrefetch: "none"})))
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	first := node.startContainer(t, pulled)
	instance := node.assertDaemonRunning(t, daemonName)
	second := other.startContainer(t, other.pullImage(t, img.nydus))
	assert.Equal(t, instance, node.assertDaemonRunning(t, daemonName))
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))
	testImage{files: map[string]string{"/id": img.files["/id"]}}.assertFiles(t, second)

	first.remove(t)
	assert.NoError(t, node.client.ImageService().Delete(node.ctx, img.nydus, images.SynchronousDelete()))
	node.triggerGC(t)
	img.assertFiles(t, second)
	assert.Never(t, func() bool { return node.daemonInstance(daemonName) != instance }, 2*time.Second, 200*time.Millisecond)

	second.remove(t)
	other.triggerGC(t)
	node.waitDaemonStopped(t, daemonName, gcTimeout)
	assert.Empty(t, node.runningDaemons(t))
}

func TestDaemonKill(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/daemon-kill")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	first := node.startContainer(t, pulled)
	killedInstance := node.assertDaemonRunning(t, daemonName)
	img.assertFiles(t, first)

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

	node.killDaemon(t, daemonName, unix.SIGKILL)
	node.waitDaemonStopped(t, daemonName, startTimeout)

	_, err := first.exec(busyboxPath, "cat", "/id")
	assert.ErrorContains(t, err, "transport endpoint is not connected")

	node.triggerReconcile(t)
	assert.Eventually(t, func() bool {
		return strings.Contains(node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_unexpected_exit_total 1\n")
	}, gcTimeout, 100*time.Millisecond)

	second := node.startContainer(t, pulled)
	img.assertFiles(t, second)
	assert.NotEqual(t, killedInstance, node.assertDaemonRunning(t, daemonName))
}

func TestWatchdog(t *testing.T) {
	t.Parallel()
	node := newTestNode(t, func(n *testNode) { n.watchdogTimeout = "30s" })
	img := buildTestImage(t, registry.Start(t), "snapshotter/watchdog")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	first := node.startContainer(t, pulled)
	frozenInstance := node.assertDaemonRunning(t, daemonName)
	img.assertFiles(t, first)

	node.killDaemon(t, daemonName, unix.SIGSTOP)
	node.triggerReconcile(t)
	assert.Equal(t, frozenInstance, node.daemonInstance(daemonName))

	assert.Eventually(t, func() bool {
		node.triggerReconcile(t)
		return strings.Contains(node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_unexpected_exit_total 1\n")
	}, 45*time.Second, 2*time.Second)
	node.waitDaemonStopped(t, daemonName, startTimeout)

	second := node.startContainer(t, pulled)
	img.assertFiles(t, second)
	assert.NotEqual(t, frozenInstance, node.assertDaemonRunning(t, daemonName))
}

func TestWatchdogAfterRestart(t *testing.T) {
	t.Parallel()
	node := newTestNode(t, func(n *testNode) { n.watchdogTimeout = "30s" })
	img := buildTestImage(t, registry.Start(t), "snapshotter/watchdog-restart")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	first := node.startContainer(t, pulled)
	instance := node.assertDaemonRunning(t, daemonName)
	img.assertFiles(t, first)

	if !assert.True(t, node.snapshotter.Stop()) {
		t.FailNow()
	}

	node.startSnapshotter(t, "snapshotter-restarted")
	t.Cleanup(func() { node.removeContainers(t) })

	time.Sleep(35 * time.Second)
	node.triggerReconcile(t)
	assert.Equal(t, instance, node.assertDaemonRunning(t, daemonName))
	assert.Contains(t, node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_unexpected_exit_total 0\n")
	img.assertFiles(t, first)

	node.killDaemon(t, daemonName, unix.SIGSTOP)
	assert.Eventually(t, func() bool {
		node.triggerReconcile(t)
		return strings.Contains(node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_unexpected_exit_total 1\n")
	}, 45*time.Second, 2*time.Second)
	node.waitDaemonStopped(t, daemonName, startTimeout)

	second := node.startContainer(t, pulled)
	img.assertFiles(t, second)
	assert.NotEqual(t, instance, node.assertDaemonRunning(t, daemonName))
}

func TestConcurrentDaemons(t *testing.T) {
	t.Parallel()
	count := env.Int(t, "NYDUS_E2E_DAEMONS", 16)
	if !assert.Positive(t, count) {
		t.FailNow()
	}

	node := newTestNode(t)
	reg := registry.Start(t)
	testImages := make([]testImage, count)
	pulled := make([]containerd.Image, count)
	t.Run("pull", func(t *testing.T) {
		for i := range count {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				testImages[i] = buildTestImage(t, reg, fmt.Sprintf("snapshotter/concurrent-%d", i))
				pulled[i] = node.pullImage(t, testImages[i].nydus)
			})
		}
	})
	if t.Failed() {
		t.FailNow()
	}

	containers := make([]*testContainer, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			containers[i], errs[i] = node.runContainer(pulled[i])
		})
	}
	wg.Wait()

	for _, err := range errs {
		if !assert.NoError(t, err) {
			t.FailNow()
		}
	}

	daemons := node.runningDaemons(t)
	assert.Len(t, daemons, count)
	testImages[0].assertFiles(t, containers[0])
	testImages[count-1].assertFiles(t, containers[count-1])
	assert.Contains(t, node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_start_failure_total 0")

	node.removeContainers(t)
	node.triggerGC(t)
	for _, daemonName := range daemons {
		node.waitDaemonStopped(t, daemonName, gcTimeout)
	}
}

func TestDaemonMetrics(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/daemon-metrics")
	pulled := node.pullImage(t, img.nydus)
	ctr := node.startContainer(t, pulled)
	img.assertFiles(t, ctr)

	metrics := node.getMetrics(t, "/metrics")
	assert.Contains(t, metrics, "nydus_snapshotter_unresponsive_daemons 0")
	assert.Regexp(t, `(?m)^nydus_backend_read_total\{`, metrics)
	assert.NotContains(t, metrics, `chain_id=`)
	assert.NotContains(t, metrics, `image=`)

	daemonMetrics := node.getMetrics(t, "/metrics/daemons")
	assert.NotContains(t, daemonMetrics, "nydus_snapshotter_running_daemons")
	assert.Regexp(t, `(?m)^nydus_backend_read_total\{.*chain_id="sha256:`+node.imageChainID(t, pulled)+`".*image="`+regexp.QuoteMeta(img.nydus)+`"`, daemonMetrics)
}

func TestHealth(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	assert.Eventually(t, func() bool {
		resp, err := grpc_health_v1.NewHealthClient(node.snapshotterConn).Check(node.ctx, &grpc_health_v1.HealthCheckRequest{})
		return err == nil && resp.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING
	}, startTimeout, 100*time.Millisecond)
}

func TestConfigReload(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/config-reload")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	ctr := node.startContainer(t, pulled)
	img.assertFiles(t, ctr)
	instance := node.assertDaemonRunning(t, daemonName)
	assert.Equal(t, "1073741824", node.daemonMemoryHigh(daemonName))

	node.memoryHigh = "2GiB"
	node.writeConfig(t)
	assert.Eventually(t, func() bool { return node.daemonMemoryHigh(daemonName) == "2147483648" }, reloadTimeout, 500*time.Millisecond)
	assert.Equal(t, instance, node.assertDaemonRunning(t, daemonName))
	img.assertFiles(t, ctr)
}

func TestForeignSlice(t *testing.T) {
	t.Parallel()
	if os.Getenv("NYDUS_E2E_CGROUP_MANAGER") == "cgroupfs" {
		t.Skip("foreign slice isolation test requires systemd")
	}

	foreignSlice := fmt.Sprintf("system-nydusforeign%08x.slice", rand.Uint32())
	foreignUnit := fmt.Sprintf("nydusd-%064x.service", rand.Uint64())
	env.Run(t, env.LookPath(t, "systemd-run"), "--unit", foreignUnit, "--slice", foreignSlice, "--collect", "sleep", "infinity")
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", foreignUnit, foreignSlice).Run()
	})

	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/foreign-slice")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	ctr := node.startContainer(t, pulled)
	img.assertFiles(t, ctr)
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))

	ctr.remove(t)
	node.triggerGC(t)
	node.waitDaemonStopped(t, daemonName, gcTimeout)
	assert.Equal(t, "active", node.systemdProperty(foreignUnit, "ActiveState"))
}

func TestSnapshotterRestart(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/restart")
	pulled := node.pullImage(t, img.nydus)
	daemonName := "nydusd-" + node.imageChainID(t, pulled)

	first := node.startContainer(t, pulled)
	instance := node.assertDaemonRunning(t, daemonName)

	if !assert.True(t, node.snapshotter.Stop()) {
		t.FailNow()
	}

	img.assertFiles(t, first)
	node.startSnapshotter(t, "snapshotter-restarted")
	t.Cleanup(func() { node.removeContainers(t) })

	img.assertFiles(t, first)
	second := node.startContainer(t, pulled)
	img.assertFiles(t, second)
	assert.Equal(t, instance, node.assertDaemonRunning(t, daemonName))
}

func (n *testNode) triggerReconcile(t *testing.T) {
	t.Helper()
	ls := n.client.LeasesService()
	lease, err := ls.Create(n.ctx, leases.WithRandomID())
	if !assert.NoError(t, err) {
		return
	}

	ctx := leases.WithLease(n.ctx, lease.ID)
	key := fmt.Sprintf("reconcile-%08x", rand.Uint32())
	_, err = n.client.SnapshotService(snapshotterPlugin).Prepare(ctx, key, "")
	assert.NoError(t, err)
	assert.NoError(t, ls.Delete(n.ctx, lease, leases.SynchronousDelete))
}

func (n *testNode) runningDaemons(t *testing.T) []string {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		entries, err := os.ReadDir(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(n.cgroupParent, "/")))
		if err != nil {
			return nil
		}

		var names []string
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "nydusd-") || strings.HasPrefix(entry.Name(), "nydusd-preheat-") {
				continue
			}

			if len(n.cgroupPIDs(entry.Name())) > 0 {
				names = append(names, entry.Name())
			}
		}

		return names
	}

	out := env.Run(t, "systemctl", "list-units", "--all", "--plain", "--no-legend", "--full", "nydusd-*.service")
	var names []string
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "nydusd-preheat-") {
			continue
		}

		if n.systemdProperty(fields[0], "Slice") == n.cgroupParent {
			names = append(names, strings.TrimSuffix(fields[0], ".service"))
		}
	}

	return names
}

func (n *testNode) assertDaemonRunning(t *testing.T, name string) string {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		pids := n.cgroupPIDs(name)
		if !assert.NotEmpty(t, pids) {
			t.FailNow()
		}

		return strconv.Itoa(pids[0])
	}

	unit := name + ".service"
	props := map[string]string{}
	for line := range strings.Lines(env.Run(t, "systemctl", "show", unit, "--property=ActiveState,Slice,InvocationID,Type")) {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[key] = value
		}
	}

	assert.Equal(t, "active", props["ActiveState"])
	assert.Equal(t, "exec", props["Type"])
	assert.Equal(t, n.cgroupParent, props["Slice"])
	if !assert.NotEmpty(t, props["InvocationID"]) {
		t.FailNow()
	}

	return props["InvocationID"]
}

func (n *testNode) daemonInstance(name string) string {
	if n.cgroupManager == "cgroupfs" {
		if pids := n.cgroupPIDs(name); len(pids) > 0 {
			return strconv.Itoa(pids[0])
		}

		return ""
	}

	return n.systemdProperty(name+".service", "InvocationID")
}

func (n *testNode) killDaemon(t *testing.T, name string, sig unix.Signal) {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		pids := n.cgroupPIDs(name)
		if !assert.NotEmpty(t, pids) {
			t.FailNow()
		}

		for _, pid := range pids {
			assert.NoError(t, unix.Kill(pid, sig))
		}

		return
	}

	env.Run(t, "systemctl", "kill", "--signal="+unix.SignalName(sig), name+".service")
}

func (n *testNode) waitDaemonStopped(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		if !assert.Eventually(t, func() bool { return len(n.cgroupPIDs(name)) == 0 }, timeout, 200*time.Millisecond) {
			t.FailNow()
		}

		return
	}

	if !assert.Eventually(t, func() bool { return n.systemdProperty(name+".service", "LoadState") == "not-found" }, timeout, 200*time.Millisecond) {
		t.FailNow()
	}
}

func (n *testNode) daemonMemoryHigh(name string) string {
	if n.cgroupManager == "cgroupfs" {
		data, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(n.cgroupParent, "/"), name, "memory.high"))
		if err != nil {
			return ""
		}

		return strings.TrimSpace(string(data))
	}

	return n.systemdProperty(name+".service", "MemoryHigh")
}

func (n *testNode) cgroupPIDs(name string) []int {
	data, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(n.cgroupParent, "/"), name, "cgroup.procs"))
	if err != nil {
		return nil
	}

	var pids []int
	for field := range strings.FieldsSeq(string(data)) {
		if pid, err := strconv.Atoi(field); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}

	return pids
}

func (n *testNode) cleanupCgroups(ctx context.Context, t *testing.T) {
	t.Helper()
	if n.cgroupManager == "systemd" {
		if out, err := exec.CommandContext(ctx, "systemctl", "stop", n.cgroupParent).CombinedOutput(); err != nil {
			t.Logf("stop %s: %v: %s", n.cgroupParent, err, out)
		}

		return
	}

	parentDir := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(n.cgroupParent, "/"))
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		childDir := filepath.Join(parentDir, entry.Name())
		_ = os.WriteFile(filepath.Join(childDir, "cgroup.kill"), []byte("1"), 0o600)
		for _, pid := range n.cgroupPIDs(entry.Name()) {
			_ = unix.Kill(pid, unix.SIGKILL)
		}

		for range 100 {
			if err := os.Remove(childDir); err == nil || os.IsNotExist(err) {
				break
			}

			time.Sleep(20 * time.Millisecond)
		}
	}

	for range 50 {
		if err := os.Remove(parentDir); err == nil || os.IsNotExist(err) {
			break
		}

		time.Sleep(20 * time.Millisecond)
	}
}

func (n *testNode) systemdProperty(unit, prop string) string {
	out, _ := exec.Command("systemctl", "show", unit, "--property="+prop, "--value").Output()
	return strings.TrimSpace(string(out))
}
