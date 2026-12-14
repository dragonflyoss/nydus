package snapshotter

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func (n *node) daemons(t *testing.T) []string {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		entries, err := os.ReadDir(n.cgroupParentPath())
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

		if unitProperty(fields[0], "Slice") == n.cgroupParent {
			names = append(names, strings.TrimSuffix(fields[0], ".service"))
		}
	}

	return names
}

func (n *node) assertRunning(t *testing.T, name string) string {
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

func (n *node) daemonInstance(name string) string {
	if n.cgroupManager == "cgroupfs" {
		if pids := n.cgroupPIDs(name); len(pids) > 0 {
			return strconv.Itoa(pids[0])
		}

		return ""
	}

	return unitProperty(name+".service", "InvocationID")
}

func (n *node) killDaemon(t *testing.T, name string, sig unix.Signal) {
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

func (n *node) waitStopped(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	if n.cgroupManager == "cgroupfs" {
		if !assert.Eventually(t, func() bool { return len(n.cgroupPIDs(name)) == 0 }, timeout, 200*time.Millisecond) {
			t.FailNow()
		}

		return
	}

	if !assert.Eventually(t, func() bool { return unitProperty(name+".service", "LoadState") == "not-found" }, timeout, 200*time.Millisecond) {
		t.FailNow()
	}
}

func (n *node) daemonMemoryHigh(name string) string {
	if n.cgroupManager == "cgroupfs" {
		data, err := os.ReadFile(filepath.Join(n.cgroupParentPath(), name, "memory.high"))
		if err != nil {
			return ""
		}

		return strings.TrimSpace(string(data))
	}

	return unitProperty(name+".service", "MemoryHigh")
}

func (n *node) cgroupParentPath() string {
	return filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(n.cgroupParent, "/"))
}

func (n *node) cgroupPIDs(name string) []int {
	data, err := os.ReadFile(filepath.Join(n.cgroupParentPath(), name, "cgroup.procs"))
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

func (n *node) cleanupCgroups(ctx context.Context, t *testing.T) {
	t.Helper()
	if n.cgroupManager == "systemd" {
		if out, err := exec.CommandContext(ctx, "systemctl", "stop", n.cgroupParent).CombinedOutput(); err != nil {
			t.Logf("stop %s: %v: %s", n.cgroupParent, err, out)
		}

		return
	}

	parent := n.cgroupParentPath()
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		child := filepath.Join(parent, entry.Name())
		_ = os.WriteFile(filepath.Join(child, "cgroup.kill"), []byte("1"), 0o600)
		for _, pid := range n.cgroupPIDs(entry.Name()) {
			_ = unix.Kill(pid, unix.SIGKILL)
		}

		for range 100 {
			if err := os.Remove(child); err == nil || os.IsNotExist(err) {
				break
			}

			time.Sleep(20 * time.Millisecond)
		}
	}

	for range 50 {
		if err := os.Remove(parent); err == nil || os.IsNotExist(err) {
			break
		}

		time.Sleep(20 * time.Millisecond)
	}
}

func (n *node) logDaemonFiles(t *testing.T) {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(n.root, "nydusd", "*", "log", "*"))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}

		t.Logf("daemon log %s:\n%s", path, data)
		if logDir := os.Getenv("NYDUS_E2E_LOG_DIR"); logDir != "" {
			rel, err := filepath.Rel(n.root, path)
			if err == nil {
				dst := filepath.Join(logDir, strings.ReplaceAll(t.Name(), "/", "_"), rel)
				if os.MkdirAll(filepath.Dir(dst), 0o755) == nil {
					_ = os.WriteFile(dst, data, 0o644)
				}
			}
		}
	}
}

func unitProperty(unit, name string) string {
	out, _ := exec.Command("systemctl", "show", unit, "--property="+name, "--value").Output()
	return strings.TrimSpace(string(out))
}
