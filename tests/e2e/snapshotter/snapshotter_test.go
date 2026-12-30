package snapshotter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/api/types/runc/options"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/leases"
	ctrmount "github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/image-spec/identity"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const (
	snapshotterPlugin = "nydus"
	labelNydusBlob    = "containerd.io/snapshot/nydus-blob"
	labelPrefetch     = "containerd.io/snapshot/nydus-prefetch"
	busyboxPath       = "/bin/busybox"
	systemdUnitDir    = "/run/systemd/system"
	startTimeout      = 30 * time.Second
	gcTimeout         = 30 * time.Second
	reloadTimeout     = 30 * time.Second
)

var containerdVersionPattern = regexp.MustCompile(`\sv(\d+)\.(\d+)\.\d+`)

type testNode struct {
	client                  *containerd.Client
	snapshotterConn         *grpc.ClientConn
	ctx                     context.Context
	namespace               string
	runcBin                 string
	nydusSnapshotterBin     string
	snapshotter             *mount.Daemon
	containerd              *mount.Daemon
	containerdConfigVersion int
	configPath              string
	workDir                 string
	rootDir                 string
	runtimeDir              string
	containerdDir           string
	snapshotterAddr         string
	containerdAddr          string
	certsDir                string
	cgroupManager           string
	cgroupParent            string
	dockerConfigPath        string
	metricsAddr             string
	username                string
	password                string
	pauseImage              string
	kubeconfigPath          string
	secretLabelSelector     string
	memoryHigh              string
	gcInterval              string
	blobTTL                 string
	watchdogTimeout         string
}

type testContainer struct {
	containerd.Container
	task  containerd.Task
	tasks tasks.TasksClient
	ctx   context.Context
}

type testImage struct {
	oci   string
	nydus string
	files map[string]string
}

type daemonConfig struct {
	Prefetch struct {
		Scope string `yaml:"scope"`
	} `yaml:"prefetch"`
	Backend struct {
		Config struct {
			Addr string `yaml:"addr"`
			Auth string `yaml:"auth"`
			HTTP struct {
				TLS struct {
					CACerts []string `yaml:"ca_certs"`
				} `yaml:"tls"`
			} `yaml:"http"`
		} `yaml:"config"`
	} `yaml:"backend"`
}

func newTestNode(t *testing.T, opts ...func(*testNode)) *testNode {
	t.Helper()
	env.MustHaveRoot(t)
	mount.FUSE{}.Require(t)
	env.MustHaveFilesystem(t, "overlay")

	cgroupManager := os.Getenv("NYDUS_E2E_CGROUP_MANAGER")
	if cgroupManager == "" {
		cgroupManager = "systemd"
	}

	switch cgroupManager {
	case "systemd":
		if _, err := os.Stat(systemdUnitDir); err != nil {
			env.Skipf(t, "systemd is not PID 1: the snapshotter starts daemons as transient units")
		}

		env.LookPath(t, "systemctl")
		env.LookPath(t, "systemd-run")
	case "cgroupfs":
		if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
			env.Skipf(t, "cgroup v2 is not mounted at /sys/fs/cgroup")
		}
	default:
		t.Fatalf("unsupported NYDUS_E2E_CGROUP_MANAGER %q", cgroupManager)
	}

	containerdBin := os.Getenv("NYDUS_E2E_CONTAINERD")
	if containerdBin == "" {
		env.Skipf(t, "NYDUS_E2E_CONTAINERD is not set")
	}

	runcBin := runcBinary(t)

	id := fmt.Sprintf("%08x", rand.Uint32())
	cgroupParent := "system-nyduse2e" + id + ".slice"
	if cgroupManager == "cgroupfs" {
		cgroupParent = "/nyduse2e-" + id
	}

	n := &testNode{
		namespace:           "nydus-e2e-" + id,
		runcBin:             runcBin,
		nydusSnapshotterBin: env.Snapshotter(t),
		workDir:             t.TempDir(),
		runtimeDir:          "/run/nydus-e2e-" + id,
		containerdDir:       "/run/nydus-e2e-containerd-" + id,
		cgroupManager:       cgroupManager,
		cgroupParent:        cgroupParent,
	}
	for _, opt := range opts {
		opt(n)
	}

	n.rootDir = filepath.Join(n.workDir, "snapshotter")
	n.snapshotterAddr = filepath.Join(n.runtimeDir, "snapshotter.sock")
	n.containerdAddr = filepath.Join(n.containerdDir, "containerd.sock")
	n.certsDir = filepath.Join(n.workDir, "certs.d")
	n.configPath = filepath.Join(n.workDir, "config.yaml")
	n.dockerConfigPath = filepath.Join(n.workDir, "docker", "config.json")

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if t.Failed() {
			n.dumpDaemonLogs(t)
			if n.cgroupManager == "systemd" {
				out, _ := exec.CommandContext(ctx, "journalctl", "--no-pager", "-o", "short-precise", "_SYSTEMD_SLICE="+n.cgroupParent).CombinedOutput()
				t.Logf("journal of %s:\n%s", n.cgroupParent, out)
			}
		}

		n.cleanupCgroups(ctx, t)

		for _, dir := range []string{n.runtimeDir, n.containerdDir, n.workDir} {
			assert.NoError(t, ctrmount.UnmountRecursive(dir, unix.MNT_DETACH))
		}

		assert.NoError(t, os.RemoveAll(n.runtimeDir))
		assert.NoError(t, os.RemoveAll(n.containerdDir))
		_ = os.Remove(filepath.Join("/sys/fs/cgroup", n.namespace))
	})

	n.writeConfig(t)
	n.startSnapshotter(t, "snapshotter")
	n.startContainerd(t, containerdBin)

	conn, err := grpc.NewClient("unix://"+n.snapshotterAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	client, err := containerd.New(n.containerdAddr, containerd.WithDefaultNamespace(n.namespace))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	n.client = client
	n.snapshotterConn = conn
	n.ctx = namespaces.WithNamespace(context.Background(), n.namespace)
	t.Cleanup(func() {
		n.removeContainers(t)
		_ = client.Close()
		_ = conn.Close()
	})

	ctx, cancel := context.WithTimeout(n.ctx, startTimeout)
	defer cancel()
	if !assert.Eventually(t, func() bool {
		serving, _ := client.IsServing(ctx)
		return serving
	}, startTimeout, 100*time.Millisecond) {
		t.FailNow()
	}

	return n
}

func (n *testNode) withNamespace(namespace string) *testNode {
	clone := *n
	clone.namespace = namespace
	clone.ctx = namespaces.WithNamespace(context.Background(), namespace)
	return &clone
}

func (n *testNode) writeConfig(t *testing.T) {
	t.Helper()
	if n.metricsAddr == "" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		n.metricsAddr = listener.Addr().String()
		assert.NoError(t, listener.Close())
	}

	nydusBin, err := filepath.Abs(env.Nydus(t))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	keychain := map[string]any{"docker_config": map[string]any{"path": n.dockerConfigPath}}
	if n.kubeconfigPath != "" {
		keychain["kube_secret"] = map[string]any{
			"enable":         true,
			"kubeconfig":     n.kubeconfigPath,
			"label_selector": n.secretLabelSelector,
		}
	}

	cgroupCfg := map[string]any{"manager": n.cgroupManager, "parent": n.cgroupParent}
	if n.memoryHigh != "" {
		cgroupCfg["daemon"] = map[string]any{"memory_high": n.memoryHigh}
	}

	nydusdCfg := map[string]any{"binary": nydusBin}
	if n.watchdogTimeout != "" {
		nydusdCfg["watchdog_timeout"] = n.watchdogTimeout
	}

	cfg := map[string]any{
		"root_dir":    n.rootDir,
		"runtime_dir": n.runtimeDir,
		"grpc":        map[string]any{"addr": n.snapshotterAddr},
		"log":         map[string]any{"level": "debug"},
		"metrics":     map[string]any{"addr": n.metricsAddr},
		"registry":    map[string]any{"config_path": n.certsDir},
		"keychain":    keychain,
		"containerd":  map[string]any{"addr": n.containerdAddr},
		"nydusd":      nydusdCfg,
		"cgroup":      cgroupCfg,
	}
	if n.gcInterval != "" || n.blobTTL != "" {
		gcCfg := map[string]any{}
		if n.gcInterval != "" {
			gcCfg["interval"] = n.gcInterval
		}

		if n.blobTTL != "" {
			gcCfg["policy"] = map[string]any{"blob_ttl": n.blobTTL}
		}

		cfg["gc"] = gcCfg
	}

	data, err := yaml.Marshal(cfg)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, os.WriteFile(n.configPath, data, 0o600))
}

func (n *testNode) startSnapshotter(t *testing.T, name string) {
	t.Helper()
	for attempt := range 2 {
		addrInUse := "listen metrics " + n.metricsAddr
		n.snapshotter = mount.StartDaemon(t, n.workDir, name, n.nydusSnapshotterBin, "--config", n.configPath)

		n.snapshotter.WaitFor(t, startTimeout, "snapshotter socket", func() bool {
			if attempt == 0 && strings.Contains(n.snapshotter.Log(), addrInUse) {
				return true
			}

			conn, err := net.Dial("unix", n.snapshotterAddr)
			if err == nil {
				_ = conn.Close()
			}

			return err == nil
		})

		if attempt == 1 || !strings.Contains(n.snapshotter.Log(), addrInUse) {
			return
		}

		n.metricsAddr = ""
		n.writeConfig(t)
	}
}

func (n *testNode) startContainerd(t *testing.T, bin string) {
	t.Helper()
	out := []byte(env.Run(t, bin, "--version"))
	match := containerdVersionPattern.FindSubmatch(out)
	if !assert.NotNil(t, match) {
		t.FailNow()
	}

	major, err := strconv.Atoi(string(match[1]))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	minor, err := strconv.Atoi(string(match[2]))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	version, snippet := 4, "config-v4.toml"
	switch {
	case major == 1:
		version, snippet = 2, "config-v2.toml"
	case major == 2 && minor < 3:
		version, snippet = 3, "config-v3.toml"
	}

	t.Logf("%s (config version %d)", bytes.TrimSpace(out), version)
	if !assert.NoError(t, os.MkdirAll(n.containerdDir, 0o711)) {
		t.FailNow()
	}

	disabledPlugins := `"io.containerd.grpc.v1.cri", "io.containerd.nri.v1.nri"`
	if n.pauseImage != "" {
		disabledPlugins = `"io.containerd.nri.v1.nri"`
	}

	serverBlock := fmt.Sprintf(`[grpc]
  address = %q
`, n.containerdAddr)
	if version >= 4 {
		serverBlock = fmt.Sprintf(`[plugins."io.containerd.server.v1.grpc"]
  address = %q

[plugins."io.containerd.server.v1.ttrpc"]
  address = %q
`, n.containerdAddr, n.containerdAddr+".ttrpc")
	}

	config := fmt.Sprintf(`version = %d
root = %q
state = %q
disabled_plugins = [%s]

%s
`, version, filepath.Join(n.workDir, "containerd"), filepath.Join(n.containerdDir, "state"), disabledPlugins, serverBlock)
	repoRoot, err := env.RepoRoot()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	snippetData, err := os.ReadFile(filepath.Join(repoRoot, "nydus-snapshotter", "deploy", "containerd", snippet))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	config += strings.NewReplacer(
		"/run/nydus-snapshotter/nydus-snapshotter.sock", n.snapshotterAddr,
		"/var/lib/nydus-snapshotter", n.rootDir,
	).Replace(string(snippetData))
	if n.pauseImage != "" {
		imagesSection, runtimeSection, sandboxKey := `"io.containerd.cri.v1.images".pinned_images`, `"io.containerd.cri.v1.runtime"`, "sandbox"
		if version == 2 {
			imagesSection, runtimeSection, sandboxKey = `"io.containerd.grpc.v1.cri"`, `"io.containerd.grpc.v1.cri"`, "sandbox_image"
		}

		config += fmt.Sprintf(`
[plugins.%s]
  %s = %q

[plugins.%s.containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
  [plugins.%s.containerd.runtimes.runc.options]
    BinaryName = %q
`, imagesSection, sandboxKey, n.pauseImage, runtimeSection, runtimeSection, n.runcBin)
	}

	configPath := filepath.Join(n.workDir, "containerd.toml")
	if !assert.NoError(t, os.WriteFile(configPath, []byte(config), 0o600)) {
		t.FailNow()
	}

	pathEnv := "PATH=" + filepath.Dir(bin) + ":" + os.Getenv("PATH")
	daemon := mount.StartDaemon(t, n.workDir, "containerd", env.LookPath(t, "env"), pathEnv, bin, "--config", configPath)
	daemon.WaitFor(t, startTimeout, "containerd socket", func() bool {
		_, err := os.Stat(n.containerdAddr)
		return err == nil
	})
	n.containerd = daemon
	n.containerdConfigVersion = version
}

func (n *testNode) getMetrics(t *testing.T, path string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(n.ctx, http.MethodGet, "http://"+n.metricsAddr+path, nil)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	resp, err := http.DefaultClient.Do(req)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if !assert.NoError(t, err) || !assert.Equal(t, http.StatusOK, resp.StatusCode) {
		t.FailNow()
	}

	return string(body)
}

func (n *testNode) pullImage(t *testing.T, ref string, opts ...containerd.RemoteOpt) containerd.Image {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, 2*time.Minute)
	defer cancel()
	hosts := docker.ConfigureDefaultRegistries(
		docker.WithPlainHTTP(docker.MatchLocalhost),
		docker.WithAuthorizer(docker.NewDockerAuthorizer(docker.WithAuthCreds(func(string) (string, string, error) {
			return n.username, n.password, nil
		}))),
	)

	img, err := n.client.Pull(ctx, ref, append([]containerd.RemoteOpt{
		containerd.WithPullUnpack,
		containerd.WithPullSnapshotter(snapshotterPlugin),
		containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{Hosts: hosts})),
		containerd.WithImageHandlerWrapper(snapshotters.AppendInfoHandlerWrapper(ref)),
	}, opts...)...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return img
}

func (n *testNode) startContainer(t *testing.T, img containerd.Image, idMap ...specs.LinuxIDMapping) *testContainer {
	t.Helper()
	ctr, err := n.runContainer(img, idMap...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return ctr
}

func (n *testNode) runContainer(img containerd.Image, idMap ...specs.LinuxIDMapping) (*testContainer, error) {
	ctx, cancel := context.WithTimeout(n.ctx, startTimeout)
	defer cancel()

	var snapshotOpts []snapshots.Opt
	specOpts := []oci.SpecOpts{oci.WithImageConfig(img), oci.WithProcessArgs(busyboxPath, "sleep", "3600")}
	for _, mapping := range idMap {
		snapshotOpts = append(snapshotOpts, containerd.WithRemapperLabels(
			mapping.ContainerID, mapping.HostID, mapping.ContainerID, mapping.HostID, mapping.Size,
		))
	}

	if len(idMap) > 0 {
		specOpts = append(specOpts, oci.WithUserNamespace(idMap, idMap))
	}

	id := fmt.Sprintf("c%08x", rand.Uint32())
	ctr, err := n.client.NewContainer(ctx, id,
		containerd.WithImage(img),
		containerd.WithSnapshotter(snapshotterPlugin),
		containerd.WithNewSnapshot(id, img, snapshotOpts...),
		containerd.WithRuntime(plugins.RuntimeRuncV2, &options.Options{BinaryName: n.runcBin}),
		containerd.WithNewSpec(specOpts...),
	)
	if err != nil {
		return nil, err
	}

	c := &testContainer{
		Container: ctr,
		tasks:     n.client.TaskService(),
		ctx:       n.ctx,
	}
	if c.task, err = ctr.NewTask(ctx, cio.NullIO); err != nil {
		return nil, err
	}

	return c, c.task.Start(ctx)
}

func (n *testNode) removeContainers(t *testing.T) {
	ctx, cancel := context.WithTimeout(n.ctx, time.Minute)
	defer cancel()
	containers, err := n.client.Containers(ctx)
	if !assert.NoError(t, err) {
		return
	}

	for _, ctr := range containers {
		(&testContainer{Container: ctr, ctx: n.ctx}).remove(t)
	}
}

func (n *testNode) triggerGC(t *testing.T) {
	t.Helper()
	lease, err := n.client.LeasesService().Create(n.ctx, leases.WithRandomID())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, n.client.LeasesService().Delete(n.ctx, lease, leases.SynchronousDelete))
}

func (n *testNode) imageChainID(t *testing.T, img containerd.Image) string {
	t.Helper()
	diffIDs, err := img.RootFS(n.ctx)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return identity.ChainID(diffIDs).Encoded()
}

func (n *testNode) loadDaemonConfig(t *testing.T, img containerd.Image) daemonConfig {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(n.runtimeDir, "nydusd", n.imageChainID(t, img), "config.yaml"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	var cfg daemonConfig
	assert.NoError(t, yaml.Unmarshal(data, &cfg))
	return cfg
}

func (n *testNode) dumpDaemonLogs(t *testing.T) {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(n.rootDir, "nydusd", "*", "log", "*"))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}

		t.Logf("daemon log %s:\n%s", path, data)
		if logDir := os.Getenv("NYDUS_E2E_LOG_DIR"); logDir != "" {
			if rel, err := filepath.Rel(n.rootDir, path); err == nil {
				dst := filepath.Join(logDir, strings.ReplaceAll(t.Name(), "/", "_"), rel)
				if os.MkdirAll(filepath.Dir(dst), 0o755) == nil {
					_ = os.WriteFile(dst, data, 0o644)
				}
			}
		}
	}
}

func (c *testContainer) remove(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
	defer cancel()
	if task, err := c.Task(ctx, nil); err == nil {
		if _, err := task.Delete(ctx, containerd.WithProcessKill); err != nil && !errdefs.IsNotFound(err) {
			assert.NoError(t, err)
			return
		}
	}

	if err := c.Delete(ctx, containerd.WithSnapshotCleanup); err != nil && !errdefs.IsNotFound(err) {
		assert.NoError(t, err)
	}
}

func (c *testContainer) exec(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
	defer cancel()
	spec, err := c.Spec(ctx)
	if err != nil {
		return "", err
	}

	process := *spec.Process
	process.Args = args
	var stdout, stderr bytes.Buffer
	id := fmt.Sprintf("exec%08x", rand.Uint32())
	proc, err := c.task.Exec(ctx, id, &process, cio.NewCreator(cio.WithStreams(nil, &stdout, &stderr)))
	if err != nil {
		return "", err
	}

	exited, err := proc.Wait(ctx)
	if err == nil {
		err = proc.Start(ctx)
	}

	if err != nil {
		_, _ = proc.Delete(ctx)
		return "", err
	}

	var status containerd.ExitStatus
	select {
	case status = <-exited:
	case <-ctx.Done():
		_ = proc.Kill(context.WithoutCancel(ctx), syscall.SIGKILL)
		return "", fmt.Errorf("%v: %w", args, ctx.Err())
	}

	if _, err := c.tasks.DeleteProcess(ctx, &tasks.DeleteProcessRequest{ContainerID: c.ID(), ExecID: id}); err != nil {
		return "", err
	}

	proc.IO().Wait()
	if err := proc.IO().Close(); err != nil {
		return "", err
	}

	if code := status.ExitCode(); code != 0 {
		return stdout.String(), fmt.Errorf("%v exited with %d: %s", args, code, stderr.String())
	}

	return stdout.String(), nil
}

func buildTestImage(t *testing.T, reg *registry.Registry, repo string) testImage {
	t.Helper()
	uniqueDir := t.TempDir()
	idPath := filepath.Join(uniqueDir, "id")
	if !assert.NoError(t, os.WriteFile(idPath, []byte(fmt.Sprintf("%s %016x\n", t.Name(), rand.Uint64())), 0o644)) {
		t.FailNow()
	}

	corpusDir := fixture.Corpus(t, fixture.Standard)
	img := testImage{
		oci:   reg.Ref(repo, "oci"),
		nydus: reg.Ref(repo, "nydus"),
		files: map[string]string{"/id": fstest.FileSHA256(t, idPath)},
	}
	entries, err := os.ReadDir(filepath.Join(corpusDir, "files"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	for _, entry := range entries {
		if entry.Type().IsRegular() {
			img.files["/files/"+entry.Name()] = fstest.FileSHA256(t, filepath.Join(corpusDir, "files", entry.Name()))
		}
	}

	busyboxBin, err := os.ReadFile(env.StaticBusybox(t))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	busyboxDir := filepath.Join(t.TempDir(), "busybox")
	assert.NoError(t, os.MkdirAll(filepath.Join(busyboxDir, "bin"), 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(busyboxDir, "bin", "busybox"), busyboxBin, 0o755))

	reg.PushDirs(t, img.oci, busyboxDir, corpusDir, uniqueDir)
	env.Run(t, env.Nydusify(t), "convert", "--source", img.oci, "--target", img.nydus,
		"--builder", env.Nydus(t), "--source-plain-http", "--target-plain-http")

	return img
}

func (i testImage) withHost(host string) testImage {
	_, ociRest, _ := strings.Cut(i.oci, "/")
	_, nydusRest, _ := strings.Cut(i.nydus, "/")
	i.oci = host + "/" + ociRest
	i.nydus = host + "/" + nydusRest
	return i
}

func (i testImage) assertFiles(t *testing.T, c *testContainer) {
	t.Helper()
	out, err := c.exec(append([]string{busyboxPath, "sha256sum"}, slices.Collect(maps.Keys(i.files))...)...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	got := map[string]string{}
	for line := range strings.Lines(strings.TrimSpace(out)) {
		sum, path, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !assert.True(t, ok) {
			t.FailNow()
		}

		got[path] = sum
	}

	assert.Equal(t, i.files, got)
}

func runcBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("NYDUS_E2E_RUNC"); bin != "" {
		return bin
	}

	return env.LookPath(t, "runc")
}
