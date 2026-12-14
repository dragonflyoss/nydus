package snapshotter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/leases"
	ctrmount "github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	dockerconfig "github.com/containerd/containerd/v2/core/remotes/docker/config"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/snapshotters"
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/opencontainers/image-spec/identity"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"
)

const (
	plugin         = "nydus"
	labelNydusBlob = "containerd.io/snapshot/nydus-blob"
	labelPrefetch  = "containerd.io/snapshot/nydus-prefetch"
	unitDir        = "/run/systemd/system"
	startTimeout   = 30 * time.Second
	gcTimeout      = 30 * time.Second
	reloadTimeout  = 30 * time.Second
)

var containerdVersion = regexp.MustCompile(`\sv(\d+)\.\d+\.\d+`)

type node struct {
	client              *containerd.Client
	snapshotterConn     *grpc.ClientConn
	ctx                 context.Context
	namespace           string
	runcBin             string
	nydusSnapshotterBin string
	snapshotter         *mount.Daemon
	config              string
	dir                 string
	root                string
	runDir              string
	containerdDir       string
	snapshotterAddress  string
	containerdAddress   string
	certsDir            string
	cgroupManager       string
	cgroupParent        string
	dockerConfig        string
	metricsAddress      string
	user                string
	password            string
	pause               string
	kubeconfig          string
	selector            string
	memoryHigh          string
	gcInterval          string
	blobTTL             string
	watchdogTimeout     string
}

func newNode(t *testing.T, opts ...func(*node)) *node {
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
		if _, err := os.Stat(unitDir); err != nil {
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

	runcBin := os.Getenv("NYDUS_E2E_RUNC")
	if runcBin == "" {
		runcBin = env.LookPath(t, "runc")
	}

	id := fmt.Sprintf("%08x", rand.Uint32())
	cgroupParent := "system-nyduse2e" + id + ".slice"
	if cgroupManager == "cgroupfs" {
		cgroupParent = "/nyduse2e-" + id
	}

	n := &node{
		namespace:           "nydus-e2e-" + id,
		runcBin:             runcBin,
		nydusSnapshotterBin: env.Snapshotter(t),
		dir:                 t.TempDir(),
		runDir:              "/run/nydus-e2e-" + id,
		containerdDir:       "/run/nydus-e2e-containerd-" + id,
		cgroupManager:       cgroupManager,
		cgroupParent:        cgroupParent,
	}
	for _, opt := range opts {
		opt(n)
	}

	n.root = filepath.Join(n.dir, "snapshotter")
	n.snapshotterAddress = filepath.Join(n.runDir, "snapshotter.sock")
	n.containerdAddress = filepath.Join(n.containerdDir, "containerd.sock")
	n.certsDir = filepath.Join(n.dir, "certs.d")
	n.metricsAddress = freeAddress(t)
	n.config = filepath.Join(n.dir, "config.yaml")
	n.dockerConfig = filepath.Join(n.dir, "docker", "config.json")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if t.Failed() {
			n.logDaemonFiles(t)
			if n.cgroupManager == "systemd" {
				out, _ := exec.CommandContext(ctx, "journalctl", "--no-pager", "-o", "short-precise", "_SYSTEMD_SLICE="+n.cgroupParent).CombinedOutput()
				t.Logf("journal of %s:\n%s", n.cgroupParent, out)
			}
		}

		n.cleanupCgroups(ctx, t)

		for _, dir := range []string{n.runDir, n.containerdDir, n.dir} {
			assert.NoError(t, ctrmount.UnmountRecursive(dir, unix.MNT_DETACH))
		}

		assert.NoError(t, os.RemoveAll(n.runDir))
		assert.NoError(t, os.RemoveAll(n.containerdDir))
		_ = os.Remove(filepath.Join("/sys/fs/cgroup", n.namespace))
	})

	n.writeConfig(t)
	n.startSnapshotter(t, "snapshotter")
	n.startContainerd(t, containerdBin)

	conn, err := grpc.NewClient("unix://"+n.snapshotterAddress, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	client, err := containerd.New(n.containerdAddress, containerd.WithDefaultNamespace(n.namespace))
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

func (n *node) in(namespace string) *node {
	other := *n
	other.namespace = namespace
	other.ctx = namespaces.WithNamespace(context.Background(), namespace)
	return &other
}

func (n *node) writeConfig(t *testing.T) {
	t.Helper()
	nydus, err := filepath.Abs(env.Nydus(t))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	keychain := map[string]any{"docker_config": map[string]any{"path": n.dockerConfig}}
	if n.kubeconfig != "" {
		keychain["kube_secret"] = map[string]any{"enable": true, "kubeconfig": n.kubeconfig, "label_selector": n.selector}
	}

	cgroupCfg := map[string]any{"manager": n.cgroupManager, "parent": n.cgroupParent}
	if n.memoryHigh != "" {
		cgroupCfg["daemon"] = map[string]any{"memory_high": n.memoryHigh}
	}

	nydusdCfg := map[string]any{"binary": nydus}
	if n.watchdogTimeout != "" {
		nydusdCfg["watchdog_timeout"] = n.watchdogTimeout
	}

	cfgMap := map[string]any{
		"root_dir":    n.root,
		"runtime_dir": n.runDir,
		"grpc":        map[string]any{"addr": n.snapshotterAddress},
		"log":         map[string]any{"level": "debug"},
		"metrics":     map[string]any{"addr": n.metricsAddress},
		"registry":    map[string]any{"config_path": n.certsDir},
		"keychain":    keychain,
		"containerd":  map[string]any{"addr": n.containerdAddress},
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

		cfgMap["gc"] = gcCfg
	}

	config, err := yaml.Marshal(cfgMap)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, os.WriteFile(n.config, config, 0o600))
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	address := listener.Addr().String()
	assert.NoError(t, listener.Close())
	return address
}

func (n *node) metrics(t *testing.T) string {
	t.Helper()
	return n.scrapeMetrics(t, "/metrics")
}

func (n *node) daemonMetrics(t *testing.T) string {
	t.Helper()
	return n.scrapeMetrics(t, "/metrics/daemons")
}

func (n *node) scrapeMetrics(t *testing.T, path string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(n.ctx, http.MethodGet, "http://"+n.metricsAddress+path, nil)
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

func (n *node) withHosts(t *testing.T, host, hosts string) containerd.RemoteOpt {
	t.Helper()
	dir := filepath.Join(n.certsDir, host)
	assert.NoError(t, os.MkdirAll(dir, 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte(hosts), 0o644))

	return containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{
		Hosts: dockerconfig.ConfigureHosts(n.ctx, dockerconfig.HostOptions{HostDir: dockerconfig.HostDirFromRoot(n.certsDir)}),
	}))
}

func (n *node) startSnapshotter(t *testing.T, name string) {
	t.Helper()
	for attempt := range 2 {
		taken := "listen metrics " + n.metricsAddress
		n.snapshotter = mount.StartDaemon(t, n.dir, name, n.nydusSnapshotterBin, "--config", n.config)

		n.snapshotter.WaitFor(t, startTimeout, "snapshotter socket", func() bool {
			if attempt == 0 && strings.Contains(n.snapshotter.Log(), taken) {
				return true
			}

			conn, err := net.Dial("unix", n.snapshotterAddress)
			if err == nil {
				_ = conn.Close()
			}

			return err == nil
		})

		if attempt == 1 || !strings.Contains(n.snapshotter.Log(), taken) {
			return
		}

		n.metricsAddress = freeAddress(t)
		n.writeConfig(t)
	}
}

func (n *node) startContainerd(t *testing.T, bin string) {
	t.Helper()
	out := []byte(env.Run(t, bin, "--version"))
	match := containerdVersion.FindSubmatch(out)
	if !assert.NotNil(t, match) {
		t.FailNow()
	}

	version, snippet := 3, "config-v2.toml"
	if string(match[1]) == "1" {
		version, snippet = 2, "config-v1.6.toml"
	}

	t.Logf("%s", bytes.TrimSpace(out))
	if !assert.NoError(t, os.MkdirAll(n.containerdDir, 0o711)) {
		t.FailNow()
	}

	disabled := `"io.containerd.grpc.v1.cri", "io.containerd.nri.v1.nri"`
	if n.pause != "" {
		disabled = `"io.containerd.nri.v1.nri"`
	}

	config := fmt.Sprintf(`version = %d
root = %q
state = %q
disabled_plugins = [%s]

[grpc]
  address = %q

`, version, filepath.Join(n.dir, "containerd"), filepath.Join(n.containerdDir, "state"), disabled, n.containerdAddress)
	config += strings.NewReplacer(
		"/run/nydus-snapshotter/nydus-snapshotter.sock", n.snapshotterAddress,
		"/var/lib/nydus-snapshotter", n.root,
	).Replace(shipped(t, "containerd", snippet))
	if n.pause != "" {
		images, runtime, sandbox := `"io.containerd.cri.v1.images".pinned_images`, `"io.containerd.cri.v1.runtime"`, "sandbox"
		if version == 2 {
			images, runtime, sandbox = `"io.containerd.grpc.v1.cri"`, `"io.containerd.grpc.v1.cri"`, "sandbox_image"
		}

		config += fmt.Sprintf(`
[plugins.%s]
  %s = %q

[plugins.%s.containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
  [plugins.%s.containerd.runtimes.runc.options]
    BinaryName = %q
`, images, sandbox, n.pause, runtime, runtime, n.runcBin)
	}

	path := filepath.Join(n.dir, "containerd.toml")
	if !assert.NoError(t, os.WriteFile(path, []byte(config), 0o600)) {
		t.FailNow()
	}

	pathEnv := "PATH=" + filepath.Dir(bin) + ":" + os.Getenv("PATH")
	d := mount.StartDaemon(t, n.dir, "containerd", env.LookPath(t, "env"), pathEnv, bin, "--config", path)
	d.WaitFor(t, startTimeout, "containerd socket", func() bool {
		_, err := os.Stat(n.containerdAddress)
		return err == nil
	})
}

func (n *node) pull(t *testing.T, ref string, opts ...containerd.RemoteOpt) containerd.Image {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, 2*time.Minute)
	defer cancel()
	hosts := docker.ConfigureDefaultRegistries(
		docker.WithPlainHTTP(docker.MatchLocalhost),
		docker.WithAuthorizer(docker.NewDockerAuthorizer(docker.WithAuthCreds(func(string) (string, string, error) {
			return n.user, n.password, nil
		}))),
	)

	img, err := n.client.Pull(ctx, ref, append([]containerd.RemoteOpt{
		containerd.WithPullUnpack,
		containerd.WithPullSnapshotter(plugin),
		containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{Hosts: hosts})),
		containerd.WithImageHandlerWrapper(snapshotters.AppendInfoHandlerWrapper(ref)),
	}, opts...)...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return img
}

func (n *node) gc(t *testing.T) {
	t.Helper()
	l, err := n.client.LeasesService().Create(n.ctx, leases.WithRandomID())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, n.client.LeasesService().Delete(n.ctx, l, leases.SynchronousDelete))
}

func (n *node) chainID(t *testing.T, img containerd.Image) string {
	t.Helper()
	diffIDs, err := img.RootFS(n.ctx)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return identity.ChainID(diffIDs).Encoded()
}

func (n *node) daemonName(t *testing.T, img containerd.Image) string {
	t.Helper()
	return "nydusd-" + n.chainID(t, img)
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

func (n *node) renderedConfig(t *testing.T, img containerd.Image) daemonConfig {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(n.runDir, "nydusd", n.chainID(t, img), "config.yaml"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	var config daemonConfig
	assert.NoError(t, yaml.Unmarshal(data, &config))
	return config
}
