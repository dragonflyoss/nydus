package snapshotter

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const (
	installerRootDir              = "/opt/nydus-installer"
	installerTokenDir             = installerRootDir + "/var/run/secrets/kubernetes.io/serviceaccount"
	installerSectionConfig        = "\ninstaller:\n  sync_interval: 1s\n"
	nodeLabelSectionConfig        = "  node_label:\n    enable: true\n"
	nydusSnapshotterBinaryPath    = "/usr/local/bin/nydus-snapshotter"
	nydusBinaryPath               = "/usr/local/bin/nydus"
	hostSystemdUnitDir            = "/etc/systemd/system"
	nydusCurrentLinkPath          = "/opt/nydus-snapshotter/bin/current/nydus"
	nydusBinaryVersionsDir        = "/opt/nydus-snapshotter/versions"
	hostSnapshotterConfigPath     = "/etc/nydus-snapshotter/config.yaml"
	hostKubernetesDir             = "/run/nydus-snapshotter/kubernetes"
	restartRequiredFilePath       = "/run/nydus-snapshotter/restart-required"
	nydusSnapshotterServiceUnit   = "nydus-snapshotter-v3.service"
	nydusSnapshotterV2BinaryPath  = "/usr/local/bin/containerd-nydus-grpc"
	nydusSnapshotterV2ConfigPath  = "/etc/nydus/config.toml"
	nydusSnapshotterV2ServiceUnit = "nydus-snapshotter.service"
	nydusdBinaryPath              = "/usr/local/bin/nydusd"
	installerMetricsURL           = "http://127.0.0.1:4010/metrics"
	nodeReadyLabel                = "d7y.io/nydus-snapshotter"
	containerdConfigPath          = "/etc/containerd/config.toml"
	proxyPluginSnippet            = "\n[proxy_plugins.nydus]\n  type = \"snapshot\"\n  address = \"/run/nydus-snapshotter/nydus-snapshotter.sock\"\n"
	installedLogLine              = "installed, keeping the config and the credentials in sync"
	bootTimeout                   = time.Minute
	installTimeout                = time.Minute
	syncTimeout                   = 30 * time.Second
)

type installNode struct {
	dockerBin      string
	containerName  string
	workDir        string
	installerCfg   string
	config         string
	installerCount int
}

func newInstallNode(t *testing.T) *installNode {
	t.Helper()
	if os.Getenv("NYDUS_E2E_CGROUP_MANAGER") == "cgroupfs" {
		t.Skip("installer tests require systemd")
	}

	nodeImage := os.Getenv("NYDUS_E2E_NODE_IMAGE")
	if nodeImage == "" {
		env.Skipf(t, "NYDUS_E2E_NODE_IMAGE is not set")
	}

	n := &installNode{
		dockerBin:     env.LookPath(t, "docker"),
		containerName: fmt.Sprintf("nydus-e2e-install-%08x", rand.Uint32()),
		workDir:       t.TempDir(),
		installerCfg:  installerSectionConfig,
	}
	env.Run(t, n.dockerBin, "run", "--detach", "--name", n.containerName, "--privileged",
		"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
		"--tmpfs", "/tmp", "--tmpfs", "/run", "--volume", "/var", "--volume", "/lib/modules:/lib/modules:ro",
		"--cgroupns=private", "--tty", nodeImage)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command(n.dockerBin, "exec", n.containerName, "journalctl", "--no-pager", "--output", "short-precise",
				"--unit", nydusSnapshotterServiceUnit, "--unit", "nydus-installer-*").CombinedOutput()
			t.Logf("journal of %s:\n%s", n.containerName, out)
		}

		_ = exec.Command(n.dockerBin, "rm", "--force", "--volumes", n.containerName).Run()
	})

	if !assert.Eventually(t, func() bool {
		state, _ := n.execOutput("systemctl", "is-system-running")
		return state == "running" || state == "degraded"
	}, bootTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	snapshotterBin, err := os.ReadFile(env.Snapshotter(t))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	n.exec(t, "mkdir", "-p",
		installerRootDir+filepath.Dir(nydusSnapshotterBinaryPath),
		installerRootDir+hostSystemdUnitDir,
		installerRootDir+filepath.Dir(hostSnapshotterConfigPath),
		installerTokenDir,
		installerRootDir+"/host",
		installerRootDir+"/usr/bin",
		installerRootDir+"/usr/lib",
		installerRootDir+"/usr/lib64",
	)
	for _, dir := range []string{"bin", "lib", "lib64"} {
		n.exec(t, "ln", "-s", "usr/"+dir, installerRootDir+"/"+dir)
	}

	repoRoot, err := env.RepoRoot()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	unitData, err := os.ReadFile(filepath.Join(repoRoot, "nydus-snapshotter", "deploy", "systemd", nydusSnapshotterServiceUnit))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	configData, err := os.ReadFile(filepath.Join(repoRoot, "nydus-snapshotter", "deploy", "nydus-snapshotter", "config.yaml"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	n.writeFile(t, installerRootDir+nydusSnapshotterBinaryPath, string(snapshotterBin), 0o755)
	n.writeFile(t, installerRootDir+nydusBinaryPath, "#!/bin/sh\necho 'nydus 3.0.0-e2e (1a2b3c4d5, 2026-01-02)'\n", 0o755)
	n.writeFile(t, installerRootDir+hostSystemdUnitDir+"/"+nydusSnapshotterServiceUnit, string(unitData), 0o644)

	baseConfig, _, found := strings.Cut(string(configData), "\ninstaller:\n")
	if !assert.True(t, found) {
		t.FailNow()
	}

	n.config = baseConfig + "\n" + n.installerCfg
	n.writeFile(t, installerRootDir+hostSnapshotterConfigPath, n.config, 0o644)

	return n
}

func (n *installNode) exec(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(env.Run(t, n.dockerBin, append([]string{"exec", n.containerName}, args...)...))
}

func (n *installNode) execOutput(args ...string) (string, error) {
	out, err := exec.Command(n.dockerBin, append([]string{"exec", n.containerName}, args...)...).Output()
	return strings.TrimSpace(string(out)), err
}

func (n *installNode) writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	localPath := filepath.Join(n.workDir, filepath.Base(path))
	if !assert.NoError(t, os.WriteFile(localPath, []byte(data), mode)) || !assert.NoError(t, os.Chmod(localPath, mode)) {
		t.FailNow()
	}

	env.Run(t, n.dockerBin, "cp", localPath, n.containerName+":"+path)
}

func (n *installNode) startInstaller(t *testing.T, envVars ...string) string {
	t.Helper()
	n.installerCount++
	unit := fmt.Sprintf("nydus-installer-%d.service", n.installerCount)
	args := []string{
		"systemd-run", "--unit", unit, "--collect",
		"--property", "RootDirectory=" + installerRootDir,
		"--property", "MountAPIVFS=yes",
		"--property", "BindPaths=/:/host /run/systemd -/run/dbus",
		"--property", "BindReadOnlyPaths=/usr/bin /usr/lib -/usr/lib64",
	}
	for _, kv := range envVars {
		args = append(args, "--setenv", kv)
	}

	n.exec(t, append(args, nydusSnapshotterBinaryPath, "install")...)
	return unit
}

func (n *installNode) install(t *testing.T, envVars ...string) string {
	t.Helper()
	unit := n.startInstaller(t, envVars...)
	if !assert.Eventually(t, func() bool {
		out, _ := n.execOutput("journalctl", "--no-pager", "--output", "cat", "--unit", unit)
		return strings.Contains(out, installedLogLine)
	}, installTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	return unit
}

func (n *installNode) unitProperty(t *testing.T, unit, prop string) string {
	t.Helper()
	return n.exec(t, "systemctl", "show", unit, "--property="+prop, "--value")
}

func (n *installNode) assertServing(t *testing.T) {
	t.Helper()
	assert.Equal(t, "active", n.unitProperty(t, nydusSnapshotterServiceUnit, "ActiveState"))
	assert.Equal(t, "enabled", n.unitProperty(t, nydusSnapshotterServiceUnit, "UnitFileState"))
	assert.Contains(t, n.exec(t, "curl", "--fail", "--silent", installerMetricsURL), "nydus_snapshotter_running_daemons")
}

func TestInstall(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	installerUnit := node.install(t)

	node.assertServing(t)
	assert.Equal(t,
		strings.Fields(node.exec(t, "sha256sum", installerRootDir+nydusSnapshotterBinaryPath))[0],
		strings.Fields(node.exec(t, "sha256sum", nydusSnapshotterBinaryPath))[0],
	)
	assert.Equal(t, node.config, node.exec(t, "cat", hostSnapshotterConfigPath)+"\n")
	assert.Equal(t, nydusBinaryVersionsDir+"/3.0.0-e2e/nydus", node.exec(t, "readlink", nydusCurrentLinkPath))
	assert.Contains(t, node.exec(t, nydusCurrentLinkPath, "--version"), "3.0.0-e2e")
	assert.Equal(t, "700", node.exec(t, "stat", "--format", "%a", filepath.Dir(restartRequiredFilePath)))

	invocationID := node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID")
	node.exec(t, "systemctl", "stop", installerUnit)
	node.exec(t, "systemctl", "stop", node.install(t))
	assert.Equal(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))

	env.Run(t, node.dockerBin, "restart", node.containerName)
	if !assert.Eventually(t, func() bool {
		state, _ := node.execOutput("systemctl", "is-system-running")
		return state == "running" || state == "degraded"
	}, bootTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	if !assert.Eventually(t, func() bool {
		state, _ := node.execOutput("systemctl", "is-active", nydusSnapshotterServiceUnit)
		return state == "active"
	}, bootTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	node.assertServing(t)
	assert.NotEqual(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))
}

func TestInstallUpgrade(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	installerUnit := node.install(t)
	invocationID := node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID")

	node.config = strings.Replace(strings.TrimSuffix(node.config, node.installerCfg), "rate_limit: 1\n", "rate_limit: 2\n", 1) + node.installerCfg
	node.writeFile(t, installerRootDir+hostSnapshotterConfigPath, node.config, 0o644)
	assert.Eventually(t, func() bool {
		synced, _ := node.execOutput("cat", hostSnapshotterConfigPath)
		return synced+"\n" == node.config
	}, syncTimeout, 200*time.Millisecond)

	_, err := node.execOutput("test", "-e", restartRequiredFilePath)
	assert.Error(t, err)
	assert.Equal(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))

	syncedConfig := node.config
	node.config = "log:\n  level: debug\n" + node.installerCfg
	node.writeFile(t, installerRootDir+hostSnapshotterConfigPath, node.config, 0o644)
	assert.Never(t, func() bool {
		installedCfg, _ := node.execOutput("cat", hostSnapshotterConfigPath)
		return installedCfg+"\n" != syncedConfig
	}, 3*time.Second, 200*time.Millisecond)
	assert.Equal(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))

	node.exec(t, "systemctl", "stop", installerUnit)
	installerUnit = node.install(t)
	assert.Equal(t, node.config, node.exec(t, "cat", hostSnapshotterConfigPath)+"\n")
	assert.NotEqual(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))

	_, err = node.execOutput("test", "-e", restartRequiredFilePath)
	assert.Error(t, err)
	node.assertServing(t)

	node.exec(t, "systemctl", "stop", installerUnit)
	invocationID = node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID")
	node.writeFile(t, installerRootDir+nydusBinaryPath, "#!/bin/sh\necho 'nydus 3.0.1-e2e (1a2b3c4d5, 2026-01-02)'\n", 0o755)
	installerUnit = node.install(t)
	assert.Equal(t, nydusBinaryVersionsDir+"/3.0.1-e2e/nydus", node.exec(t, "readlink", nydusCurrentLinkPath))
	assert.Contains(t, node.exec(t, nydusBinaryVersionsDir+"/3.0.0-e2e/nydus", "--version"), "3.0.0-e2e")
	assert.Equal(t, invocationID, node.unitProperty(t, nydusSnapshotterServiceUnit, "InvocationID"))

	node.exec(t, "systemctl", "stop", installerUnit)
	node.exec(t, "systemctl", "stop", nydusSnapshotterServiceUnit)
	node.install(t)
	node.assertServing(t)
}

func TestInstallKubeSecret(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	node.config = "keychain:\n  kube_secret:\n    enable: true\n" + node.installerCfg
	node.writeFile(t, installerRootDir+hostSnapshotterConfigPath, node.config, 0o644)
	node.writeFile(t, installerTokenDir+"/token", "issued", 0o600)
	node.writeFile(t, installerTokenDir+"/ca.crt", "ca", 0o644)
	installerUnit := node.install(t, "KUBERNETES_SERVICE_HOST=10.96.0.1", "KUBERNETES_SERVICE_PORT=443")

	assert.Equal(t, "700", node.exec(t, "stat", "--format", "%a", hostKubernetesDir))
	assert.Equal(t, "600 644 600", strings.Join(strings.Fields(node.exec(t, "stat", "--format", "%a",
		hostKubernetesDir+"/token", hostKubernetesDir+"/ca.crt", hostKubernetesDir+"/kubeconfig")), " "))
	assert.Equal(t, "issued", node.exec(t, "cat", hostKubernetesDir+"/token"))

	kubeconfig := node.exec(t, "cat", hostKubernetesDir+"/kubeconfig")
	assert.Contains(t, kubeconfig, "server: https://10.96.0.1:443")
	assert.Contains(t, kubeconfig, "tokenFile: "+hostKubernetesDir+"/token")
	assert.Equal(t, "active", node.unitProperty(t, nydusSnapshotterServiceUnit, "ActiveState"))

	node.writeFile(t, installerTokenDir+"/token", "rotated", 0o600)
	assert.Eventually(t, func() bool {
		token, _ := node.execOutput("cat", hostKubernetesDir+"/token")
		return token == "rotated"
	}, syncTimeout, 200*time.Millisecond)

	node.exec(t, "systemctl", "stop", installerUnit)
	installedConfig := node.exec(t, "cat", hostSnapshotterConfigPath)
	node.config = "log:\n  level: loud\n" + node.installerCfg
	node.writeFile(t, installerRootDir+hostSnapshotterConfigPath, node.config, 0o644)
	node.writeFile(t, installerTokenDir+"/token", "issued after a broken config", 0o600)
	installerUnit = node.startInstaller(t, "KUBERNETES_SERVICE_HOST=10.96.0.1", "KUBERNETES_SERVICE_PORT=443")
	assert.Eventually(t, func() bool {
		out, _ := node.execOutput("journalctl", "--no-pager", "--output", "cat", "--unit", installerUnit)
		return strings.Contains(out, "nydus-snapshotter failed")
	}, installTimeout, 200*time.Millisecond)

	journal, _ := node.execOutput("journalctl", "--no-pager", "--output", "cat", "--unit", installerUnit)
	assert.Contains(t, journal, "invalid log.level")
	assert.Equal(t, "rotated", node.exec(t, "cat", hostKubernetesDir+"/token"))
	assert.Equal(t, installedConfig, node.exec(t, "cat", hostSnapshotterConfigPath))
	assert.Equal(t, "active", node.unitProperty(t, nydusSnapshotterServiceUnit, "ActiveState"))
}

func TestInstallNodeLabel(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	cluster := newKubeCluster(t)
	k8sNodeName := cluster.kubectl(t, "get", "nodes", "--output", "jsonpath={.items[0].metadata.name}")
	if err := exec.Command(node.dockerBin, "inspect", "--type", "container", k8sNodeName).Run(); err != nil {
		env.Skipf(t, "node %s is not a container the install node can join the network of", k8sNodeName)
	}

	networkName := strings.TrimSpace(env.Run(t, node.dockerBin, "inspect", "--format", "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}", k8sNodeName))
	apiHost := strings.TrimSpace(env.Run(t, node.dockerBin, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", k8sNodeName))
	env.Run(t, node.dockerBin, "network", "connect", networkName, node.containerName)

	roleName := cluster.namespace + "-nodes"
	t.Cleanup(func() {
		for _, args := range [][]string{
			{"delete", "clusterrolebinding", roleName, "--ignore-not-found", "--wait=false"},
			{"delete", "clusterrole", roleName, "--ignore-not-found", "--wait=false"},
			{"label", "node", k8sNodeName, nodeReadyLabel + "-"},
		} {
			_ = exec.Command("kubectl", append([]string{"--kubeconfig", cluster.adminKubeconfig}, args...)...).Run()
		}
	})
	cluster.kubectl(t, "create", "clusterrole", roleName, "--verb=get,list,patch", "--resource=nodes")
	cluster.kubectl(t, "create", "clusterrolebinding", roleName, "--clusterrole="+roleName, "--serviceaccount="+cluster.namespace+":nydus-snapshotter")
	token := strings.TrimSpace(cluster.kubectl(t, "--namespace", cluster.namespace, "create", "token", "nydus-snapshotter", "--duration=1h"))
	caCert, err := base64.StdEncoding.DecodeString(cluster.kubectl(t, "config", "view", "--raw", "--minify", "--output", "jsonpath={.clusters[0].cluster.certificate-authority-data}"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	node.writeFile(t, installerTokenDir+"/token", token, 0o600)
	node.writeFile(t, installerTokenDir+"/ca.crt", string(caCert), 0o644)
	node.installerCfg += nodeLabelSectionConfig
	node.config += nodeLabelSectionConfig
	node.writeFile(t, installerRootDir+hostSnapshotterConfigPath, node.config, 0o644)

	isLabeled := func() bool {
		value, err := exec.Command("kubectl", "--kubeconfig", cluster.adminKubeconfig, "get", "node", k8sNodeName,
			"--output", `jsonpath={.metadata.labels.d7y\.io/nydus-snapshotter}`).Output()
		return err == nil && string(value) == "true"
	}
	isUnlabeled := func() bool { return !isLabeled() }
	applyContainerdConfig := func(cfg string) {
		node.writeFile(t, containerdConfigPath, cfg, 0o644)
		node.exec(t, "systemctl", "restart", "containerd")
	}

	installerUnit := node.install(t, "NODE_NAME="+k8sNodeName, "KUBERNETES_SERVICE_HOST="+apiHost, "KUBERNETES_SERVICE_PORT=6443")
	node.assertServing(t)
	assert.Never(t, isLabeled, 3*time.Second, 200*time.Millisecond)

	origContainerdCfg := node.exec(t, "cat", containerdConfigPath)
	applyContainerdConfig(origContainerdCfg + "\n" + proxyPluginSnippet)
	assert.Eventually(t, isLabeled, syncTimeout, 200*time.Millisecond)

	cluster.kubectl(t, "label", "node", k8sNodeName, nodeReadyLabel+"-")
	assert.Eventually(t, isLabeled, syncTimeout, 200*time.Millisecond)

	applyContainerdConfig(origContainerdCfg + "\n")
	assert.Eventually(t, isUnlabeled, syncTimeout, 200*time.Millisecond)

	applyContainerdConfig(origContainerdCfg + "\n" + proxyPluginSnippet)
	assert.Eventually(t, isLabeled, syncTimeout, 200*time.Millisecond)

	node.exec(t, "systemctl", "stop", installerUnit)
	assert.Never(t, isUnlabeled, 3*time.Second, 200*time.Millisecond)
	assert.Equal(t, "active", node.unitProperty(t, nydusSnapshotterServiceUnit, "ActiveState"))

	node.exec(t, "env", "KUBERNETES_SERVICE_HOST="+apiHost, "KUBERNETES_SERVICE_PORT=6443",
		"chroot", installerRootDir, nydusSnapshotterBinaryPath, "uninstall")
	assert.False(t, isLabeled())
}

func TestInstallNydusImage(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	env.Run(t, node.dockerBin, "cp", env.StaticNydus(t), node.containerName+":"+installerRootDir+nydusBinaryPath)
	node.install(t)
	node.assertServing(t)

	node.writeFile(t, containerdConfigPath, node.exec(t, "cat", containerdConfigPath)+"\n"+proxyPluginSnippet, 0o644)
	node.exec(t, "systemctl", "restart", "containerd")

	reg := registry.Start(t)
	img := buildTestImage(t, reg, "snapshotter/install-nydus")
	pid := strings.TrimSpace(env.Run(t, node.dockerBin, "inspect", "--format", "{{.State.Pid}}", node.containerName))

	var (
		listener net.Listener
		err      error
		wg       sync.WaitGroup
	)
	wg.Go(func() {
		runtime.LockOSThread()
		var nsFile *os.File
		if nsFile, err = os.Open("/proc/" + pid + "/ns/net"); err != nil {
			return
		}
		defer func() { _ = nsFile.Close() }()

		if err = unix.Setns(int(nsFile.Fd()), unix.CLONE_NEWNET); err != nil {
			return
		}

		listener, err = net.Listen("tcp", reg.Host)
	})
	wg.Wait()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	reg.Serve(t, listener)

	client, err := containerd.New("/proc/"+pid+"/root/run/containerd/containerd.sock", containerd.WithDefaultNamespace("default"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	t.Cleanup(func() { _ = client.Close() })

	(&testNode{ctx: namespaces.WithNamespace(context.Background(), "default"), client: client}).pullImage(t, img.nydus)

	paths := slices.Sorted(maps.Keys(img.files))
	var expectedSums strings.Builder
	for _, path := range paths {
		fmt.Fprintf(&expectedSums, "%s  %s\n", img.files[path], path)
	}

	assert.Equal(t, strings.TrimSpace(expectedSums.String()), node.exec(t, append([]string{"ctr", "run", "--rm", "--snapshotter", snapshotterPlugin,
		img.nydus, "install-nydus", busyboxPath, "sha256sum"}, paths...)...))
}

func TestInstallKeepsV2(t *testing.T) {
	t.Parallel()
	node := newInstallNode(t)
	node.exec(t, "mkdir", "-p", filepath.Dir(nydusSnapshotterV2ConfigPath))
	node.writeFile(t, nydusSnapshotterV2BinaryPath, "#!/bin/sh\nexec sleep infinity\n", 0o755)
	node.writeFile(t, nydusdBinaryPath, "#!/bin/sh\necho 'nydusd 2.3.0'\n", 0o755)
	node.writeFile(t, nydusSnapshotterV2ConfigPath, "version = 1\nroot = \"/var/lib/containerd-nydus\"\n", 0o644)
	node.writeFile(t, hostSystemdUnitDir+"/"+nydusSnapshotterV2ServiceUnit,
		"[Service]\nExecStart="+nydusSnapshotterV2BinaryPath+" --config "+nydusSnapshotterV2ConfigPath+"\n\n[Install]\nWantedBy=multi-user.target\n", 0o644)
	node.exec(t, "systemctl", "daemon-reload")
	node.exec(t, "systemctl", "enable", "--now", nydusSnapshotterV2ServiceUnit)

	v2Files := []string{
		nydusSnapshotterV2BinaryPath,
		nydusdBinaryPath,
		nydusSnapshotterV2ConfigPath,
		hostSystemdUnitDir + "/" + nydusSnapshotterV2ServiceUnit,
		containerdConfigPath,
	}
	sumsBefore := node.exec(t, append([]string{"sha256sum"}, v2Files...)...)
	v2InvocationID := node.unitProperty(t, nydusSnapshotterV2ServiceUnit, "InvocationID")

	node.install(t)
	node.assertServing(t)

	assert.Equal(t, sumsBefore, node.exec(t, append([]string{"sha256sum"}, v2Files...)...))
	assert.Equal(t, v2InvocationID, node.unitProperty(t, nydusSnapshotterV2ServiceUnit, "InvocationID"))
	assert.Equal(t, "active", node.unitProperty(t, nydusSnapshotterV2ServiceUnit, "ActiveState"))
	assert.Equal(t, "enabled", node.unitProperty(t, nydusSnapshotterV2ServiceUnit, "UnitFileState"))
}
