package snapshotter

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

type kubeCluster struct {
	adminKubeconfig string
	kubeconfigPath  string
	namespace       string
	labelSelector   string
}

func newKubeCluster(t *testing.T) *kubeCluster {
	t.Helper()
	adminKubeconfig := os.Getenv("NYDUS_E2E_KUBECONFIG")
	if adminKubeconfig == "" {
		env.Skipf(t, "NYDUS_E2E_KUBECONFIG is not set")
	}

	env.LookPath(t, "kubectl")
	id := fmt.Sprintf("nydus-e2e-%08x", rand.Uint32())
	c := &kubeCluster{
		adminKubeconfig: adminKubeconfig,
		kubeconfigPath:  filepath.Join(t.TempDir(), "kubeconfig"),
		namespace:       id,
		labelSelector:   "nydus-e2e=" + id,
	}
	t.Cleanup(func() {
		for _, resource := range []string{"namespace", "clusterrolebinding", "clusterrole"} {
			_ = exec.Command("kubectl", "--kubeconfig", adminKubeconfig, "delete", resource, id, "--ignore-not-found", "--wait=false").Run()
		}
	})

	serviceAccount := "nydus-snapshotter"
	c.kubectl(t, "create", "namespace", id)
	c.kubectl(t, "--namespace", id, "create", "serviceaccount", serviceAccount)
	c.kubectl(t, "create", "clusterrole", id, "--verb=list,watch", "--resource=secrets")
	c.kubectl(t, "create", "clusterrolebinding", id, "--clusterrole="+id, "--serviceaccount="+id+":"+serviceAccount)

	token := strings.TrimSpace(c.kubectl(t, "--namespace", id, "create", "token", serviceAccount, "--duration=1h"))
	server := c.kubectl(t, "config", "view", "--raw", "--minify", "--output", "jsonpath={.clusters[0].cluster.server}")
	caData := c.kubectl(t, "config", "view", "--raw", "--minify", "--output", "jsonpath={.clusters[0].cluster.certificate-authority-data}")
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: e2e
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: %s
  user:
    token: %s
contexts:
- name: e2e
  context:
    cluster: e2e
    user: %s
current-context: e2e
`, server, caData, serviceAccount, token, serviceAccount)
	if !assert.NoError(t, os.WriteFile(c.kubeconfigPath, []byte(kubeconfig), 0o600)) {
		t.FailNow()
	}

	return c
}

func (c *kubeCluster) kubectl(t *testing.T, args ...string) string {
	t.Helper()
	return env.Run(t, "kubectl", append([]string{"--kubeconfig", c.adminKubeconfig}, args...)...)
}

func TestKubeSecretRotation(t *testing.T) {
	t.Parallel()
	cluster := newKubeCluster(t)
	origin := registry.Start(t)
	authReg := registry.StartBasicAuth(t, origin.URL, "nydus", "first")
	img := buildTestImage(t, origin, "snapshotter/kube-secret").withHost(authReg.Host)

	applySecret := func(password string) {
		manifest := fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: registry
  namespace: %s
  labels:
    nydus-e2e: %s
type: kubernetes.io/dockerconfigjson
stringData:
  .dockerconfigjson: '{"auths":{%q:{"auth":%q}}}'
`, cluster.namespace, cluster.namespace, authReg.Host, base64.StdEncoding.EncodeToString([]byte("nydus:"+password)))
		cmd := env.Command(t, "kubectl", "--kubeconfig", cluster.adminKubeconfig, "apply", "--filename", "-")
		cmd.Stdin = strings.NewReader(manifest)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("kubectl apply: %v\n%s", err, out)
		}
	}

	applySecret("first")
	node := newTestNode(t, func(n *testNode) {
		n.kubeconfigPath = cluster.kubeconfigPath
		n.secretLabelSelector = cluster.labelSelector
	})
	node.username, node.password = "nydus", "first"

	if !assert.Eventually(t, func() bool {
		resp, err := grpc_health_v1.NewHealthClient(node.snapshotterConn).Check(node.ctx, &grpc_health_v1.HealthCheckRequest{})
		return err == nil && resp.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING
	}, startTimeout, 100*time.Millisecond) {
		t.FailNow()
	}

	pulled := node.pullImage(t, img.nydus, containerd.WithPullSnapshotter(snapshotterPlugin, snapshots.WithLabels(map[string]string{labelPrefetch: "none"})))
	ctr := node.startContainer(t, pulled)
	testImage{files: map[string]string{"/id": img.files["/id"]}}.assertFiles(t, ctr)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("nydus:first")), node.loadDaemonConfig(t, pulled).Backend.Config.Auth)

	getsBefore := origin.Faults.BlobGets()
	authReg.SetCredentials("nydus", "second")
	applySecret("second")

	if !assert.Eventually(t, func() bool {
		metrics := node.getMetrics(t, "/metrics")
		return strings.Contains(metrics, "nydus_snapshotter_daemon_credential_sync_total 1") &&
			strings.Contains(metrics, "nydus_snapshotter_daemon_credential_sync_failure_total 0")
	}, startTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	img.assertFiles(t, ctr)
	assert.Greater(t, origin.Faults.BlobGets(), getsBefore)
}
