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
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func TestKubeSecretRotation(t *testing.T) {
	t.Parallel()
	c := newCluster(t)
	origin := registry.Start(t)
	auth := startBasicAuth(t, origin, "nydus", "first")
	img := newImage(t, origin, "snapshotter/kube-secret").on(auth.host)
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
`, c.namespace, c.namespace, auth.host, base64.StdEncoding.EncodeToString([]byte("nydus:"+password)))
		cmd := env.Command(t, "kubectl", "--kubeconfig", c.admin, "apply", "--filename", "-")
		cmd.Stdin = strings.NewReader(manifest)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("kubectl apply: %v\n%s", err, out)
		}
	}

	applySecret("first")
	n := newNode(t, func(n *node) { n.kubeconfig, n.selector = c.kubeconfig, c.selector })
	n.user, n.password = "nydus", "first"
	if !assert.Eventually(t, func() bool {
		resp, err := grpc_health_v1.NewHealthClient(n.snapshotterConn).Check(n.ctx, &grpc_health_v1.HealthCheckRequest{})
		return err == nil && resp.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING
	}, startTimeout, 100*time.Millisecond) {
		t.FailNow()
	}

	pulled := n.pull(t, img.nydus, containerd.WithPullSnapshotter(plugin, snapshots.WithLabels(map[string]string{labelPrefetch: "none"})))
	started := n.start(t, pulled)
	assertFiles(t, started, image{files: map[string]string{"/id": img.files["/id"]}})
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("nydus:first")), n.renderedConfig(t, pulled).Backend.Config.Auth)

	gets := origin.Faults.BlobGets()
	auth.credential.Store("nydus:second")
	applySecret("second")
	if !assert.Eventually(t, func() bool {
		metrics := n.metrics(t)
		return strings.Contains(metrics, "nydus_snapshotter_daemon_credential_sync_total 1") &&
			strings.Contains(metrics, "nydus_snapshotter_daemon_credential_sync_failure_total 0")
	}, startTimeout, 200*time.Millisecond) {
		t.FailNow()
	}

	assertFiles(t, started, img)
	assert.Greater(t, origin.Faults.BlobGets(), gets)
}

type cluster struct {
	admin, kubeconfig   string
	namespace, selector string
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	admin := os.Getenv("NYDUS_E2E_KUBECONFIG")
	if admin == "" {
		env.Skipf(t, "NYDUS_E2E_KUBECONFIG is not set")
	}

	env.LookPath(t, "kubectl")
	id := fmt.Sprintf("nydus-e2e-%08x", rand.Uint32())
	c := &cluster{admin: admin, kubeconfig: filepath.Join(t.TempDir(), "kubeconfig"), namespace: id, selector: "nydus-e2e=" + id}
	t.Cleanup(func() {
		for _, resource := range []string{"namespace", "clusterrolebinding", "clusterrole"} {
			_ = exec.Command("kubectl", "--kubeconfig", admin, "delete", resource, id, "--ignore-not-found", "--wait=false").Run()
		}
	})

	account := "nydus-snapshotter"
	c.kubectl(t, "create", "namespace", id)
	c.kubectl(t, "--namespace", id, "create", "serviceaccount", account)
	c.kubectl(t, "create", "clusterrole", id, "--verb=list,watch", "--resource=secrets")
	c.kubectl(t, "create", "clusterrolebinding", id, "--clusterrole="+id, "--serviceaccount="+id+":"+account)
	token := strings.TrimSpace(c.kubectl(t, "--namespace", id, "create", "token", account, "--duration=1h"))
	server := c.kubectl(t, "config", "view", "--raw", "--minify", "--output", "jsonpath={.clusters[0].cluster.server}")
	ca := c.kubectl(t, "config", "view", "--raw", "--minify", "--output", "jsonpath={.clusters[0].cluster.certificate-authority-data}")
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
`, server, ca, account, token, account)
	if !assert.NoError(t, os.WriteFile(c.kubeconfig, []byte(kubeconfig), 0o600)) {
		t.FailNow()
	}

	return c
}

func (c *cluster) kubectl(t *testing.T, args ...string) string {
	t.Helper()
	return env.Run(t, "kubectl", append([]string{"--kubeconfig", c.admin}, args...)...)
}
