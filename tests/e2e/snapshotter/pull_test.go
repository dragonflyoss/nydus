package snapshotter

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	dockerconfig "github.com/containerd/containerd/v2/core/remotes/docker/config"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

func TestNydusImage(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	reg := registry.Start(t)
	img := buildTestImage(t, reg, "snapshotter/nydus-image")
	pulled := node.pullImage(t, img.nydus)

	manifest, err := images.Manifest(node.ctx, node.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	blobCount := 0
	for _, layer := range manifest.Layers {
		gets := reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
		})
		_, err := node.client.ContentStore().Info(node.ctx, layer.Digest)
		if layer.Annotations[registry.LayerAnnotationNydusBlob] == "true" {
			blobCount++
			assert.True(t, errdefs.IsNotFound(err))
			assert.Zero(t, gets)
			continue
		}

		assert.NoError(t, err)
		assert.Positive(t, gets)
	}

	assert.Equal(t, 3, blobCount)
	ctr := node.startContainer(t, pulled)
	img.assertFiles(t, ctr)

	chainID := node.imageChainID(t, pulled)
	daemonName := "nydusd-" + chainID
	node.assertDaemonRunning(t, daemonName)
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))

	body, err := mount.NewAPI(filepath.Join(node.runtimeDir, "nydusd", chainID+".sock")).Get("/api/v1/daemon")
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	var info struct {
		Version string `json:"version"`
		PID     int    `json:"pid"`
	}
	assert.NoError(t, json.Unmarshal(body, &info))
	assert.NotEmpty(t, info.Version)
	assert.Positive(t, info.PID)
}

func TestMixedImages(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/mixed")
	ociCtr := node.startContainer(t, node.pullImage(t, img.oci))
	nydusImage := node.pullImage(t, img.nydus)
	nydusCtr := node.startContainer(t, nydusImage)

	img.assertFiles(t, ociCtr)
	img.assertFiles(t, nydusCtr)
	daemonName := "nydusd-" + node.imageChainID(t, nydusImage)
	node.assertDaemonRunning(t, daemonName)
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))
}

func TestUnlabelledPull(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/unlabelled")
	pulled, err := node.client.Pull(node.ctx, img.nydus, containerd.WithPullUnpack, containerd.WithPullSnapshotter(snapshotterPlugin),
		containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{Hosts: docker.ConfigureDefaultRegistries(docker.WithPlainHTTP(docker.MatchLocalhost))})))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, err = node.runContainer(pulled)
	assert.ErrorContains(t, err, "cri.image-ref")
	tasks, err := node.client.TaskService().List(node.ctx, nil)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Empty(t, tasks.Tasks)
	assert.Empty(t, node.runningDaemons(t))
}

func TestPrefetchLabel(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/prefetch")
	pulled := node.pullImage(t, img.nydus, containerd.WithPullSnapshotter(snapshotterPlugin, snapshots.WithLabels(map[string]string{labelPrefetch: "all"})))
	ctr := node.startContainer(t, pulled)

	img.assertFiles(t, ctr)
	assert.Equal(t, "all", node.loadDaemonConfig(t, pulled).Prefetch.Scope)
}

func TestPrivateRegistry(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	origin := registry.Start(t)
	authReg := registry.StartBasicAuth(t, origin.URL, "nydus", "secret")
	img := buildTestImage(t, origin, "snapshotter/private").withHost(authReg.Host)
	node.username, node.password = "nydus", "secret"

	encodedAuth := base64.StdEncoding.EncodeToString([]byte("nydus:secret"))
	dockerConfig, err := json.Marshal(map[string]any{"auths": map[string]any{
		authReg.Host: map[string]string{"auth": encodedAuth},
	}})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, os.MkdirAll(filepath.Dir(node.dockerConfigPath), 0o700))
	assert.NoError(t, os.WriteFile(node.dockerConfigPath, dockerConfig, 0o600))

	pulled := node.pullImage(t, img.nydus)
	ctr := node.startContainer(t, pulled)

	img.assertFiles(t, ctr)
	assert.Positive(t, authReg.Challenges())
	cfg := node.loadDaemonConfig(t, pulled)
	assert.Equal(t, "http://"+authReg.Host, cfg.Backend.Config.Addr)
	assert.Equal(t, encodedAuth, cfg.Backend.Config.Auth)
}

func TestRegistryHosts(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	origin := registry.Start(t)
	host := "registry.nydus-e2e.test"
	img := buildTestImage(t, origin, "snapshotter/hosts").withHost(host)
	pulled := node.pullImage(t, img.nydus, node.hostsOpt(t, host, fmt.Sprintf("server = %q\n", origin.URL)))
	ctr := node.startContainer(t, pulled)

	img.assertFiles(t, ctr)
	assert.Equal(t, origin.URL, node.loadDaemonConfig(t, pulled).Backend.Config.Addr)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestRegistryHostsMultiCA(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	origin := registry.Start(t)
	unusedCA, _ := registry.NewTestCA(t)
	serverCA, serverCert := registry.NewTestCA(t)

	target, err := url.Parse(origin.URL)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	srv := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(target))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	host := "tls.nydus-e2e.test"
	hostDir := filepath.Join(node.certsDir, host)
	unusedCAPath := filepath.Join(hostDir, "unused.pem")
	serverCAPath := filepath.Join(hostDir, "server.pem")
	hostsOpt := node.hostsOpt(t, host, fmt.Sprintf("server = %q\nca = [%q, %q]\n", srv.URL, "unused.pem", "server.pem"))
	assert.NoError(t, os.Rename(unusedCA, unusedCAPath))
	assert.NoError(t, os.Rename(serverCA, serverCAPath))

	img := buildTestImage(t, origin, "snapshotter/multi-ca").withHost(host)
	pulled := node.pullImage(t, img.nydus, hostsOpt)
	ctr := node.startContainer(t, pulled)

	img.assertFiles(t, ctr)
	cfg := node.loadDaemonConfig(t, pulled)
	assert.Equal(t, srv.URL, cfg.Backend.Config.Addr)
	assert.Equal(t, []string{unusedCAPath, serverCAPath}, cfg.Backend.Config.HTTP.TLS.CACerts)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestOCILayerOverNydus(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	reg := registry.Start(t)
	img := buildTestImage(t, reg, "snapshotter/oci-over-nydus")

	upperDir := t.TempDir()
	overridePath := filepath.Join(upperDir, "id")
	addedPath := filepath.Join(upperDir, "overlay-added")
	if !assert.NoError(t, os.WriteFile(overridePath, []byte("overridden-by-oci\n"), 0o644)) {
		t.FailNow()
	}

	if !assert.NoError(t, os.WriteFile(addedPath, []byte("upper-oci-layer\n"), 0o644)) {
		t.FailNow()
	}

	layerTar := filepath.Join(t.TempDir(), "layer.tar")
	file, err := os.Create(layerTar)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, fstest.WriteTar(file, upperDir)) || !assert.NoError(t, file.Close()) {
		t.FailNow()
	}

	base, err := crane.Pull(img.nydus, crane.Insecure)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	layered, err := crane.Append(base, layerTar)
	layeredRef := reg.Ref("snapshotter/oci-over-nydus", "layered")
	if !assert.NoError(t, err) || !assert.NoError(t, crane.Push(layered, layeredRef, crane.Insecure)) {
		t.FailNow()
	}

	pulled := node.pullImage(t, layeredRef)
	ctr := node.startContainer(t, pulled)

	expected := maps.Clone(img.files)
	expected["/id"] = fstest.FileSHA256(t, overridePath)
	expected["/overlay-added"] = fstest.FileSHA256(t, addedPath)
	testImage{files: expected}.assertFiles(t, ctr)

	daemons := node.runningDaemons(t)
	assert.Len(t, daemons, 1)
	node.assertDaemonRunning(t, daemons[0])
}

func TestUserNamespace(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	img := buildTestImage(t, registry.Start(t), "snapshotter/user-namespace")
	pulled := node.pullImage(t, img.nydus)
	ctr := node.startContainer(t, pulled, specs.LinuxIDMapping{ContainerID: 0, HostID: 100000, Size: 100000})

	img.assertFiles(t, ctr)
	node.assertDaemonRunning(t, "nydusd-"+node.imageChainID(t, pulled))

	mapping, err := ctr.exec(busyboxPath, "cat", "/proc/self/uid_map")
	assert.NoError(t, err)
	assert.Equal(t, []string{"0", "100000", "100000"}, strings.Fields(mapping))

	owners, err := ctr.exec(busyboxPath, "stat", "-c", "%u:%g", "/", busyboxPath, "/id")
	assert.NoError(t, err)
	assert.Equal(t, []string{"0:0", "0:0", "0:0"}, strings.Fields(owners))

	_, err = ctr.exec(busyboxPath, "touch", "/written")
	assert.NoError(t, err)
}

func (n *testNode) hostsOpt(t *testing.T, host, hostsTOML string) containerd.RemoteOpt {
	t.Helper()
	dir := filepath.Join(n.certsDir, host)
	assert.NoError(t, os.MkdirAll(dir, 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte(hostsTOML), 0o644))

	return containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{
		Hosts: dockerconfig.ConfigureHosts(n.ctx, dockerconfig.HostOptions{HostDir: dockerconfig.HostDirFromRoot(n.certsDir)}),
	}))
}
