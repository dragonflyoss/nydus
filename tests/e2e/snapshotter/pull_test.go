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
	"sync/atomic"
	"testing"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/stretchr/testify/assert"
)

func TestNydusImage(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	reg := registry.Start(t)
	img := newImage(t, reg, "snapshotter/nydus-image")
	pulled := n.pull(t, img.nydus)

	manifest, err := images.Manifest(n.ctx, n.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	blobs := 0
	for _, layer := range manifest.Layers {
		gets := reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
		})
		_, err := n.client.ContentStore().Info(n.ctx, layer.Digest)
		if layer.Annotations[labelNydusBlob] == "true" {
			blobs++
			assert.True(t, errdefs.IsNotFound(err))
			assert.Zero(t, gets)
			continue
		}

		assert.NoError(t, err)
		assert.Positive(t, gets)
	}

	assert.Equal(t, 3, blobs)
	c := n.start(t, pulled)
	assertFiles(t, c, img)
	name := n.daemonName(t, pulled)
	n.assertRunning(t, name)
	assert.Equal(t, []string{name}, n.daemons(t))

	body, err := mount.NewAPI(filepath.Join(n.runDir, "nydusd", n.chainID(t, pulled)+".sock")).Get("/api/v1/daemon")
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
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/mixed")
	oci := n.start(t, n.pull(t, img.oci))
	nydusImage := n.pull(t, img.nydus)
	nydus := n.start(t, nydusImage)

	assertFiles(t, oci, img)
	assertFiles(t, nydus, img)
	name := n.daemonName(t, nydusImage)
	n.assertRunning(t, name)
	assert.Equal(t, []string{name}, n.daemons(t))
}

func TestUnlabelledPull(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/unlabelled")
	pulled, err := n.client.Pull(n.ctx, img.nydus, containerd.WithPullUnpack, containerd.WithPullSnapshotter(plugin),
		containerd.WithResolver(docker.NewResolver(docker.ResolverOptions{Hosts: docker.ConfigureDefaultRegistries(docker.WithPlainHTTP(docker.MatchLocalhost))})))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, err = n.tryStart(pulled)
	assert.ErrorContains(t, err, "cri.image-ref")
	tasks, err := n.client.TaskService().List(n.ctx, nil)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Empty(t, tasks.Tasks)
	assert.Empty(t, n.daemons(t))
}

func TestPrefetchLabel(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/prefetch")
	pulled := n.pull(t, img.nydus, containerd.WithPullSnapshotter(plugin, snapshots.WithLabels(map[string]string{labelPrefetch: "all"})))
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Equal(t, "all", n.renderedConfig(t, pulled).Prefetch.Scope)
}

func TestPrivateRegistry(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	origin := registry.Start(t)
	auth := startBasicAuth(t, origin, "nydus", "secret")
	img := newImage(t, origin, "snapshotter/private").on(auth.host)
	n.user, n.password = "nydus", "secret"
	dockerConfig, err := json.Marshal(map[string]any{"auths": map[string]any{
		auth.host: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("nydus:secret"))},
	}})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.NoError(t, os.MkdirAll(filepath.Dir(n.dockerConfig), 0o700))
	assert.NoError(t, os.WriteFile(n.dockerConfig, dockerConfig, 0o600))

	pulled := n.pull(t, img.nydus)
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Positive(t, auth.challenges.Load())
	config := n.renderedConfig(t, pulled)
	assert.Equal(t, "http://"+auth.host, config.Backend.Config.Addr)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("nydus:secret")), config.Backend.Config.Auth)
}

func TestRegistryHosts(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	origin := registry.Start(t)
	host := "registry.nydus-e2e.test"
	img := newImage(t, origin, "snapshotter/hosts").on(host)
	pulled := n.pull(t, img.nydus, n.withHosts(t, host, fmt.Sprintf("server = %q\n", origin.URL)))
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Equal(t, origin.URL, n.renderedConfig(t, pulled).Backend.Config.Addr)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestRegistryHostsMultiCA(t *testing.T) {
	t.Parallel()
	n := newNode(t)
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
	hostDir := filepath.Join(n.certsDir, host)
	unusedPath := filepath.Join(hostDir, "unused.pem")
	serverPath := filepath.Join(hostDir, "server.pem")
	hosts := n.withHosts(t, host, fmt.Sprintf("server = %q\nca = [%q, %q]\n", srv.URL, "unused.pem", "server.pem"))
	assert.NoError(t, os.Rename(unusedCA, unusedPath))
	assert.NoError(t, os.Rename(serverCA, serverPath))

	img := newImage(t, origin, "snapshotter/multi-ca").on(host)
	pulled := n.pull(t, img.nydus, hosts)
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	cfg := n.renderedConfig(t, pulled)
	assert.Equal(t, srv.URL, cfg.Backend.Config.Addr)
	assert.Equal(t, []string{unusedPath, serverPath}, cfg.Backend.Config.HTTP.TLS.CACerts)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestOCILayerOverNydus(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	reg := registry.Start(t)
	img := newImage(t, reg, "snapshotter/oci-over-nydus")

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
	f, err := os.Create(layerTar)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, fstest.WriteTar(f, upperDir)) || !assert.NoError(t, f.Close()) {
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

	pulled := n.pull(t, layeredRef)
	c := n.start(t, pulled)

	expected := maps.Clone(img.files)
	expected["/id"] = sha256Hex(t, overridePath)
	expected["/overlay-added"] = sha256Hex(t, addedPath)
	assertFiles(t, c, image{files: expected})

	daemons := n.daemons(t)
	assert.Len(t, daemons, 1)
	n.assertRunning(t, daemons[0])
}

type basicAuth struct {
	host       string
	challenges atomic.Int32
	credential atomic.Value
}

func startBasicAuth(t *testing.T, origin *registry.Registry, user, password string) *basicAuth {
	t.Helper()
	target, err := url.Parse(origin.URL)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	b := &basicAuth{}
	b.credential.Store(user + ":" + password)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u+":"+p != b.credential.Load() {
			b.challenges.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="e2e"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	b.host = strings.TrimPrefix(srv.URL, "http://")
	return b
}
