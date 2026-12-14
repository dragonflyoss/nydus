package snapshotter

import (
	"context"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/images"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const criNamespace = "k8s.io"

func TestCRI(t *testing.T) {
	t.Parallel()
	reg := registry.Start(t)
	pause := reg.Ref("snapshotter/pause", "latest")
	pauseImage, err := mutate.Config(reg.PushDirs(t, pause, busyboxRoot(t)), v1.Config{Entrypoint: []string{busybox, "sleep", "86400"}})
	if !assert.NoError(t, err) || !assert.NoError(t, crane.Push(pauseImage, pause, crane.Insecure)) {
		t.FailNow()
	}

	n := newNode(t, func(n *node) { n.pause = pause })
	img := newImage(t, reg, "snapshotter/cri")
	conn, err := grpc.NewClient("unix://"+n.containerdAddress, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
	})

	runtime, imageService := runtimeapi.NewRuntimeServiceClient(conn), runtimeapi.NewImageServiceClient(conn)
	sandbox := &runtimeapi.PodSandboxConfig{
		Metadata:     &runtimeapi.PodSandboxMetadata{Name: "nydus-e2e", Namespace: "default", Uid: n.namespace},
		LogDirectory: filepath.Join(n.dir, "pods"),
		Linux: &runtimeapi.LinuxPodSandboxConfig{
			CgroupParent: "/" + n.namespace,
			SecurityContext: &runtimeapi.LinuxSandboxSecurityContext{
				NamespaceOptions: &runtimeapi.NamespaceOption{Network: runtimeapi.NamespaceMode_NODE},
			},
		},
	}
	pod, err := runtime.RunPodSandbox(ctx, &runtimeapi.RunPodSandboxRequest{Config: sandbox})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	removePod := func() {
		if _, err := runtime.StopPodSandbox(ctx, &runtimeapi.StopPodSandboxRequest{PodSandboxId: pod.GetPodSandboxId()}); status.Code(err) != codes.NotFound {
			assert.NoError(t, err)
		}

		if _, err := runtime.RemovePodSandbox(ctx, &runtimeapi.RemovePodSandboxRequest{PodSandboxId: pod.GetPodSandboxId()}); status.Code(err) != codes.NotFound {
			assert.NoError(t, err)
		}
	}
	t.Cleanup(removePod)

	_, err = imageService.PullImage(ctx, &runtimeapi.PullImageRequest{Image: &runtimeapi.ImageSpec{Image: img.nydus}, SandboxConfig: sandbox})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	k8s := n.in(criNamespace)
	pulled, err := k8s.client.GetImage(k8s.ctx, img.nydus)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	manifest, err := images.Manifest(k8s.ctx, k8s.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	blobs := 0
	for _, layer := range manifest.Layers {
		if layer.Annotations[labelNydusBlob] != "true" {
			continue
		}

		blobs++
		assert.Zero(t, reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
		}))
	}

	assert.Equal(t, 3, blobs)
	created, err := runtime.CreateContainer(ctx, &runtimeapi.CreateContainerRequest{
		PodSandboxId: pod.GetPodSandboxId(),
		Config: &runtimeapi.ContainerConfig{
			Metadata: &runtimeapi.ContainerMetadata{Name: "nydus"},
			Image:    &runtimeapi.ImageSpec{Image: img.nydus},
			Command:  []string{busybox, "sleep", "3600"},
			LogPath:  "nydus.log",
			Linux: &runtimeapi.LinuxContainerConfig{
				SecurityContext: &runtimeapi.LinuxContainerSecurityContext{
					Apparmor: &runtimeapi.SecurityProfile{ProfileType: runtimeapi.SecurityProfile_Unconfined},
				},
			},
		},
		SandboxConfig: sandbox,
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, err = runtime.StartContainer(ctx, &runtimeapi.StartContainerRequest{ContainerId: created.GetContainerId()})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	sums, err := runtime.ExecSync(ctx, &runtimeapi.ExecSyncRequest{
		ContainerId: created.GetContainerId(),
		Cmd:         append([]string{busybox, "sha256sum"}, slices.Collect(maps.Keys(img.files))...),
		Timeout:     60,
	})
	if !assert.NoError(t, err) || !assert.Zero(t, sums.GetExitCode()) {
		t.FailNow()
	}

	var want []string
	for path, sum := range img.files {
		want = append(want, sum+"  "+path)
	}

	assert.ElementsMatch(t, want, strings.Split(strings.TrimSpace(string(sums.GetStdout())), "\n"))

	name := k8s.daemonName(t, pulled)
	n.assertRunning(t, name)
	assert.Equal(t, []string{name}, n.daemons(t))
	fs, err := imageService.ImageFsInfo(ctx, &runtimeapi.ImageFsInfoRequest{})
	if assert.NoError(t, err) && assert.NotEmpty(t, fs.GetImageFilesystems()) {
		assert.Equal(t, n.root, fs.GetImageFilesystems()[0].GetFsId().GetMountpoint())
	}

	removePod()
	n.waitStopped(t, name, gcTimeout)
	assert.Empty(t, n.daemons(t))
}
