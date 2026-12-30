package snapshotter

import (
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/images"
	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const criNamespace = "k8s.io"

func TestCRI(t *testing.T) {
	t.Parallel()
	reg := registry.Start(t)
	busyboxBin, err := os.ReadFile(env.StaticBusybox(t))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	busyboxDir := filepath.Join(t.TempDir(), "busybox")
	assert.NoError(t, os.MkdirAll(filepath.Join(busyboxDir, "bin"), 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(busyboxDir, "bin", "busybox"), busyboxBin, 0o755))

	pauseRef := reg.Ref("snapshotter/pause", "latest")
	pauseImg, err := mutate.Config(reg.PushDirs(t, pauseRef, busyboxDir), v1.Config{Entrypoint: []string{busyboxPath, "sleep", "86400"}})
	if !assert.NoError(t, err) || !assert.NoError(t, crane.Push(pauseImg, pauseRef, crane.Insecure)) {
		t.FailNow()
	}

	node := newTestNode(t, func(n *testNode) { n.pauseImage = pauseRef })
	img := buildTestImage(t, reg, "snapshotter/cri")
	conn, err := grpc.NewClient("unix://"+node.containerdAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
	})

	runtimeClient := runtimeapi.NewRuntimeServiceClient(conn)
	imageClient := runtimeapi.NewImageServiceClient(conn)
	sandboxConfig := &runtimeapi.PodSandboxConfig{
		Metadata:     &runtimeapi.PodSandboxMetadata{Name: "nydus-e2e", Namespace: "default", Uid: node.namespace},
		LogDirectory: filepath.Join(node.workDir, "pods"),
		Linux: &runtimeapi.LinuxPodSandboxConfig{
			CgroupParent: "/" + node.namespace,
			SecurityContext: &runtimeapi.LinuxSandboxSecurityContext{
				NamespaceOptions: &runtimeapi.NamespaceOption{Network: runtimeapi.NamespaceMode_NODE},
			},
		},
	}

	pod, err := runtimeClient.RunPodSandbox(ctx, &runtimeapi.RunPodSandboxRequest{Config: sandboxConfig})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	removePod := func() {
		if _, err := runtimeClient.StopPodSandbox(ctx, &runtimeapi.StopPodSandboxRequest{PodSandboxId: pod.GetPodSandboxId()}); status.Code(err) != codes.NotFound {
			assert.NoError(t, err)
		}

		if _, err := runtimeClient.RemovePodSandbox(ctx, &runtimeapi.RemovePodSandboxRequest{PodSandboxId: pod.GetPodSandboxId()}); status.Code(err) != codes.NotFound {
			assert.NoError(t, err)
		}
	}
	t.Cleanup(removePod)

	_, err = imageClient.PullImage(ctx, &runtimeapi.PullImageRequest{Image: &runtimeapi.ImageSpec{Image: img.nydus}, SandboxConfig: sandboxConfig})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	k8sNode := node.withNamespace(criNamespace)
	pulled, err := k8sNode.client.GetImage(k8sNode.ctx, img.nydus)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	manifest, err := images.Manifest(k8sNode.ctx, k8sNode.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	blobCount := 0
	for _, layer := range manifest.Layers {
		if layer.Annotations[registry.LayerAnnotationNydusBlob] != "true" {
			continue
		}

		blobCount++
		assert.Zero(t, reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
		}))
	}

	assert.Equal(t, 3, blobCount)
	created, err := runtimeClient.CreateContainer(ctx, &runtimeapi.CreateContainerRequest{
		PodSandboxId: pod.GetPodSandboxId(),
		Config: &runtimeapi.ContainerConfig{
			Metadata: &runtimeapi.ContainerMetadata{Name: "nydus"},
			Image:    &runtimeapi.ImageSpec{Image: img.nydus},
			Command:  []string{busyboxPath, "sleep", "3600"},
			LogPath:  "nydus.log",
			Linux: &runtimeapi.LinuxContainerConfig{
				SecurityContext: &runtimeapi.LinuxContainerSecurityContext{
					Apparmor: &runtimeapi.SecurityProfile{ProfileType: runtimeapi.SecurityProfile_Unconfined},
				},
			},
		},
		SandboxConfig: sandboxConfig,
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, err = runtimeClient.StartContainer(ctx, &runtimeapi.StartContainerRequest{ContainerId: created.GetContainerId()})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	execResp, err := runtimeClient.ExecSync(ctx, &runtimeapi.ExecSyncRequest{
		ContainerId: created.GetContainerId(),
		Cmd:         append([]string{busyboxPath, "sha256sum"}, slices.Collect(maps.Keys(img.files))...),
		Timeout:     60,
	})
	if !assert.NoError(t, err) || !assert.Zero(t, execResp.GetExitCode()) {
		t.FailNow()
	}

	var expectedSums []string
	for path, sum := range img.files {
		expectedSums = append(expectedSums, sum+"  "+path)
	}

	assert.ElementsMatch(t, expectedSums, strings.Split(strings.TrimSpace(string(execResp.GetStdout())), "\n"))

	daemonName := "nydusd-" + k8sNode.imageChainID(t, pulled)
	node.assertDaemonRunning(t, daemonName)
	assert.Equal(t, []string{daemonName}, node.runningDaemons(t))

	fsInfo, err := imageClient.ImageFsInfo(ctx, &runtimeapi.ImageFsInfoRequest{})
	if assert.NoError(t, err) && assert.NotEmpty(t, fsInfo.GetImageFilesystems()) {
		assert.Equal(t, node.rootDir, fsInfo.GetImageFilesystems()[0].GetFsId().GetMountpoint())
	}

	if node.containerdConfigVersion >= 3 {
		assert.NotContains(t, node.containerd.Log(), "Configuration migrated from version")
		assert.NotContains(t, node.containerd.Log(), "use_local_image_pull")
	}

	removePod()
	node.waitDaemonStopped(t, daemonName, gcTimeout)
	assert.Empty(t, node.runningDaemons(t))
}
