package snapshotter

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nydussnapshotterv1 "d7y.io/api/v2/pkg/apis/nydussnapshotter/v1"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const preheatTimeout = 2 * time.Minute

func TestPreheat(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	origin := registry.Start(t)
	authReg := registry.StartBasicAuth(t, origin.URL, "nydus", "secret")
	img := buildTestImage(t, origin, "snapshotter/preheat").withHost(authReg.Host)
	node.username, node.password = "nydus", "secret"

	pulled := node.pullImage(t, img.nydus)
	chainID := node.imageChainID(t, pulled)
	preheatDir := filepath.Join(node.runtimeDir, "preheat", chainID)
	client := nydussnapshotterv1.NewNydusSnapshotterClient(node.snapshotterConn)
	statReq := &nydussnapshotterv1.StatPreheatImageRequest{Image: img.nydus, Namespace: &node.namespace}
	waitPreheat := func() *nydussnapshotterv1.StatPreheatImageResponse {
		var (
			resp *nydussnapshotterv1.StatPreheatImageResponse
			err  error
		)
		if !assert.Eventually(t, func() bool {
			resp, err = client.StatPreheatImage(node.ctx, statReq)
			return err != nil || resp.GetState() == nydussnapshotterv1.ImageState_SUCCEEDED || resp.GetState() == nydussnapshotterv1.ImageState_FAILED
		}, preheatTimeout, 100*time.Millisecond) || !assert.NoError(t, err) {
			t.FailNow()
		}

		return resp
	}

	_, err := client.StatPreheatImage(node.ctx, statReq)
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = client.PreheatImage(node.ctx, &nydussnapshotterv1.PreheatImageRequest{
		Image:     img.nydus,
		Namespace: &node.namespace,
		Auth: &nydussnapshotterv1.PreheatImageRequest_BasicAuth{
			BasicAuth: &nydussnapshotterv1.BasicAuth{Username: "nydus", Password: "wrong"},
		},
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	failed := waitPreheat()
	assert.Equal(t, nydussnapshotterv1.ImageState_FAILED, failed.GetState())
	assert.NotEmpty(t, failed.GetBlobs())
	assert.True(t, slices.ContainsFunc(failed.GetBlobs(), func(blob *nydussnapshotterv1.Blob) bool {
		return strings.Contains(failed.GetDescription(), blob.GetDigest())
	}))
	assert.Contains(t, failed.GetDescription(), "401")
	assert.NotContains(t, failed.GetDescription(), "wrong")
	assert.NoFileExists(t, filepath.Join(preheatDir, "config.yaml"))

	_, err = client.PreheatImage(node.ctx, &nydussnapshotterv1.PreheatImageRequest{
		Image:     img.nydus,
		Namespace: &node.namespace,
		Auth: &nydussnapshotterv1.PreheatImageRequest_BasicAuth{
			BasicAuth: &nydussnapshotterv1.BasicAuth{Username: "nydus", Password: "secret"},
		},
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	succeeded := waitPreheat()
	assert.Equal(t, nydussnapshotterv1.ImageState_SUCCEEDED, succeeded.GetState())
	assert.Nil(t, succeeded.Description)

	manifest, err := images.Manifest(node.ctx, node.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	var layerDigests, blobDigests []string
	for _, layer := range manifest.Layers {
		if layer.Annotations[registry.LayerAnnotationNydusBlob] == "true" {
			layerDigests = append(layerDigests, layer.Digest.String())
		}
	}

	var totalContentLength uint64
	for _, blob := range succeeded.GetBlobs() {
		blobDigests = append(blobDigests, blob.GetDigest())
		totalContentLength += blob.GetContentLength()
		assert.True(t, blob.GetIsFinished())
		assert.Equal(t, blob.GetContentLength(), blob.GetFinishedContentLength())
	}
	assert.NotEmpty(t, layerDigests)
	assert.ElementsMatch(t, layerDigests, blobDigests)
	assert.Positive(t, totalContentLength)
	assert.NoFileExists(t, filepath.Join(preheatDir, "config.yaml"))
	node.waitDaemonStopped(t, "nydusd-preheat-"+chainID, startTimeout)

	gets, challenges := origin.Faults.BlobGets(), authReg.Challenges()
	assert.Positive(t, gets)
	ctr := node.startContainer(t, pulled)
	img.assertFiles(t, ctr)
	assert.Equal(t, gets, origin.Faults.BlobGets())
	assert.Equal(t, challenges, authReg.Challenges())

	metrics := node.getMetrics(t, "/metrics")
	assert.Contains(t, metrics, "nydus_snapshotter_preheat_total 2")
	assert.Contains(t, metrics, "nydus_snapshotter_preheat_failure_total 1")
	assert.Contains(t, metrics, "nydus_snapshotter_running_preheats 0")
}

func TestPreheatRejected(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	reg := registry.Start(t)
	img := buildTestImage(t, reg, "snapshotter/preheat-rejected")
	node.pullImage(t, img.oci)

	client := nydussnapshotterv1.NewNydusSnapshotterClient(node.snapshotterConn)
	basicAuth := &nydussnapshotterv1.PreheatImageRequest_BasicAuth{
		BasicAuth: &nydussnapshotterv1.BasicAuth{Username: "nydus", Password: "secret"},
	}

	_, err := client.PreheatImage(node.ctx, &nydussnapshotterv1.PreheatImageRequest{Image: img.oci, Namespace: &node.namespace, Auth: basicAuth})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = client.PreheatImage(node.ctx, &nydussnapshotterv1.PreheatImageRequest{Image: img.nydus, Namespace: &node.namespace, Auth: basicAuth})
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = client.PreheatImage(node.ctx, &nydussnapshotterv1.PreheatImageRequest{Image: img.oci, Namespace: &node.namespace})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = client.StatPreheatImage(node.ctx, &nydussnapshotterv1.StatPreheatImageRequest{Image: img.oci, Namespace: &node.namespace})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = client.StatPreheatImage(node.ctx, &nydussnapshotterv1.StatPreheatImageRequest{Image: img.nydus, Namespace: &node.namespace})
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = client.StatPreheatImage(node.ctx, &nydussnapshotterv1.StatPreheatImageRequest{Namespace: &node.namespace})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}
