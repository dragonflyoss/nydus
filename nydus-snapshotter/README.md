# nydus-snapshotter

`nydus-snapshotter` is a containerd proxy snapshotter for Nydus v3 images. It skips downloading Nydus data layers during pull, starts one `nydus fuse` daemon per image (under systemd transient units or cgroup v2 `cgroupfs`), and exposes an overlay rootfs on top of the FUSE mount. Plain OCI images continue running beside Nydus images like containerd's overlay snapshotter.

It runs as a host systemd service (`nydus-snapshotter-v3.service`) ordered before `containerd.service`. In Kubernetes, a DaemonSet only installs and updates it on each node.

- Step-by-step setup and uninstall: [docs/guides/snapshotter.md](../docs/guides/snapshotter.md)
- Architecture, flows, paths, and configuration reference: [docs/design/snapshotter.md](../docs/design/snapshotter.md)

## Build and test

From the repository root:

```bash
make build-snapshotter         # outputs nydus-snapshotter/bin/nydus-snapshotter
make test-snapshotter          # go test -race ./... (uses sudo for mount tests)
make fmt-snapshotter           # golangci-lint fmt
make lint-snapshotter          # golangci-lint run
make generate-snapshotter      # regenerate mocks
make docker-build-snapshotter  # build installer image containing nydus and nydus-snapshotter
make e2e-snapshotter           # E2E suite (systemd default; set NYDUS_E2E_CGROUP_MANAGER=cgroupfs)
```

Multi-arch installer image:

```bash
make docker-build-snapshotter \
  SNAPSHOTTER_IMAGE=<registry>/nydus-snapshotter \
  DOCKER_BUILD_FLAGS="--platform linux/amd64,linux/arm64 --push"
```

## Deploy

1. Install the [Helm chart](https://github.com/dragonflyoss/helm-charts/tree/main/charts/nydus-snapshotter) on Kubernetes. The DaemonSet runs `nydus-snapshotter install` on each node to copy binaries, unit file, and `config.yaml` to the host, enable `nydus-snapshotter-v3.service`, and sync `/run/nydus-snapshotter/kubernetes/{token,ca.crt,kubeconfig}` when `keychain.kube_secret.enable` is set.
2. Merge `deploy/containerd/config-v2.toml` (`version = 2`) or `config-v3.toml` / `config-v4.toml` (`version = 3` / `4`) into `/etc/containerd/config.toml`, then restart `containerd`.

For standalone host installation, node labeling (`d7y.io/nydus-snapshotter=true`), config reload rules, and cleanup steps, see [docs/guides/snapshotter.md](../docs/guides/snapshotter.md).

## Preheat gRPC API

Clients on the node can pre-download every blob of a pulled image through the `NydusSnapshotter` gRPC service on `/run/nydus-snapshotter/nydus-snapshotter.sock`. Proto definitions and Go/Rust/Python bindings live in [dragonflyoss/api](https://github.com/dragonflyoss/api/tree/main/pkg/apis/nydussnapshotter/v1).

| RPC | Purpose |
| --- | --- |
| `PreheatImage` | Starts downloading all blobs for an image reference and containerd namespace (defaults to `k8s.io`), with an optional per-request username/password or bearer token. |
| `StatPreheatImage` | Returns preheat status (`PENDING`, `RUNNING`, `SUCCEEDED`, or `FAILED`), per-blob digest and progress, and any failure reason. |

Concurrency is bounded by `preheat.max_concurrent_images` in `config.yaml`, and containerd is queried via `containerd.addr`. See [docs/design/snapshotter.md](../docs/design/snapshotter.md#preheat).
