# nydus-snapshotter

A containerd proxy snapshotter for Nydus v3 images. It skips downloading nydus
data layers, starts one `nydus fuse` daemon per image (via `systemd` transient
units or directly on cgroup v2 via `cgroupfs`), and gives each container an
overlay rootfs on top of the FUSE mount.
Plain OCI images run beside them like on containerd's overlay snapshotter.

It runs as a host systemd unit ordered before `containerd.service`. A
DaemonSet only installs and upgrades it. Design, flows, configuration and
paths: [docs/snapshotter.md](../docs/snapshotter.md).

## Build

From the repository root:

```shell
make build-snapshotter         # nydus-snapshotter/bin/nydus-snapshotter
make test-snapshotter          # go test -race ./..., as root for the tests that mount or need a root filesystem of their own
make fmt-snapshotter           # golangci-lint fmt
make lint-snapshotter          # golangci-lint v2
make generate-snapshotter      # mocks
make docker-build-snapshotter  # installer image with the nydus binary
make e2e-snapshotter           # e2e tests (systemd default, or NYDUS_E2E_CGROUP_MANAGER=cgroupfs), see tests/e2e/README.md
```

A multi-arch image: `make docker-build-snapshotter
SNAPSHOTTER_IMAGE=<registry>/nydus-snapshotter
DOCKER_BUILD_FLAGS="--platform linux/amd64,linux/arm64 --push"`.

## Deploy

1. Install the [Helm chart](https://github.com/dragonflyoss/helm-charts/tree/main/charts/nydus-snapshotter),
   the only Kubernetes deployment, which runs the image as a DaemonSet. On every node
   `nydus-snapshotter install` copies the binaries, the unit and config to the
   host, enables `nydus-snapshotter-v3.service`,
   restarts the service when its binary, unit file or a non-hot-reloaded config key changed, and
   keeps `/run/nydus-snapshotter/kubernetes/{token,ca.crt,kubeconfig}` in
   sync for `keychain.kube_secret`. `deploy/nydus-snapshotter/` holds the default
   `config.yaml`.
2. Merge `deploy/containerd/config-v1.6.toml` into a
   `/etc/containerd/config.toml` of `version = 2`, or `config-v2.toml` into one
   of `version = 3`, and restart containerd. The file's version decides, not
   containerd's: a containerd 2.x reading a version 2 config takes the first.
   The installer never edits containerd's config. Point a node at the
   snapshotter only once it is installed there: the installer Pod itself needs
   a working snapshotter to start, so new nodes either join with overlayfs
   first or carry the unit in their image.

The installer takes no flag but `--config`: its settings are the `installer`
section of `config.yaml`, which it reads from `/etc/nydus-snapshotter/` in the
Pod, where the DaemonSet mounts the ConfigMap. With
`installer.node_label.enable` it labels the node `NODE_NAME` names
`d7y.io/nydus-snapshotter=true` while the snapshotter serves and the node's
containerd has loaded it, and removes it on a check that fails;
select the label with a `nodeSelector` or a RuntimeClass. It needs `get` and
`patch` on `nodes`. An installer that stops keeps the label, so a rollout
does not take it from the node; `nydus-snapshotter uninstall` removes it from
every node, and the chart runs that as a post-delete hook. It touches nothing
on a host.

The installer copies ConfigMap changes to the host every sync interval
without restarting the snapshotter, which reloads `cgroup` and
`nydusd.config` itself; other keys apply when the installer Pods restart. An
invalid `config.yaml` or `hosts.toml` is never copied to the host. Removing the DaemonSet leaves the snapshotter running, and so does `nydus-snapshotter uninstall`; removing it from a host is manual:
`systemctl disable --now nydus-snapshotter-v3.service`,
then `systemctl stop system-nydusd.slice` once no container runs on a nydus
image, which also stops the daemons left, and removing the paths listed in the
design doc.

Without Kubernetes, copy the binaries, `deploy/systemd/` and
`deploy/nydus-snapshotter/` to the paths in the design doc and enable the
unit.

## Preheat

A client on the node downloads every blob of an image containerd has pulled
with the `NydusSnapshotter` gRPC service on the snapshotter's socket
(`/run/nydus-snapshotter/nydus-snapshotter.sock`). The proto and its Go, Rust
and Python bindings live in
[dragonflyoss/api](https://github.com/dragonflyoss/api/tree/main/pkg/apis/nydussnapshotter/v1).

- `PreheatImage` takes the image reference, the containerd namespace
  (`k8s.io` when empty) and a registry credential, a username and a password
  or a bearer token, and starts the preheat. The credential is used by that
  preheat only.
- `StatPreheatImage` takes the image reference and the namespace and returns the
  state of the image's preheat (`PENDING`, `RUNNING`, `SUCCEEDED` or
  `FAILED`), every blob of the image with its digest and its progress, and
  the reason of a failure.

`preheat.max_concurrent_images` in `config.yaml` bounds the images preheated
at once, and `containerd.addr` names containerd's socket. See the
[Preheat](../docs/snapshotter.md#preheat) section of the design doc.
