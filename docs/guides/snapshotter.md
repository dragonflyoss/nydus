# containerd snapshotter

`nydus-snapshotter` is a containerd proxy snapshotter for Nydus v3 images. It skips downloading Nydus data layers during pull, runs one `nydus fuse` daemon per image (under systemd or cgroupfs), and mounts an overlay rootfs for each container. Plain OCI images keep running normally alongside Nydus images.

The snapshotter always runs as a host systemd service (`nydus-snapshotter-v3.service`) ordered before `containerd.service`. Its paths (`/etc/nydus-snapshotter`, `/run/nydus-snapshotter`, `/var/lib/nydus-snapshotter`) are separate from Nydus v2.

## Prerequisites

- Linux host with systemd 240+ (default `systemd` cgroup manager) or Linux 5.7+ with cgroup v2 (`cgroupfs`)
- containerd 1.6.32+ or 2.x

## Option A: Deploy on Kubernetes (Helm)

The Helm chart deploys a DaemonSet installer (`nydus-snapshotter install`) that copies binaries, the systemd unit, and config to each node, enables `nydus-snapshotter-v3.service`, and syncs ConfigMap updates.

1. Add the Dragonfly Helm repository and install the chart from [dragonflyoss/helm-charts](https://github.com/dragonflyoss/helm-charts/tree/main/charts/nydus-snapshotter):

   ```bash
   helm repo add dragonfly https://dragonflyoss.github.io/helm-charts/
   helm repo update
   helm install nydus-snapshotter dragonfly/nydus-snapshotter \
     --namespace nydus-snapshotter \
     --create-namespace
   ```

2. Configure containerd on each node (see [Configure containerd](#configure-containerd) below) and restart `containerd`.

   > [!IMPORTANT]
   > The installer never edits `/etc/containerd/config.toml`. Switch a node's containerd to `snapshotter = "nydus"` only after the snapshotter service is running there (or bake the unit into the node image), because the installer Pod itself needs a working snapshotter to start.

3. (Optional) Enable automatic node labeling by setting `installer.node_label.enable: true` in `config.yaml`. The installer sets `d7y.io/nydus-snapshotter=true` once the snapshotter is healthy and containerd has loaded it, so Pods or RuntimeClasses can select ready nodes:

   ```yaml
   nodeSelector:
     d7y.io/nydus-snapshotter: "true"
   ```

## Option B: Install on a standalone host

1. Install the binaries (see [Installation](installation.md)):

   ```bash
   sudo install -m 0755 nydus-static/nydus-snapshotter /usr/local/bin/nydus-snapshotter
   sudo mkdir -p /opt/nydus-snapshotter/bin/current
   sudo install -m 0755 nydus-static/nydus /opt/nydus-snapshotter/bin/current/nydus
   ```

2. Install the default config and edit as needed:

   ```bash
   sudo mkdir -p /etc/nydus-snapshotter/certs.d
   sudo cp nydus-snapshotter/deploy/nydus-snapshotter/config.yaml /etc/nydus-snapshotter/config.yaml
   ```

3. Install and start the systemd unit:

   ```bash
   sudo cp nydus-snapshotter/deploy/systemd/nydus-snapshotter-v3.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now nydus-snapshotter-v3.service
   ```

4. Configure containerd (below) and restart it.

## Configure containerd

Check `version` at the top of `/etc/containerd/config.toml` and merge the matching snippet:

### `version = 2` (containerd 1.6+, or 2.x reading a v2 config)

[`config-v2.toml`](../../nydus-snapshotter/deploy/containerd/config-v2.toml):

```toml
[proxy_plugins.nydus]
  type = "snapshot"
  address = "/run/nydus-snapshotter/nydus-snapshotter.sock"
  [proxy_plugins.nydus.exports]
    root = "/var/lib/nydus-snapshotter"

[plugins."io.containerd.grpc.v1.cri".containerd]
  snapshotter = "nydus"
  disable_snapshot_annotations = false
```

### `version = 3` or `4` (containerd 2.x)

[`config-v3.toml`](../../nydus-snapshotter/deploy/containerd/config-v3.toml) / [`config-v4.toml`](../../nydus-snapshotter/deploy/containerd/config-v4.toml):

```toml
[proxy_plugins.nydus]
  type = "snapshot"
  address = "/run/nydus-snapshotter/nydus-snapshotter.sock"
  [proxy_plugins.nydus.exports]
    root = "/var/lib/nydus-snapshotter"
    enable_remote_snapshot_annotations = "true"

[plugins."io.containerd.cri.v1.images"]
  snapshotter = "nydus"

[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "linux"
  snapshotter = "nydus"
```

On containerd 2.0, also add `disable_snapshot_annotations = false` under `[plugins."io.containerd.cri.v1.images"]`. On 2.1+, omit it so CRI uses the transfer service.

Restart containerd and verify the plugin is registered:

```bash
sudo systemctl restart containerd
sudo ctr plugins ls | grep nydus
```

## Common configuration

Edit `/etc/nydus-snapshotter/config.yaml` (full defaults in [`nydus-snapshotter/deploy/nydus-snapshotter/config.yaml`](../../nydus-snapshotter/deploy/nydus-snapshotter/config.yaml)).

### Private registries and custom TLS

| Setting | How to configure |
| --- | --- |
| Registry TLS / plain HTTP | Place containerd-style `<host>/hosts.toml` files under `/etc/nydus-snapshotter/certs.d` (`registry.config_path`). Name custom CA files in `ca` inside `hosts.toml`; client certificates and `[host]` mirrors are not supported. |
| Docker credentials | Set `keychain.docker_config.path`, or leave empty to use kubelet's default search order. |
| Kubernetes `imagePullSecrets` | Set `keychain.kube_secret.enable: true`. The Helm installer keeps `/run/nydus-snapshotter/kubernetes/{token,ca.crt,kubeconfig}` synced automatically. |

### Enable Dragonfly P2P

Set `scheduler_endpoint` under `nydusd.config.backend.config.dragonfly`:

```yaml
nydusd:
  config:
    backend:
      config:
        dragonfly:
          scheduler_endpoint: http://dragonfly-scheduler.dragonfly-system.svc:8002
```

### Config reload behavior

`cgroup` and `nydusd.config` reload automatically without restarting the snapshotter (except `runtime_dir` and `storage.dir`, which need a restart). Changes to `nydusd.config` apply to newly started image daemons, and `certs.d` is read on each daemon start.

## Uninstall

1. On Kubernetes, remove the Helm release (its post-delete hook runs `nydus-snapshotter uninstall` to clean up node labels, without touching the running host service):

   ```bash
   helm uninstall nydus-snapshotter --namespace nydus-snapshotter
   ```

2. On each host, revert `/etc/containerd/config.toml` to your previous snapshotter, restart `containerd`, stop all containers using Nydus images, then remove the host service and files:

   ```bash
   sudo systemctl disable --now nydus-snapshotter-v3.service
   sudo systemctl stop system-nydusd.slice
   sudo rm -rf /etc/nydus-snapshotter /var/lib/nydus-snapshotter /opt/nydus-snapshotter \
     /usr/local/bin/nydus-snapshotter /etc/systemd/system/nydus-snapshotter-v3.service
   sudo systemctl daemon-reload
   ```

For architecture, cgroup sizing, cache GC, preheat gRPC, and known limitations, see [docs/design/snapshotter.md](../design/snapshotter.md).
