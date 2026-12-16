# Convert an image to Nydus

Convert the official [`nginx`](https://hub.docker.com/_/nginx) image from Docker Hub to Nydus with `nydusify`, and push it to a registry. nginx runs with no extra config and serves `/` on port `80`, which works for both liveness and readiness probes.

## Prerequisites

- Docker (for `docker login`)

## Step 1: Install `nydus` and `nydusify`

`nydusify` calls `nydus` to build layers, so install both.

```bash
VERSION=nightly
PACKAGE="nydus-${VERSION}-$(uname -m)-unknown-linux-gnu"
curl -fsSLO "https://github.com/dragonflyoss/nydus/releases/download/${VERSION}/${PACKAGE}.tar.gz"
curl -fsSLO "https://github.com/dragonflyoss/nydus/releases/download/${VERSION}/${PACKAGE}.tar.gz.sha256sum"
sha256sum -c "${PACKAGE}.tar.gz.sha256sum"
tar -xzf "${PACKAGE}.tar.gz"
sudo install -m 0755 "${PACKAGE}/nydus" "${PACKAGE}/nydusify" /usr/local/bin/
nydusify --version
```

See [Installation](../guides/installation.md) for mirrors and source builds.

## Step 2: Convert to Nydus and push

`nydusify` pulls the OCI image from Docker Hub, converts every platform, and pushes the Nydus image. It reads credentials from `~/.docker/config.json`:

```bash
docker login registry.example.com
nydusify convert \
  --source docker.io/library/nginx:1.30.9 \
  --target registry.example.com/library/nginx:1.30.9-nydus-v3
```

## Step 3: Verify the Nydus image

`check` mounts the Nydus image via FUSE and diffs every file against the OCI image, so it needs `sudo`:

```bash
sudo nydusify check \
  --source docker.io/library/nginx:1.30.9 \
  --target registry.example.com/library/nginx:1.30.9-nydus-v3
```

A passing run prints `check passed`.

## Next steps

- [Run Nydus images with containerd](../guides/snapshotter.md)
- [Compressors and other conversion options](../guides/image-conversion.md)
