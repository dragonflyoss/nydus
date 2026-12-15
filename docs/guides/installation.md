# Installation

Nydus v3 ships three static Linux binaries (`nydus`, `nydusify`, and `nydus-snapshotter`) for `amd64` and `arm64`, plus a container image for Kubernetes deployments.

## Option 1: Install from release binaries

Release tarballs include `nydus` (built with `cli,uffd,fanotify,fileio,dragonfly`), `nydusify`, `nydus-snapshotter`, and `registry.example.yaml`.

1. Pick a release tag from [GitHub Releases](https://github.com/dragonflyoss/nydus/releases) (or download from the [npmmirror](https://registry.npmmirror.com/binary.html?path=nydus/) mirror) and set your architecture:

   ```bash
   VERSION=v3.0.0-rc.4
   ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
   ```

2. Download the tarball and verify its checksum:

   ```bash
   curl -fsSLO "https://github.com/dragonflyoss/nydus/releases/download/${VERSION}/nydus-static-${VERSION}-linux-${ARCH}.tgz"
   curl -fsSLO "https://github.com/dragonflyoss/nydus/releases/download/${VERSION}/nydus-static-${VERSION}-linux-${ARCH}.tgz.sha256sum"
   sha256sum -c "nydus-static-${VERSION}-linux-${ARCH}.tgz.sha256sum"
   ```

3. Extract and install the binaries:

   ```bash
   tar -xzf "nydus-static-${VERSION}-linux-${ARCH}.tgz"
   sudo install -m 0755 nydus-static/nydus nydus-static/nydusify nydus-static/nydus-snapshotter /usr/local/bin/
   ```

4. Check that the binaries run:

   ```bash
   nydus --version
   nydusify --version
   nydus-snapshotter --help
   ```

## Option 2: Snapshotter installer image

For Kubernetes clusters, use the multi-arch installer image published to GHCR and Docker Hub:

- `ghcr.io/dragonflyoss/nydus-snapshotter:<version>`
- `docker.io/dragonflyoss/nydus-snapshotter:<version>`

See the [containerd snapshotter guide](snapshotter.md) for Helm deployment steps.

## Option 3: Build from source

### Prerequisites

- Rust `1.88.0` or newer (pinned in [`rust-toolchain.toml`](../../rust-toolchain.toml))
- Go `1.25.0` or newer (for `nydusify` and `nydus-snapshotter`)
- `protoc` (only when building with the `dragonfly` feature)
- `musl-tools` and `musl-dev` (only for static musl binaries)

### Build steps

1. Clone the repository:

   ```bash
   git clone https://github.com/dragonflyoss/nydus.git
   cd nydus
   ```

2. Build the `nydus` binary (`target/release/nydus`):

   ```bash
   make release
   ```

   Enable optional mount frontends or P2P support with `--features` (or `FEATURES=`):

   ```bash
   # Common production feature set (matches release builds)
   make release FEATURES=cli,uffd,fanotify,fileio,dragonfly

   # Optional block device frontends
   cargo build --release -p nydus --features cli,ublk
   cargo build --release -p nydus --features cli,nbd

   # Static musl binary
   make build-static FEATURES=cli,uffd,fanotify,fileio,dragonfly
   ```

3. Build `nydusify` and `nydus-snapshotter`:

   ```bash
   make build-nydusify      # outputs nydusify/nydusify
   make build-snapshotter   # outputs nydus-snapshotter/bin/nydus-snapshotter
   ```

4. (Optional) Build the embeddable runtime library without FUSE or CLI dependencies:

   ```bash
   cargo build -p nydus-core
   cargo build -p nydus-core --features nydus-backend/registry
   ```

### Feature flags reference

| Feature | Purpose | Requirement |
| --- | --- | --- |
| `cli` | `nydus` binary, FUSE mount, apiserver, hot upgrade | Linux FUSE |
| `dragonfly` | Native Dragonfly P2P client SDK for registry backend | `protoc` at build time |
| `uffd` | `nydus uffd` service for microVM virtio-pmem | Linux userfaultfd |
| `ublk` | `nydus ublk` block device target | Linux 6.0+, `ublk_drv` |
| `fileio` | `nydus fileio` file-backed EROFS mount | Linux 6.12+ |
| `fanotify` | `nydus fanotify` pre-content EROFS mount | Linux 6.15+ |
| `nbd` | `nydus nbd` network block device target | `nbd` kernel module |

## Next steps

- [Convert and verify an OCI image](image-conversion.md)
- [Mount a Nydus image](mounting.md)
- [Deploy nydus-snapshotter with containerd](snapshotter.md)
