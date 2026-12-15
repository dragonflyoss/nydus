# Nydus

<p><img src="docs/assets/logo.svg" alt="Nydus" width="140"></p>

[![CNCF Status](https://img.shields.io/badge/CNCF%20Status-Graduated-informational)](https://www.cncf.io/projects/dragonfly/)
[![GitHub release](https://img.shields.io/github/v/release/dragonflyoss/nydus?include_prereleases)](https://github.com/dragonflyoss/nydus/releases)
[![CI](https://github.com/dragonflyoss/nydus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dragonflyoss/nydus/actions/workflows/ci.yml)
[![E2E](https://github.com/dragonflyoss/nydus/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/dragonflyoss/nydus/actions/workflows/e2e.yml)
[![Snapshotter E2E](https://github.com/dragonflyoss/nydus/actions/workflows/e2e-snapshotter.yml/badge.svg?branch=main)](https://github.com/dragonflyoss/nydus/actions/workflows/e2e-snapshotter.yml)
[![Coverage](https://codecov.io/gh/dragonflyoss/nydus/branch/main/graph/badge.svg)](https://codecov.io/gh/dragonflyoss/nydus)
[![Discussions](https://img.shields.io/badge/discussions-on%20github-blue?style=flat-square)](https://github.com/dragonflyoss/dragonfly/discussions)
[![Twitter](https://img.shields.io/twitter/url?style=social&url=https%3A%2F%2Ftwitter.com%2Fdragonfly_oss)](https://twitter.com/dragonfly_oss)
[![LICENSE](https://img.shields.io/github/license/dragonflyoss/nydus.svg?style=flat-square)](LICENSE)

> [!NOTE]
> Looking for Nydus v2 (RAFS)? See the [`master`](https://github.com/dragonflyoss/nydus/tree/master) branch.

## Introduction

Nydus is an EROFS-native container image format and lazy-loading runtime written in Rust, part of the CNCF Graduated [Dragonfly](https://d7y.io/) project. It converts OCI container layers into chunk-based or native EROFS filesystems so containers start after fetching only a small metadata bootstrap, while file data loads lazily in compressed chunk groups on read.

## Performance

See [docs/guides/performance.md](docs/guides/performance.md) for full tables and benchmark details.

![Nydus v3 startup performance](docs/assets/perf-startup.svg)

![Global deduplication and build performance](docs/assets/perf-build-dedup.svg)

![Mount read path comparison](docs/assets/perf-modes.svg)

![Block-device cache disk performance](docs/assets/perf-block-cache.svg)

## Quick start

Install static binaries from [GitHub Releases](https://github.com/dragonflyoss/nydus/releases) (see [Installation](docs/guides/installation.md)):

```bash
# Build a directory into a blob and mount it
nydus build --blob ./layer.blob /path/to/source-dir
nydus fuse --blob ./layer.blob --mountpoint /mnt/nydus

# Convert an OCI image to Nydus and verify rootfs equality
nydusify convert --source docker.io/library/mariadb:latest --target localhost:5000/mariadb:nydus --target-plain-http
sudo nydusify check --source docker.io/library/mariadb:latest --target localhost:5000/mariadb:nydus --target-plain-http
```

## Documentation

Full documentation index: [docs/README.md](docs/README.md) and [nydus.dev](https://nydus.dev/).

- User guides: [Installation](docs/guides/installation.md), [Image conversion](docs/guides/image-conversion.md), [Mounting and storage](docs/guides/mounting.md), [Ondemand layer and preheat](docs/guides/ondemand-layer.md), [containerd snapshotter](docs/guides/snapshotter.md), [Hot upgrade and observability](docs/guides/hot-upgrade.md), [Performance](docs/guides/performance.md)
- Design and internals: [Nydus design](docs/design/nydus.md), [Snapshotter](docs/design/snapshotter.md), [EROFS](docs/design/erofs.md), [Hot upgrade](docs/design/upgrade.md), [UFFD](docs/design/uffd.md), [ublk](docs/design/ublk.md), [Fanotify](docs/design/fanotify.md), [NBD](docs/design/nbd.md)

## License

Nydus is licensed under the [Apache License 2.0](LICENSE).
