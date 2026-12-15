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
[![DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/dragonflyoss/nydus)

> [!NOTE]
> This branch (`main`) is **Nydus v3**, a ground-up redesign with a new image format. It does not read Nydus v2 (RAFS v5/v6) images. For Nydus v2 (`nydusd` / `nydus-image`), use the [`master`](https://github.com/dragonflyoss/nydus/tree/master) branch.

## Introduction

Nydus is an EROFS-native container image format and lazy-loading runtime written in Rust, part of the CNCF Graduated [Dragonfly](https://d7y.io/) project. It converts OCI container layers into chunk-based or native EROFS filesystems so containers start after fetching only a small metadata bootstrap, while file data loads lazily in compressed chunk groups on read.

The repository ships three binaries (`nydus`, `nydusify`, and `nydus-snapshotter`) and the embeddable `nydus-core` Rust crate. It supports host FUSE with zero-downtime hot upgrade, kernel EROFS read paths (`nbd`, `ublk`, `fileio`, `fanotify`), microVM `virtio-pmem` (`uffd`), native Dragonfly P2P distribution, and containerd / Kubernetes integration.

## Performance

Full benchmark tables, test conditions, and local benchmark commands are in [docs/guides/performance.md](docs/guides/performance.md).

### Cold start: training/inference and Kata microVMs

PyTorch cold start drops from 41.2s (v2) to 9.4s with Nydus v3, Dragonfly P2P, and ondemand prefetching. Under Kata secure containers (`openclaw`, 4.04 GB, 52 layers), `virtio-pmem` + `uffd` cuts cold start from 22.62s (OCI) and 17.75s (v2 FUSE + VirtioFS) to 8.94s (6.21s on a local cache hit).

![Nydus v3 startup performance](docs/assets/perf-startup.svg)

### Global cache deduplication and image build

Content-defined chunk groups (2 MiB minimum by default) deduplicate globally across layers and images, shrinking 71.7 TiB across 120k+ SWE-rebench-v2 images to ~3 TiB (96% savings). Streaming builds cut conversion time by ~40%, single-layer build time by 70%, and peak memory by 52% to 61% compared with v2.

![Global deduplication and build performance](docs/assets/perf-build-dedup.svg)

### Mount read paths (FUSE, NBD, ublk, fileio, fanotify)

On a Next.js cold start (`node:20`, 1.6 GiB rootfs, 35k files), every Nydus v3 mount mode outperforms v2 FUSE, and all four kernel EROFS modes beat FUSE at every RTT. `fanotify` with `nydus optimize` reaches 0.59s at ~0ms RTT and 1.38s at +50ms RTT (up to 6.3x faster than v2 FUSE).

![Mount read path comparison](docs/assets/perf-modes.svg)

### Block-device cache disks (EBS)

Streaming OCI layers straight into native EROFS LZ4 blobs on EBS makes WordPress ready 6.5x faster using 63% less disk space, cuts 9-layer sequential read time by 3.0x with 85% fewer read IOs, and reaches 95.6% EBS 2 MiB block deduplication on incremental builds.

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

- User guides: [Installation](docs/guides/installation.md), [Image conversion](docs/guides/image-conversion.md), [Mounting and storage](docs/guides/mounting.md), [Optimization and preheat](docs/guides/optimization.md), [containerd snapshotter](docs/guides/snapshotter.md), [Hot upgrade and observability](docs/guides/hot-upgrade.md), [Performance](docs/guides/performance.md)
- Design and internals: [Nydus design](docs/design/nydus.md), [Snapshotter](docs/design/snapshotter.md), [EROFS](docs/design/erofs.md), [Hot upgrade](docs/design/upgrade.md), [UFFD](docs/design/uffd.md), [ublk](docs/design/ublk.md), [Fanotify](docs/design/fanotify.md), [NBD](docs/design/nbd.md)

## Community

Join the Dragonfly and Nydus community:

| Channel | Link / ID |
| --- | --- |
| CNCF Slack | [#dragonfly](https://cloud-native.slack.com/messages/dragonfly/) on [CNCF Slack](https://slack.cncf.io/) |
| GitHub Discussions | [Dragonfly Discussion Forum](https://github.com/dragonflyoss/dragonfly/discussions) |
| Mailing lists | Developers: <dragonfly-developers@googlegroups.com>, Maintainers: <dragonfly-maintainers@googlegroups.com> |
| Twitter | [@dragonfly_oss](https://twitter.com/dragonfly_oss) |
| DingTalk | Nydus `34971767`, Dragonfly `22880028764` |

More details live in the [community repository](https://github.com/dragonflyoss/community).

## Security

Report security vulnerabilities following the [Security Policy](https://github.com/dragonflyoss/community/blob/master/SECURITY.md).

## Contributing

Check out [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Code of Conduct

This project follows the [Dragonfly Code of Conduct](https://github.com/dragonflyoss/community/blob/master/CODE_OF_CONDUCT.md).

## License

Nydus is licensed under the [Apache License 2.0](LICENSE).
