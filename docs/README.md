# Nydus documentation

> [!NOTE]
> Looking for Nydus v2 (RAFS)? See the [`master`](https://github.com/dragonflyoss/nydus/tree/master) branch.

## User guides

Task-oriented guides for installing, converting, mounting, and operating Nydus v3.

| Guide | Topic |
| --- | --- |
| [Installation](guides/installation.md) | Release binaries, container image, and building from source |
| [Image conversion](guides/image-conversion.md) | Convert OCI and Nydus images, verify rootfs equality, build local layers |
| [Mounting and storage](guides/mounting.md) | FUSE mounts, storage config, Dragonfly P2P, and kernel EROFS modes |
| [Ondemand layer and preheat](guides/ondemand-layer.md) | Record access traces, build ondemand layers, configure prefetch and preheat |
| [containerd snapshotter](guides/snapshotter.md) | Deploy with Helm on Kubernetes or systemd on standalone hosts |
| [Hot upgrade and observability](guides/hot-upgrade.md) | Zero-downtime FUSE upgrades, health checks, and Prometheus metrics |
| [Performance](guides/performance.md) | Full benchmark tables for cold start, deduplication, builds, read paths, and EBS cache disks |

## Examples

End-to-end walkthroughs that end with a Nydus image in a registry.

| Example | Topic |
| --- | --- |
| [Convert an image to Nydus](examples/convert.md) | Convert the nginx image from Docker Hub to Nydus v3 with `nydusify` and push it to a registry |

## Design and internals

On-disk formats, wire protocols, and runtime architecture.

| Document | Topic |
| --- | --- |
| [Nydus design](design/nydus.md) | CLI contract, crate layout, artifact model, blob metadata, read path, metrics, and `nydusify` |
| [Snapshotter design](design/snapshotter.md) | Image detection, per-image daemon lifecycle, cgroups, credentials, cache GC, and host paths |
| [EROFS internals](design/erofs.md) | On-disk layout, superblock, inode/NID format, chunk indexes, and metadata builder |
| [FUSE hot upgrade](design/upgrade.md) | Ownership locks, session handoff protocol, unified API socket, and `sd_notify` |
| [UFFD service](design/uffd.md) | Flattened device layout, Unix-socket wire protocol, and fault handling for virtio-pmem |
| [ublk target](design/ublk.md) | Userspace block device parameters, queues, mmap read path, and mode comparison |
| [Fanotify service](design/fanotify.md) | Multi-device EROFS model, pre-content event ABI, and fail-open constraints |
| [NBD service](design/nbd.md) | Flattened block device, NBD socket framing, and ioctl session lifecycle |
