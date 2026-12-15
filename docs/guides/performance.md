# Performance

Benchmark results for Nydus v3 compared with OCI and Nydus v2 (RAFS) across cold start, global cache deduplication, image builds, mount read paths, and block-device cache disks.

## Cold start: training/inference and Kata containers

![Nydus v3 startup performance](../assets/perf-startup.svg)

Nydus starts a container after fetching only a small metadata bootstrap; file data loads lazily on read. With Dragonfly P2P, reads come from the P2P cache without hitting the registry. Running `nydus optimize` builds a hot-data ondemand layer from a startup access trace and streams it in one pass at mount time, avoiding scattered cold-start requests.

### PyTorch (`nvcr.io/nvidia/pytorch:24.10-py3`)

| Metric | Nydus v2 | Nydus v3 | Nydus v2 + Dragonfly | Nydus v3 + Dragonfly | Nydus v3 + Dragonfly (ondemand layer) |
| --- | --- | --- | --- | --- | --- |
| End-to-end startup | 41.2s | 24.6s | 18.7s | 14.9s | 9.4s |

### Kata container (`openclaw`, 4.04 GB, 52 layers)

Three image solutions under a Kata container, where E2E = Pull + Create + Ready. OCI downloads and unpacks every layer before start. Nydus v2 serves the guest via FUSE + VirtioFS; Nydus v3 exposes the image as EROFS over `virtio-pmem` filled on page faults by `nydus uffd`.

| Solution | Pull size | Pull | Create | Ready | E2E |
| --- | --- | --- | --- | --- | --- |
| OCI | 4.04 GB | 14.76s | 1.37s | 6.49s | 22.62s |
| Nydus v2 FUSE + VirtioFS | 11.36 MiB | 2.09s | 1.38s | 14.28s | 17.75s |
| Nydus v3 + PMEM + UFFD | 6.44 MiB | 1.75s | 1.53s | 7.50s | 10.78s |
| Nydus v3 + PMEM + UFFD (ondemand layer) | 6.44 MiB | 1.75s | 1.47s | 5.72s | 8.94s |
| Nydus v3 + PMEM + UFFD (ondemand layer, local cache hit) | n/a | n/a | 0.79s | 5.42s | 6.21s |

Nydus v3 with an ondemand layer cuts cold-start E2E to 2.5x faster than OCI and 2.0x faster than Nydus v2.

## Global cache deduplication and image build

![Global deduplication and build performance](../assets/perf-build-dedup.svg)

### Global cache deduplication on SWE-rebench-v2 (120k+ images)

OCI and Nydus v2 deduplicate whole layers only: one changed file invalidates the layer. Nydus v3 splits layers into content-defined chunk groups (2 MiB minimum by default) so a cache cluster such as Dragonfly stores identical data once by chunk-group digest across layers and images.

| Method | Data size | Deduplication rate |
| --- | --- | --- |
| Image total, no deduplication | 71.7 TiB | n/a |
| OCI, deduplication by layer | 20.8 TiB | 71% |
| Nydus v3 with a cache cluster deduplicating globally | ~3 TiB | 96% |

### Image build and conversion (`nydusify convert` and `nydus build`)

Nydus v3 builds end to end as a stream, running file reads, compression, and checksumming in parallel. Small files are packed into shared chunk groups and the bootstrap is compressed as one zstd frame.

| Metric | Image | Nydus v2 | Nydus v3 | Improvement |
| --- | --- | --- | --- | --- |
| Conversion time | PyTorch (`nvcr.io/nvidia/pytorch:24.10-py3`) | 102s | 61s | 40% |
| Conversion time P99 | SWE-rebench-v2 (120k+ images) | 25.03s | 15.09s | 39% |
| Raw bootstrap size P99 | SWE-rebench-v2 (120k+ images) | 26.40 MiB | 19.18 MiB | 27% |
| Compressed bootstrap layer size P99 | SWE-rebench-v2 (120k+ images) | 10.01 MiB | 3.46 MiB | 65% |
| Peak conversion memory | `gitlab/gitlab-ce` (5.38 GB, 9 layers) | 330 MiB | 130 MiB | 61% |
| Converted image size | `n8nio/n8n` (OCI 359 MiB) | 419 MiB | 320 MiB | 24% |
| Single-layer build time | Linux kernel source (1.8 GiB, 96k files) | 5.6-6.1s | 1.7-1.8s | 70% |
| Peak single-layer build memory | Linux kernel source (1.8 GiB, 96k files) | 170 MiB | 82 MiB | 52% |

## Mount read paths (FUSE, NBD, ublk, fileio, fanotify)

![Mount read path comparison](../assets/perf-modes.svg)

With FUSE, every metadata and data read goes through userspace. In the four kernel EROFS modes (`nbd`, `ublk`, `fileio`, `fanotify`), the kernel EROFS driver serves metadata and cached reads directly, contacting the daemon only on cache misses.

Time from cold start to first HTTP 200 of a Next.js application (`node:20`, 1.6 GiB rootfs, 35k files) across added registry RTTs:

| Mode | RTT ~0ms | +30ms | +50ms | ondemand layer RTT ~0ms | ondemand layer +30ms | ondemand layer +50ms |
| --- | --- | --- | --- | --- | --- | --- |
| Nydus v2 FUSE | 1.72s | 5.51s | 8.64s | n/a | n/a | n/a |
| FUSE | 1.44s | 3.48s | 4.90s | 0.92s | 1.56s | 1.75s |
| NBD | 1.15s | 3.28s | 4.77s | 0.72s | 1.25s | 1.67s |
| ublk | 1.04s | 3.09s | 4.62s | 0.86s | 1.14s | 1.45s |
| fileio | 1.17s | 3.21s | 4.83s | 0.72s | 1.18s | 1.51s |
| fanotify | 1.10s | 3.20s | 4.60s | 0.59s | 1.08s | 1.38s |

Every v3 mode is faster than v2 FUSE (up to 1.6x at RTT ~0ms, 1.8x at +50ms, and 6.3x at +50ms with an ondemand layer). All four kernel EROFS modes beat FUSE at every point, with `fanotify` + ondemand layer fastest overall.

## Block-device cache disks (EBS)

![Block-device cache disk performance](../assets/perf-block-cache.svg)

When images are stored on a cloud block device such as EBS, containerd streams OCI layers concurrently into native EROFS LZ4 blobs directly on disk instead of writing both compressed tarballs and unpacked file trees. At runtime, the kernel EROFS driver mounts the blobs directly.

### WordPress pull onto an EBS volume

| Metric | OCI pull + unpack | Nydus LZ4 streamed to disk | Gain |
| --- | --- | --- | --- |
| Unpack / convert time | 12s | 2.0s | 6x |
| Ready (container can serve) | 13.0s | 2.0s | 6.5x |
| Settle (synced to disk for EBS snapshot) | 31.0s | 9.0s | 3.4x |
| EBS usage | 1171 MB | 436 MB | 63% less |

### EBS 2 MiB block deduplication

With `--erofs-data-alignment 2mib` and XFS (`su=2m` + `extsize`), files of 2 MiB and larger stay aligned to 2 MiB boundaries on disk so EBS block deduplication hits across image versions.

| Scenario | OCI dedup rate | Nydus dedup rate |
| --- | --- | --- |
| WordPress incremental build (24 of 25 layers reused) | 46.6% | 95.6% |
| Node adjacent patch versions (0 of 8 layers reused) | 32.9% | 78.1% |

Each new WordPress version consumes 24 MB of new EBS space instead of 404 MB. Alignment adds 42 MB per version (504 MB to 546 MB); the writable layer is not aligned and matches ext4 performance. On a full rebuild, both formats deduplicate less than 3%.

### Runtime full-image read (9-layer image, 2080 MiB content, 2c4g Pod)

One process reading every file sequentially:

| Metric | OCI | Nydus | Gain |
| --- | --- | --- | --- |
| End-to-end time (Pod creation to last file read) | 75.4s | 25.1s | 3.0x |
| Startup | 3.44s | 3.68s | n/a |
| Reading all files | 71.9s | 21.5s | 3.3x |
| EBS read IOs | 69,487 | 10,607 | 6.6x |
| EBS read IO bytes | 2265 MiB | 846 MiB | 2.7x |
| Average time per read | 1.35 ms | 2.35 ms | n/a |
| Average size per read | 33.4 KiB | 81.7 KiB | n/a |
| Cache disk usage | 2851 MiB (594 gzip + 2256 unpacked) | 1444 MiB (594 gzip + 849 Nydus) | 49% less |

Notes:
- Nydus issues 85% fewer read IOs, cutting total read time by 3.3x while startup adds ~0.2s for mounting EROFS.
- This run kept the 594 MiB original gzip layers for both formats; with stream conversion, Nydus cache disk usage drops to ~850 MiB.
- On an application startup workload (`openclaw`, 31 layers, local `runc` with simulated 1 ms/IO warm EBS), end-to-end startup drops from 8.98s to 4.43s (2.0x) and read IOs drop from 10,844 to 2,182 (5.0x).

## Running the local benchmark suite

Run the unified cold-start benchmark across available mount modes (`fuse`, `fileio`, `nbd`, `ublk`, `fanotify`; requires root and `fio`):

```bash
make benchmark
```

Unavailable kernel modes are skipped automatically. See [`tests/e2e/bench`](../../tests/e2e/bench) for benchmark options.
