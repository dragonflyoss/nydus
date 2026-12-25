# Mounting and storage

Nydus mounts images lazily over FUSE by default, and also supports kernel EROFS read paths (`nbd`, `ublk`, `fileio`, `fanotify`) and microVM virtio-pmem (`uffd`).

## Mount a local image with FUSE

Single-file blob:

```bash
mkdir -p /mnt/nydus
nydus fuse --blob ./layer.blob --mountpoint /mnt/nydus
```

Store layout (merged bootstrap + content-addressed blob directory):

```bash
nydus fuse \
  --bootstrap ./merged.boot \
  --blob-dir ./blobs \
  --cache-dir /var/cache/nydus \
  --mountpoint /mnt/nydus
```

Stop with `Ctrl-C` or `SIGTERM` to unmount cleanly.

## Mount an image from a registry

### Quick mount with `nydusify`

`nydusify mount` pulls the bootstrap layer, writes a temporary config, and starts `nydus fuse`:

```bash
sudo nydusify mount \
  --target localhost:5000/app:nydus \
  --mountpoint /mnt/app \
  --target-plain-http
```

Add `--prefetch` to warm blobs in the background after mount.

### Direct mount with `nydus fuse`

1. Create a storage config (copy from [`config/registry.example.yaml`](../../config/registry.example.yaml)):

   ```yaml
   backend:
     type: registry
     config:
       addr: https://registry-1.docker.io
       repository: library/nydus-demo
       # Optional base64-encoded "username:password"; omit for public registries
       # auth: dGVzdHVzZXI6dGVzdHBhc3N3b3Jk
       http:
         request_timeout: 1m
         request_read_timeout: 5s
         max_retries: 3
   storage:
     dir: /var/lib/nydus/cache
     fetch_size: 2097152
   prefetch:
     scope: auto
     concurrent_blob_count: 4
     concurrent_request_count: 4
   ```

2. Mount using the bootstrap and config:

   ```bash
   nydus fuse \
     --bootstrap ./image.boot \
     --config ./storage.yaml \
     --mountpoint /mnt/nydus
   ```

If `storage.dir` is omitted, `nydus fuse` runs diskless with a 32 MiB in-memory LRU cache. Kernel EROFS modes, `nydus uffd`, `nydus optimize`, and `nydus preheat` require `storage.dir`.

## Enable Dragonfly P2P

Nydus can fetch blob ranges through Dragonfly seed peers using its built-in client SDK (included in release binaries, or built with `--features cli,dragonfly`).

1. Add a `dragonfly` block under `backend.config` in your storage YAML:

   ```yaml
   backend:
     type: registry
     config:
       addr: https://registry.example.com
       repository: org/app
       dragonfly:
         scheduler_endpoint: http://dragonfly-scheduler.dragonfly-system.svc:8002
         request_timeout: 1m
         request_read_timeout: 5s
         max_retries: 1
       fallback:
         request_timeout: 1m
         request_read_timeout: 5s
         max_retries: 0
         rate_limit: 1
   ```

2. For `nydusify` commands (`convert`, `check`, `mount`, `optimize`), pass the global flag before the subcommand:

   ```bash
   nydusify --dragonfly-scheduler http://127.0.0.1:8002 \
     mount --target registry.example.com/org/app:nydus --mountpoint /mnt/app
   ```

On-demand reads fall back to the origin registry through `fallback.rate_limit` if Dragonfly cannot serve them. Background prefetch never falls back to the origin, preventing registry floods during a P2P outage.

## Alternative mount modes

With FUSE, every metadata and data request goes through userspace. In the kernel EROFS modes (`nbd`, `ublk`, `fileio`, `fanotify`), the kernel serves metadata and cached reads directly, calling the daemon only on cache misses.

| Mode | Channel | Minimum kernel | Notes |
| --- | --- | --- | --- |
| `fuse` | FUSE | Any with FUSE | Default; supports diskless mode |
| `nbd` | Kernel NBD socket | Any with `nbd` + EROFS | Block-device fallback for older kernels |
| `ublk` | `io_uring` shared memory | Linux 6.0+ (`ublk_drv`) | High-throughput kernel EROFS block device |
| `fileio` | EROFS file-backed over FUSE export | Linux 6.12+ | No block device needed (`CONFIG_EROFS_FS_BACKED_BY_FILE`) |
| `fanotify` | Multi-device EROFS + `FAN_PRE_ACCESS` | Linux 6.15+ | Fastest cold-start mode; cached reads stay in kernel |
| `uffd` | Unix socket + `userfaultfd` | Linux with userfaultfd | Serves EROFS over `virtio-pmem` for microVMs (Kata) |

### ublk

```bash
sudo modprobe ublk_drv
sudo nydus ublk --bootstrap ./image.boot --config ./storage.yaml
# Prints device path, e.g. /dev/ublkb0
sudo mount -t erofs -o ro /dev/ublkb0 /mnt/nydus
```

Unmount `/mnt/nydus` before stopping the daemon. See [docs/design/ublk.md](../design/ublk.md).

### fileio

```bash
sudo nydus fileio \
  --bootstrap ./image.boot \
  --config ./storage.yaml \
  --export-dir /run/nydus/fileio \
  --mountpoint /mnt/nydus \
  --erofs-mount-options inode_share,domain_id=example
```

`--erofs-mount-options` adds options to the EROFS mount. Only
`inode_share`, `domain_id=<id>`, `directio` and `nodirectio` are accepted,
and `inode_share` requires `domain_id`; anything else, such as `device=` or
`rw`, is rejected before the daemon starts. `directio` has the daemon read
the exported image without filling the page cache with it a second time,
and is the default; `nodirectio` turns it off. Page cache sharing across
images needs a kernel of 7.4 or newer and images built with
`nydus build --fingerprint`, see
[docs/design/erofs.md](../design/erofs.md#11-page-cache-sharing).

### fanotify

```bash
sudo nydus fanotify \
  --bootstrap ./image.boot \
  --config ./storage.yaml \
  --mountpoint /mnt/nydus \
  --erofs-mount-options inode_share,domain_id=example
```

`--erofs-mount-options` takes the same options as `nydus fileio` does, above.
`--direct-io` mounts with `directio`, so the blob cache files leave no copy
of their bytes in the page cache; it is off by default.

See [docs/design/fanotify.md](../design/fanotify.md).

### NBD

```bash
sudo modprobe nbd
sudo nydus nbd \
  --bootstrap ./image.boot \
  --config ./storage.yaml \
  --device /dev/nbd0 \
  --mountpoint /mnt/nydus
```

See [docs/design/nbd.md](../design/nbd.md).

### UFFD (microVM virtio-pmem)

```bash
nydus uffd \
  --bootstrap ./image.boot \
  --config ./storage.yaml \
  --socket /run/nydus/uffd.sock
```

See [docs/design/uffd.md](../design/uffd.md) for the wire protocol and client handshake.
