# Ondemand layer and preheat

During a cold start, scattered reads across layers cause many small network range requests. `nydus optimize` packs the hot chunk groups read during startup into one sequential ondemand layer so the runtime streams them in a single pass.

## Build an ondemand layer for a registry image

Record the access trace from a mount without prefetch, then build and push an image with the ondemand layer appended.

1. Mount the Nydus image (prefetch is off by default):

   ```bash
   sudo nydusify mount \
     --target localhost:5000/app:nydus \
     --mountpoint /mnt/app \
     --work-dir /tmp/nydus-mnt \
     --target-plain-http &
   ```

2. Run your startup workload against `/mnt/app` so the daemon records which chunk groups are read.

3. Save the recorded access trace from the mount's apiserver:

   ```bash
   curl --unix-socket /tmp/nydus-mnt/apiserver.sock http://localhost/trace > /tmp/trace.json
   ```

4. Build and push the image with the ondemand layer (no root required):

   ```bash
   nydusify optimize \
     --trace-file /tmp/trace.json \
     --source localhost:5000/app:nydus \
     --target localhost:5000/app:nydus-ondemand \
     --source-plain-http --target-plain-http
   ```

   This reuses the original data layers, appends the compact ondemand layer, and rewrites the bootstrap so prefetch pulls the ondemand layer first.

5. Mount the image with prefetch enabled:

   ```bash
   sudo nydusify mount \
     --target localhost:5000/app:nydus-ondemand \
     --mountpoint /mnt/app \
     --prefetch \
     --target-plain-http
   ```

## Build an ondemand layer locally

If you manage bootstraps and blobs directly, you can read the trace either live from a running FUSE mount or from a saved JSON file.

From a running mount's apiserver:

```bash
nydus optimize \
  --apiserver unix:///run/nydus/image.sock \
  --parent-bootstrap ./image.boot \
  --bootstrap ./image-ondemand.boot \
  --blob-dir ./blobs \
  --config ./storage.yaml
```

From a saved trace file (for example, exported from a pmem/core mount):

```bash
nydus optimize \
  --trace-file /tmp/trace.json \
  --parent-bootstrap ./image.boot \
  --bootstrap ./image-ondemand.boot \
  --blob-dir ./blobs \
  --config ./storage.yaml
```

`--parent-bootstrap` is never modified, so you can re-run `nydus optimize` with new traces as workloads change.

## Prefetch scopes

Control background prefetch behavior with `prefetch.scope` in your storage YAML config:

| `prefetch.scope` | Behavior |
| --- | --- |
| `auto` (default) | Prefetches only the ondemand layer when present; otherwise prefetches all blobs |
| `ondemand` | Prefetches only the ondemand layer and leaves backend bandwidth for on-demand reads |
| `all` | Prefetches the ondemand layer first, then priority blobs, then all remaining blobs |
| `none` | Disables background prefetch |

Tune concurrency with `prefetch.concurrent_blob_count` (default `4`) and `prefetch.concurrent_request_count` (default `4`).

Prefetch starts `prefetch.delay` (default `10s`, `0s` for no delay) after the mount, so it does not slow down the containers starting on the host. The ondemand layer is never delayed.

## Preheat all blobs to local cache

`nydus preheat` downloads every blob of an image into `storage.dir` and exits without mounting. Later mounts over the same cache directory serve reads locally.

```bash
nydus preheat \
  --bootstrap ./image.boot \
  --config ./storage.yaml \
  --state-file /run/nydus/preheat-state.json
```

If another `nydus` process is already prefetching a blob into the same cache directory, `nydus preheat` waits on the shared lock instead of downloading twice. If a blob fails, whatever finished stays cached so a retry downloads only the remaining data.

When running with `nydus-snapshotter`, you can trigger preheat on a node over gRPC (`PreheatImage` and `StatPreheatImage` on `/run/nydus-snapshotter/nydus-snapshotter.sock`). See [docs/design/snapshotter.md](../design/snapshotter.md#preheat) for details.
