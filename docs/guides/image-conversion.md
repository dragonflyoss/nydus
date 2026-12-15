# Image conversion

Use `nydusify` to convert whole OCI images against a registry, or `nydus` directly to build and merge local layers.

## Convert an OCI image to Nydus

`nydusify convert` streams each OCI layer straight into `nydus build` and pushes the converted image to the target registry. It does not need root.

1. Make sure `nydus` and `nydusify` are in `PATH` (or pass `--builder /path/to/nydus`).

2. Convert and push an image:

   ```bash
   nydusify convert \
     --source docker.io/library/mariadb:latest \
     --target registry.example.com/library/mariadb:nydus
   ```

   For a local HTTP registry without TLS, add `--target-plain-http` (and `--source-plain-http` if the source is plain HTTP):

   ```bash
   nydusify convert \
     --source docker.io/library/mariadb:latest \
     --target localhost:5000/mariadb:nydus \
     --target-plain-http
   ```

3. Limit to one platform or change compression if needed:

   ```bash
   nydusify convert \
     --source docker.io/library/nginx:latest \
     --target localhost:5000/nginx:nydus \
     --platform linux/amd64 \
     --compressor lz4 \
     --target-plain-http
   ```

## Verify a converted image

`nydusify check` checks the manifest, validates the bootstrap and blob digests, then mounts the Nydus image via FUSE and diffs every file (content, permissions, uid/gid, xattrs, symlinks, device nodes) against the unpacked OCI image.

Because it mounts FUSE and replays OCI ownership, pass `sudo` when comparing both `--source` and `--target`:

```bash
sudo nydusify check \
  --source docker.io/library/mariadb:latest \
  --target localhost:5000/mariadb:nydus \
  --target-plain-http
```

A passing run prints `check passed` and exits `0`.

## Build from local directories and stack layers

`--source` accepts local directories and can be repeated in bottom-to-top order to build a single merged image.

```bash
# Single-layer image from a local directory
nydusify convert \
  --source ./models/llama \
  --target localhost:5000/llama:nydus \
  --target-plain-http

# Stack an existing Nydus base image with two local directories
nydusify convert \
  --source localhost:5000/base:nydus \
  --source ./layer-data \
  --source ./layer-config \
  --target localhost:5000/app:nydus \
  --source-plain-http --target-plain-http
```

Existing Nydus blob layers are reused without re-encoding.

## Convert a Nydus image back to OCI

Pass an `oci-*` compressor (`oci-gzip`, `oci-zstd`, or `oci-tar`) to rebuild a standard OCI image. No root is needed.

```bash
nydusify convert \
  --compressor oci-gzip \
  --source localhost:5000/mariadb:nydus \
  --target localhost:5000/mariadb:oci \
  --source-plain-http --target-plain-http
```

File contents and metadata round-trip, while layer digests change because tar streams are regenerated. Any extra files bundled via `--append-in-bootstrap` are dropped.

## Low-level local layer commands (`nydus`)

Use `nydus` directly when working with local files without a registry.

1. Build a directory or OCI layer tarball into a blob:

   ```bash
   # Single self-contained file (data + bootstrap + blob meta + footer)
   nydus build --blob ./layer.blob /path/to/source-dir

   # Content-addressed store layout (named by SHA256) + standalone bootstrap
   nydus build --blob-dir ./blobs --bootstrap ./layer.boot /path/to/source-dir

   # Stream directly from an OCI layer tarball (gzip or plain tar)
   nydus build --source-type tar --blob-dir ./blobs ./layer.tar.gz
   ```

2. Merge multiple blobs (lower to upper) into one overlaid bootstrap:

   ```bash
   nydus merge --bootstrap ./merged.boot ./blobs/<lower-sha256> ./blobs/<upper-sha256>
   ```

3. Inspect without mounting:

   ```bash
   nydus check --blob ./layer.blob
   nydus check --bootstrap ./merged.boot --blob-dir ./blobs
   ```

4. Export a blob back to an OCI layer tar stream:

   ```bash
   nydus export ./layer.blob --output ./layer.tar
   ```

## Choosing a compressor

| `--compressor` | Layout | Typical use | Kernel requirement (native mount) |
| --- | --- | --- | --- |
| `zstd` (default) | Chunk groups | Best ratio for registry and P2P lazy loading | Any (daemon decodes) |
| `lz4` | Chunk groups | Faster decode, lower CPU on reads | Any (daemon decodes) |
| `none` | Chunk groups | Uncompressed chunk groups | Any |
| `erofs-lz4` | Native EROFS | Block-device cache disks (e.g. EBS), direct kernel mount | Linux 6.1+ |
| `erofs-zstd` | Native EROFS | Native EROFS with smaller disk footprint | Linux 6.10+ |
| `erofs-none` | Native EROFS | Uncompressed native EROFS device | Linux 5.15+ |

For block-device deduplication (such as 2 MiB EBS dedup), pair `erofs-lz4` or `erofs-zstd` with `--erofs-data-alignment 2mib`.

For all flags and format details, see [docs/design/nydus.md](../design/nydus.md#cli-contract).
