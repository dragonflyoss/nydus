# Nydus Design

Current contract for Nydus v3. Start at the
[documentation index](../README.md) for the EROFS format and
transport guides.
The private `.blob.meta` and footer layouts carry no version: compatibility is
decided by feature bits, and older development layouts are unsupported.

## Status

This document describes the current nydus artifact model, blob meta format and
runtime read path.

The user-facing commands are:

- `nydus build`
- `nydus export`
- `nydus check`
- `nydus merge`
- `nydus optimize`
- `nydus preheat`
- `nydus fuse`
- `nydus ublk` (with the optional `ublk` feature)
- `nydus uffd` (with the optional `uffd` feature)
- `nydus fanotify` (with the optional `fanotify` feature)
- `nydus nbd` (with the optional `nbd` feature)

The merge implementation focuses on metadata overlay, blob-id preservation and
OCI whiteout handling. The build and runtime paths use the embedded blob meta
region as the canonical map from logical EROFS external-device addresses to
encoded ranges in the stored data region.

## Goals

- Use one user-visible `blob` artifact as the primary layer output.
- Allow an optional standalone `bootstrap` artifact for remote metadata-only use.
- Make `fuse` support either a direct blob path or a bootstrap plus blob-dir.
- Persist a stable blob identifier inside bootstrap metadata.
- Keep EROFS file chunk indexes logical and map a block to its compression chunk
	group in O(1): groups tile the address space back to back, and a small
	ChunkGroupIndexTable names the group with a direct lookup and one compare,
	so no index is derived at open and no lookup scans.
- Support compressed blob data while preserving a plain decoded cache artifact
	for EROFS compatibility and repeated reads.

## Non-goals

- Preserve on-disk compatibility with earlier Nydus image formats (RAFS v5/v6).
- Lazily load native `erofs-*` layers through the nydus daemons: they are
	block-device artifacts the kernel mounts directly.
- Rework the full EROFS on-disk layout to match every upstream variant.

## Kernel Compatibility and Format Limits

The generated FS version 7 bootstrap targets upstream Linux 5.16 EROFS
metadata with 4 KiB blocks, using CHUNKED_FILE and DEVICE_TABLE incompat
features. It does not use 48BIT addresses or compact-inode time deltas.
This is a metadata baseline, not a claim that every mount transport works on
Linux 5.16. Kernel configuration, vendor backports, architecture and page size
also matter; the minimum-version validation environment is x86_64 with 4 KiB
pages.

| Capability or path | Upstream requirement | Reason |
| --- | --- | --- |
| Extended 64-byte inode | 4.19 staging, supported in formal EROFS 5.4 | Stores full per-inode timestamps and wider ownership/size fields |
| Chunk-based regular files | 5.15 | Interprets chunk indexes rather than a contiguous file extent |
| Bootstrap with explicit extra block devices | 5.16 | DEVICE_TABLE and `device=` support resolve the referenced decoded data devices |
| Flattened NBD, ublk, or PMEM image | 6.4 | flatdev maps logical extra devices into the primary device using mapped block addresses; the ublk driver itself first appeared in 6.0 |
| Nydus FUSE | No kernel EROFS requirement | Nydus parses metadata in userspace; FUSE support is still required |
| Fanotify-backed EROFS | 6.15+ and the mode's kernel configuration/capabilities | Pre-content fanotify events service on-demand data before kernel reads |

For PMEM/RunD, the EROFS requirement applies to the guest mounting the device.
Host UFFD, PMEM and device prerequisites are separate. Linux 5.16 native tests
must use explicit decoded extra devices, not the flattened single-device path.
Compressed Nydus full blobs are not raw EROFS extra devices.

Each bootstrap or decoded external device has at most `u32::MAX` blocks:
`(2^32 - 1) * 4096 = 17,592,186,040,320` bytes, or **16 TiB minus 4 KiB**.
This is not a compressed-blob size limit or a global limit on the sum of layers.
Each device's mapped start is independently limited to `u32::MAX` blocks,
including after alignment. A representable mapped start plus device size may
exceed 32 bits; range calculations remain checked in 64 bits.

Ordinary chunk addresses range from `0` through `0xfffffffe`. The low-word
value `0xffffffff` denotes a hole; unused high fields are zero. Constructors,
writers and bootstrap layout reject unrepresentable values instead of
truncating them or enabling newer features. Readers reject 48BIT and
unsupported chunk formats. A failed build does not finalize its output or
write success sidecars; bytes already written to a direct file/FIFO may remain.

Compact inodes use exactly the superblock's shared timestamp. Build, merge and
optimize choose the most frequent mtime among distinct output inodes with zero
nanoseconds that otherwise fit compact size, ownership and link-count fields.
Ties choose the smallest seconds value; no candidates yields zero. Selection
uses the final flattened tree, so hidden lower-layer inodes do not vote.
With `fixed_nsec = 0`, any inode with different
seconds or nonzero nanoseconds uses the extended format before layout is
allocated. Build, merge, optimize and export preserve full timestamps, except
for the existing intentional normalization of the source root to zero. Reserved
compact time bytes are zero on output and are never decoded as a time delta.

A non-inline symlink does not require an extended inode by itself: both header
formats store its checked 32-bit data-block address. Header selection still
respects size, ownership, link count and timestamp constraints; inline capacity
uses the selected header size together with xattrs.

No compatibility with older development images is retained. Rebuild affected
images and derived caches when the format changes; there is no format guessing,
legacy decoder or migration fallback. Later upstream 48BIT and compact-time
extensions first appeared in 6.15 and are deliberately not used here. The later
extra-device high-field repair is likewise not a minimum-version dependency.

Version references:

- [Linux 4.19 staging inode layout](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v4.19/drivers/staging/erofs/erofs_fs.h)
- [Linux 5.4 inode layout](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v5.4/fs/erofs/erofs_fs.h)
- [Linux 5.15 chunk format](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v5.15/fs/erofs/erofs_fs.h)
- [Linux 5.16 device table](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v5.16/fs/erofs/super.c)
- [Linux 6.4 flatdev mapping](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v6.4/fs/erofs/data.c)
- [Linux 6.15 compact time decoding](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v6.15/fs/erofs/inode.c)
- [Extra-device high-field repair](https://github.com/torvalds/linux/commit/63c2f06198ca7513433f1c92f2c654869d72417e)

The native metadata gate is the kernel e2e suite (`make e2e E2E_PKG=./kernel/...`,
`tests/e2e/kernel`), with root, EROFS, loop devices, util-linux and
erofs-utils available. It mounts every native layout and merged native
images with the kernel EROFS driver and compares them with the source tree
and with the FUSE reader; the build suite runs fsck.erofs on every layout.
A missing prerequisite skips locally and fails in CI (`CI=true`).

## Crate Architecture

The Rust side is a workspace of eight crates. The split exists to encode
one distinction in the crate graph itself: the **data plane** (moving and
caching blob bytes) versus the **control plane** (assembly, configuration,
services). Data-plane crates return `io::Result` end-to-end so the original
`errno` survives all the way to the kernel; control-plane crates use the
structured `nydus_error::Error`. Because `nydus-backend` and `nydus-storage`
do not depend on `nydus-error`, reaching for the wrong error type on the
data plane is a compile error, not a review comment.

```
                        ┌───────────┐
                        │   nydus   │  services + CLI (binary)
                        └─────┬─────┘
                              │
                        ┌─────▼─────┐
                        │nydus-core │  image runtime facade
                        └─┬───┬───┬─┘
              ┌───────────┘   │   └───────────┐
        ┌─────▼──────┐ ┌──────▼──────┐        │
        │nydus-config│ │nydus-storage│        │
        └──┬──────┬──┘ └──┬───────┬──┘        │
           │      │       │       │           │
           │  ┌───▼───────▼───┐   │           │
           │  │ nydus-backend │   │           │
           │  └───┬───────┬───┘   │           │
     ┌─────▼───┐  │   ┌───▼───────▼───┐       │
     │  nydus- │  │   │nydus-telemetry│       │
     │  error  │  │   └───────────────┘       │
     └────┬────┘  │                           │
          │  ┌────▼─────────────────────────┐ │
          └─▶│         nydus-format         │◀┘
             └──────────────────────────────┘
```

Dependencies point strictly downward; the arrows above are the complete
inter-crate dependency set, enforced by each `Cargo.toml`.

| Crate | Plane | Role | Errors |
| ----- | ----- | ---- | ------ |
| `nydus` | boundary | The five mount services (`fuse/`, `fanotify/`, `nbd/`, `ublk/`, `uffd/`), the build/optimize/check/export pipelines, and the CLI binary | each service's `core.rs` converts `Error` ↔ `errno` explicitly |
| `nydus-core` | both | Image runtime facade: `NydusCore`, `ErofsReader`, path walk (`entry`), flattened device view (`extent`), blob table (`blob`) | `Error` for assembly/queries, `io::Result` on the read path |
| `nydus-config` | control | Loads the YAML config file and converts it into the plain config structs owned by the crates below | `Error` |
| `nydus-storage` | data | Local cache and reuse: `LocalBlobCache` (chunk group decode, CRC, on-demand fill), `BlobCaches`, chunk group ready-bitmaps, prefetch, access tracing | `io::Result` only |
| `nydus-backend` | data | Where bytes come from: `Registry` (OCI distribution), `Local` (directory), Dragonfly P2P via SDK or HTTP proxy | `io::Result` only |
| `nydus-format` | neutral | Single source of truth for on-disk layouts: `erofs/` structures, the nydus blob format (`blob/`), byte-level utils | own `FormatError`, wrapped by each plane |
| `nydus-error` | control | The error contract: `Error`, chain-printing `report()`, `Context` | — |
| `nydus-telemetry` | leaf | Metrics and feature-gated logging setup; depends only on `nydus-config`, whose `ReadKind` it maps to a label value, so every layer can record without cycles | — |

`nydus-format` stays neutral by mirroring the error shape: its `FormatError`
carries the same context-chain design, the data plane wraps it into
`io::Error`, and the control plane converts it via
`From<FormatError> for Error` with the message text preserved verbatim.

Naming follows a gradient that tells the reader which layer a type belongs
to: `Erofs*` / `Blob*` names (in `nydus-format`) are zero-copy on-disk
views, `Raw*` names are minimally parsed lifetime-free forms, and bare
names (`BlobInfo`, `DirEntry`) are the owned user-facing API.

Each mount service in the `nydus` crate follows the same file pattern:
`core.rs` (kernel-independent logic and the `Error` ↔ `errno` boundary),
`proto.rs` (wire/ABI encoding), `service.rs` (event loop), and `mount.rs`.

`nydusify` (Go, outside the workspace) converts, checks, and optimizes
whole OCI images against a registry. It shares no code with the Rust side;
the image format and the registry protocol are the only contracts between
them.

## Runtime Thread Model

The data-plane APIs are synchronous. A thread that calls `ErofsReader`,
`NydusCore`, `Blobs`, or `Backend` remains responsible for that operation
until it completes. The layers below may use helper threads for remote I/O or
explicit prefetch, but they do not turn an ordinary read into a detached task.
This means frontend concurrency is also read concurrency: for example, a FUSE
worker that misses the cache stays blocked until the chunk group has been
fetched, decoded, verified, and stored. Concurrent callers that miss the same
chunk group are coalesced by the cache's per-group claim/wait state rather than
downloading it more than once.

### Backend thread pools

`Backend` itself does not own a general-purpose thread pool. The local
backend performs file I/O directly on the caller. Remote registry and
Dragonfly HTTP backends bridge their synchronous methods into one Tokio
multi-thread runtime, on-demand and prefetch reads alike; the two kinds are
told apart by the `read_*` and `prefetch_*` methods they enter, their retry
policy and the Dragonfly priority they carry, not by the threads that drive
their sockets:

| Pool | Size | Lifetime and work |
| ---- | ---- | ----------------- |
| Async workers | Tokio's default, one per CPU | Those of the runtime whose handle the registry backend is given, else of a default runtime created with the backend and retained for its lifetime. Each request future is spawned onto the runtime; the workers drive it, HTTP sockets, timers, connection-pool futures and the task that streams a range to its reader while the synchronous frontend caller waits for the result. Once the runtime is shut down, a read fails with an error. |
| Blocking workers | Tokio's default | Created by Tokio on demand for blocking DNS resolution (`getaddrinfo`) and released when idle. Blob reads, decompression, verification, and cache writes do not run in this pool. |

`nydus_backend::Backend::new(config, metrics, runtime)` takes the
`tokio::runtime::Handle` a registry backend runs its requests on and the
`Metrics` every read records into. Without a handle the registry backend
builds a default runtime of its own with tokio's default thread counts. A
`nydus` command builds one runtime when its backend is a registry, a daemon
only after it registered its termination signals, and passes the handle
down; with a local backend it builds none. An embedder passes the handle of
its own runtime to `NydusCore::new`, so its cores share one runtime. That
runtime must be multi-thread with I/O and timers enabled: a current-thread
runtime drives its sockets and timers only inside `Runtime::block_on`, so
the registry backend rejects its handle. A local backend uses no runtime.

### `nydus-core` API

`nydus-core` has no request executor or implicit read pool. Construction,
metadata lookup, path walking, range probing, and on-demand fetch all execute
synchronously on the calling thread. Callers choose the concurrency model by
calling the shared `NydusCore`/`ErofsReader` from their own FUSE, NBD, ublk,
fanotify, UFFD, or VMM workers. Internal locks protect shared lazy state and
serialize publication of a chunk group without serializing unrelated groups.

The exception is configured prefetch. `NydusCore::new` starts one detached
`nydus_prefetch` coordinator when `prefetch.scope` is not `none`. Depending on
the scope and image, that coordinator creates transient cache-open and fetch
worker pools, each bounded by `prefetch.concurrent_blob_count`. Under ondemand
prefetch the two pools can overlap, so this setting is a per-pool concurrency
bound rather than a total thread cap. These workers are joined by the
coordinator. The core keeps a stop flag rather than a join handle: dropping it
requests a cooperative stop, so teardown does not wait for an in-flight
backend request. The standalone FUSE path builds `ErofsReader` directly and
starts the same prefetch workflow after mounting; its prefetch threads are
independent of the FUSE request workers.

### Nydus FUSE

`nydus fuse` sets `fuser::Config::n_threads` from the hidden `--threads`
option (or `NYDUS_FUSE_THREADS`). The default is the host's available
parallelism clamped to 4 through 16. `fuser` then creates:

- one `fuser-bg` session thread, which owns the background session and waits
	for its event loops; and
- exactly `n_threads` `fuser-N` request threads. Each thread reads from its
	cloned FUSE file descriptor and executes the corresponding `ErofsFs`
	callback synchronously. There is no additional callback queue or I/O pool.

Consequently, at most `n_threads` FUSE callbacks can run at once, and a cold
read occupies one of those workers while the synchronous cache/backend path
completes. Metadata requests and cache hits use the same workers. The FUSE
service also creates two lifecycle threads which are not request workers:
`nydus_fuse_signal` waits synchronously for termination signals, while
`nydus_fuse_controller` owns unmount and session join. The command's main
thread waits for the controller result.

Optional facilities add their own independent threads: enabled prefetch uses
the model above, the metrics API server runs a current-thread Tokio runtime on
one dedicated OS thread, the service watchdog keep-alive runs on one
`nydus_watchdog` thread when a service manager enables it, and non-blocking
tracing writers have their own drain workers. None of these increases FUSE
callback concurrency. On non-Linux
platforms, `fuser` supports only one request thread and rejects a larger
`n_threads` value.

## CLI Contract

### Image layouts

Nydus uses three on-disk layouts:

- **Single-file image (`--blob`)** — one self-contained full blob:
	`[data | bootstrap | blob meta | footer]`. Path-addressed: the consumer
	opens the file you name. Used for transport, piping (the path may be a
	FIFO), inspection (`nydus check --blob`) and export (`nydus export`).
- **Store layout (`--bootstrap` + `--blob-dir`)** — a standalone bootstrap
	file plus a content-addressed store directory. Each blob in the store is a
	full blob named by its own SHA256; the bootstrap is the entry point whose
	EROFS device table records those SHA256s. Mounts resolve blobs as
	`bootstrap device slot -> digest -> <store>/<digest>`. Because names are
	digests, writes are atomic (temp file + rename), identical blobs
	deduplicate, and many images can share one store. A store can be populated
	before its bootstrap exists: per-layer builds write blobs first and
	`nydus merge` derives the merged bootstrap afterwards.

- **Staging layout (`--staging-dir`)** — a provisional bootstrap, decoded
  blob data, and a chunk group table (`staging.boot`, `staging.data`,
  `staging.meta.json`). Use `nydus pack` to produce the encoded blob and final
  bootstrap. The provisional bootstrap is not mountable.

### Build

`nydus build <--blob <BLOB>|--blob-dir <BLOB_DIR>> [OPTIONS] <SOURCE>`

The `nydus build` command builds a source into the nydus EROFS format, in
either encoded image layout: `--blob` writes the single-file image, `--blob-dir`
deposits the full blob into a store (see Image layouts above), and
`--bootstrap` additionally emits the standalone metadata-only entry point.
The source is a directory (`--source-type dir`, the default) or one OCI layer
tarball (`--source-type tar`), see [Sources](#sources) below. The reverse
direction — turning a nydus full blob back into an OCI layer tar stream — is
`nydus export` (see below).

Current CLI help:

```bash
nydus build -h
Build a nydus filesystem image

Usage: nydus build [OPTIONS] <--blob <BLOB>|--blob-dir <BLOB_DIR>> <SOURCE>

Arguments:
	<SOURCE>  Specify the source to build the nydus image from: a directory (--source-type dir) or one OCI layer tarball, gzip or plain (--source-type tar)

Options:
	--source-type <SOURCE_TYPE>
		Specify the source type. tar stream-converts one OCI layer tarball: file data is written to the blob as the tar is read, no rootfs is staged on disk, and whiteout entries are kept for the merge subcommand [env: NYDUS_BUILD_SOURCE_TYPE=] [default: dir] [possible values: dir, tar]
	--blob <BLOB>
		Specify the file path to save the image as a single self-contained full blob; if the path is an existing FIFO the blob is streamed into it [env: NYDUS_BUILD_BLOB=]
	--blob-dir <BLOB_DIR>
		Specify the content-addressed store directory to save the full blob into, named by its SHA256, so mounts resolve it through the bootstrap and images share the store [env: NYDUS_BUILD_BLOB_DIR=]
	--erofs-data-alignment <EROFS_DATA_ALIGNMENT>
		With an erofs-* compressor, start files of at least this size on this boundary of the layer data (a power of two multiple of 4KiB), so block-level dedup and snapshots of the volume see identical files at stable offsets, e.g. 2mib for cloud disks deduplicating at 2MiB; 0 (the default) packs files back to back [env: NYDUS_BUILD_EROFS_DATA_ALIGNMENT=] [default: 0]
	--bootstrap <BOOTSTRAP>
		Specify the file path to save the standalone bootstrap: the store layout's entry point, whose device table records each blob's SHA256 [env: NYDUS_BUILD_BOOTSTRAP=]
	--chunk-size <CHUNK_SIZE>
		Specify the file chunk size (a power of two, >= 4KiB, and 4KiB-aligned; default 2MiB) for the chunk-based layouts (none, zstd, lz4, erofs-none). Chunk groups are sized independently by --chunk-group-minimum-size: when the chunk size is smaller, full chunks are packed together. It does not apply to erofs-lz4 and erofs-zstd, whose files are pclusters. The value needs to be set with human readable format, for example: 256kib, 1mib, 2mib [env: NYDUS_BUILD_CHUNK_SIZE=]
	--chunk-group-minimum-size <CHUNK_GROUP_MIN_SIZE>
		Specify the chunk group minimum size (a power of two between 4KiB and 512MiB; default 2MiB, independent of the chunk size): every chunk group but the last of a blob spans at least this much, the granularity a content-addressed cache deduplicates at. A chunk of at least this size is a group of its own, so its compressed bytes are one frame the cache can serve by the chunk's digest alone; smaller chunks, including full chunks when the chunk size is below this minimum, are packed in order into shared groups spanning one to four times it, closed at content-defined boundaries so that near-identical images share their packs. Larger values mean fewer, larger objects and slightly better compression, smaller ones less retransmission when a few files change between image versions. It does not apply to the erofs-* compressors. The value needs to be set with human readable format, for example: 256kib, 1mib, 2mib [env: NYDUS_BUILD_CHUNK_GROUP_MINIMUM_SIZE=]
	--compressor <COMPRESSOR>
		Specify the data layout and compression. zstd, lz4 and none build chunk groups the nydus daemon fetches on demand and decodes, described by the blob meta. The erofs-* values instead build a native EROFS layer without blob meta: the full blob's data region is the raw layer device, so the store file serves as a device= of a kernel block-device mount and the nydus daemons never fetch it on demand. erofs-none stores the chunks uncompressed at their block addresses; erofs-lz4 and erofs-zstd compress file data into native LZ4 or zstd pclusters the kernel decompresses (64KiB pclusters, files up to 64KiB packed into the shared fragment inode; kernel mounts need 6.1+ for erofs-lz4 and 6.10+ for erofs-zstd). --digester does not apply to the erofs-* values [env: NYDUS_BUILD_COMPRESSOR=] [default: zstd] [possible values: none, zstd, lz4, erofs-none, erofs-lz4, erofs-zstd]
	--digester <DIGESTER>
		Specify the digest algorithm recorded in the blob meta, one BLAKE3 digest per chunk group over its chunks back to back, for a large chunk its content digest; "none" records no digests and skips hashing, for content already verified upstream [env: NYDUS_BUILD_DIGESTER=] [default: blake3] [possible values: blake3, none]
	--blob-id <BLOB_ID>
		Name the blob with this 64-hex id (e.g. the OCI layer digest) instead of its SHA256, skipping the data and full-blob hashing; with --blob-dir an existing entry of that name is replaced. Only local stores resolve such blobs (the id is the file name under --blob-dir); a registry serves blobs by their real digest [env: NYDUS_BUILD_BLOB_ID=]
	--exclude <EXCLUDE>
		Specify the absolute or current-working-directory-relative paths to exclude. May be specified multiple times. Entries inside the source tree are omitted from the blob and the resulting filesystem tree entirely
	-l, --log-level <LOG_LEVEL>
		Specify the logging level [trace, debug, info, warn, error] [env: NYDUS_BUILD_LOG_LEVEL=] [default: info]
	-h, --help
		Print help (see more with '--help')
```

Current implementation notes:

- Exactly one of `--blob` or `--blob-dir` is required (enforced at parse time).
- `--bootstrap` is optional and emits a standalone metadata-only artifact.
- `--chunk-size` defaults to `2MiB`, accepts human readable sizes (e.g. `4kib`,
	`1mib`) or plain byte counts, and sets the unit files are split into
	*chunks* at for the EROFS chunk indexes (a file of at most the chunk size
	is one chunk). A chunk is a blob meta *chunk group* of its own only
	when it reaches `--chunk-group-minimum-size`; smaller chunks are packed
	together, including full chunks when the chunk size is below the group
	minimum. Groups, not file chunks, are the unit of compression, on-demand
	fetch and cache readiness; see [Chunk groups](#chunk-groups).
	The chunk size must be a power of two of at least 4 KiB.
- `--chunk-group-minimum-size` is the one grouping knob: every chunk group
	but the last of a blob spans at least this much address space, so it is
	the granularity a content-addressed tier (a P2P cache deduplicating by
	digest) indexes at. A chunk of at least the minimum is a group of its
	own, so its compressed bytes are one frame the cache can locate and serve
	from the chunk's digest alone; smaller chunks are packed in order until
	the pack spans the minimum, at content-defined boundaries, and packs span
	at most four times it (~1.6× on average in the measured default sample). It defaults
	to `2MiB` independently of the chunk size: passing only
	`--chunk-size 256kib` packs full 256 KiB chunks into larger groups, and
	nothing but a blob's last group spans under 2 MiB. Lowering the minimum
	trades object count and compression ratio for
	retransmission: in a historical sweep of three swebench sibling images
	(order 4021, 3947, 4182; 20 unique layers built independently with zstd
	and 2 MiB chunks; additional compressed bytes keyed by group digest),
	what the 2nd / 3rd image add with a 2 MiB minimum is
	15.1 / 29.7 MiB of new groups from 1664 groups, 1 MiB 10.7 / 21.3 MiB
	from 2409, 512 KiB 9.1 / 19.9 MiB from 3583, and 64 KiB 5.4 / 10.8 MiB
	from 13945 (against ~200 MiB of new layers and a ~10 MiB floor for
	per-chunk dedup), while the blobs grow 1.7%, 3.1% and 6.0% over the
	2 MiB default, because compressing small files in small groups costs
	ratio. These are sample-specific results, not a guaranteed reduction
	for other images; the original temporary benchmark artifacts are not
	distributed with this repository. The minimum
	must be a power of two between 4 KiB and 512 MiB, and may exceed the
	chunk size. Build records it as `bytes_per_chunk_group_index`; the file format does
	not store the writer's large-chunk threshold. Readers validate group spans
	against the index span.
- A repeated large chunk is stored once (see [Chunk dedup](#chunk-dedup)).
- `--blob <path>` stores the full blob at `<path>` and a standalone blob meta
	copy at `<path>.blob.meta`. If `<path>` already exists and is a FIFO, build
	writes the full blob stream to that FIFO instead of creating a regular file.
- `--blob-dir` stores the full blob under `<blob-dir>/<full_blob_sha256>` and a
	standalone blob meta copy under `<blob-dir>/<full_blob_sha256>.blob.meta`.
- `--compressor zstd` (or `lz4`) compresses each chunk group on its own. If
	the compressed group is larger than 70% of its payload, the group is
	stored uncompressed and its blob_meta entry has `compressed_size == uncompressed_size`
	(its chunks then sit at their dense offsets).
- `--compressor none` writes every chunk group uncompressed.
- `--exclude <path>` omits paths inside the source tree from the blob and the
	resulting filesystem tree entirely. It accepts absolute or
	current-working-directory-relative paths and may be repeated.
- Build prints one `Blobs` section grouped by `Blob N` with `blob_index`,
	`data_blob_digest`, `full_blob_digest`, `max_bytes_per_chunk_group`,
	`bytes_per_chunk_group_index`, `chunk_group_count`,
	`chunk_count`, `chunk_digester`, `chunk_compressor`, payload/compressed/
	uncompressed totals, and full blob region offsets and block counts.

#### Sources

- `--source-type dir` (default) walks a directory tree. Whiteouts present in an
	unpacked layer directory (OCI `.wh.` files or overlayfs character devices)
	are stored as they are; `nydus merge` applies them.
- `--source-type tar` stream-converts exactly one OCI layer tarball. The source
	is sniffed for the gzip magic and may be plain tar or gzip, and it may be a
	FIFO: nothing is seeked, so a layer can be piped in as it downloads. File
	data is chunked into the blob the moment each tar entry is read and only the
	directory tree (names, attributes, chunk indexes) is kept in memory, so no
	rootfs is ever unpacked to disk. Hardlinks resolve to the already seen
	target, PAX `SCHILY.xattr.*` records become EROFS xattrs, and `.wh.`
	whiteout entries are kept as empty regular files for `merge`. The result is
	one single-layer image per tarball; stack the layers with `nydus merge`.
	Entry types nydus cannot represent (GNU sparse, volume headers) fail the
	build rather than being dropped silently.
- `--exclude` applies to directory sources only.

#### Build speed knobs

The default build hashes every chunk with BLAKE3 and the output with SHA256
(data region, full blob). Two flags trade those guarantees for speed when the
caller already trusts the content:

- `--digester none` records no digests and skips BLAKE3 (by default every
	chunk is hashed and every chunk group gets one digest). The blob meta
	header then carries no digester bit and an empty digest table; packs then
	close only when they span four times the chunk group minimum size, since
	no digest
	marks a boundary. Mounts verify digests only for groups a restart left
	unconfirmed in the cache; otherwise they name content for
	content-addressed caches. `nydus check` reports the digester.
- `--blob-id <64-hex>` (optionally prefixed `sha256:`) names the blob up front,
	e.g. with the OCI layer digest, and skips both SHA256 passes. The id is
	written to the device slot tag, used as the file name under `--blob-dir`
	(replacing an existing entry) and reported as both digests. Because it is
	not a digest of the bytes, only local stores can resolve such a blob by
	name; a registry serves blobs under their real digest, so do not use
	`--blob-id` for images that will be pushed. `nydus check` reports these
	slots as `named` and unverified.
- `sha2` is built with its `asm` feature (SHA2 instructions on aarch64) and
	gzip layers are inflated by zlib-ng.

#### Chunk groups

Chunk groups do not store the padded address space byte for
byte. Every regular file is cut into *chunks* of at most `--chunk-size`
bytes, each chunk starts on its own 4KiB block of the address space the
EROFS chunk indexes point into (so the bootstrap, DAX and the 5.16+ kernel
requirement are exactly as before), but the encoded stream carries the
chunks' bytes back to back, without the tail-block padding after each file
(see [Blob meta region layout](#blob-meta-region-layout)):

- Chunk groups tile the address space back to back: group `i` starts at
	the block where group `i - 1` ends (`uncompressed_block_offset` in ChunkGroupTable) and
	spans exactly its chunks' blocks, each chunk whole and on its own 4 KiB
	block boundary, so the address space is as large as the block-padded
	data and nothing else. Tail-padding overhead depends on the file-size
	distribution; the layout introduces no fixed-size group slots. A
	chunk of at least the *chunk group minimum size*
	(`--chunk-group-minimum-size`: 2 MiB by default, independent of the chunk
	size) is a group of its own:
	its encoded bytes are one frame, addressable by the chunk's digest.
	Smaller chunks, including full chunks when the chunk size is below the
	minimum, are packed in order into shared
	groups built around the same minimum size. The builder keeps one pack open and closes it at
	content-defined boundaries: once the pack spans the minimum it closes
	after any chunk whose BLAKE3 digest ends in six zero bits (one chunk in
	64), once it spans twice the minimum after any chunk whose digest ends in
	five zero bits (one in 32), and a chunk that would take it past four
	times the minimum closes it regardless. Digest marks depend on the chunk
	content, but accepting a mark also depends on the accumulated pack span.
	Shared marks help near-identical inputs resynchronise after a change, so
	identical packs can share content-addressed cache entries. This is not
	guaranteed: the minimum, target and forced span boundaries can keep cuts
	misaligned. Packs span 1–4× the minimum, except the final pack may be smaller.
	With `--digester none`, a pack closes when full or before the next chunk
	would exceed four times the minimum. Groups are emitted in
	index order; a chunk's block address is only known once its group
	closes, so the builder resolves the inode chunk indexes when the data
	region is complete, before the bootstrap is rendered.
- Every group but the last covers at least the `bytes_per_chunk_group_index` recorded in
	the blob meta (the chunk group minimum size, 2 MiB by default: a large
	chunk is at least that, and so is a closed pack). ChunkGroupIndexTable
	has one four-byte entry per `bytes_per_chunk_group_index` (four bytes per 2 MiB by default),
	and locates a group by direct indexing and at most one forward correction (see
	[Blob meta region layout](#blob-meta-region-layout)).
- The group is the unit of compression, of an on-demand read (see
	[Bootstrap plus blob-dir mount](#bootstrap-plus-blob-dir-mount)), of
	cache readiness and of the ondemand blob `nydus optimize` assembles: a
	reader decodes whole groups; `storage.fetch_size` can include neighboring
	groups in the same backend read.
- An all-zero chunk-sized chunk (a hole) is not stored at all and gets the
	EROFS null chunk index.
- On fill the daemon writes a decoded group back onto its blocks of the
	padded address space (gathering the chunks into `pwritev` runs), so the
	cache file, `read_at` and the pmem/DAX extents are a mirror of the address
	space; only the fetch side sees the dense stream.
- The blob meta records one 24-byte entry per group (compressed offset,
	start block, first chunk index, payload size, crc32c), one four-byte length
	per stored chunk (including a large chunk)
	and one 32-byte BLAKE3 digest per group over the group's chunks back to
	back, for a large chunk its plain content digest (see
	[Chunk group digest](#chunk-group-digest); no digests with
	`--digester none`).

The chunk size therefore trades compression and table size against read
granularity: larger groups compress a run of small files better and need
fewer entries, smaller groups let a read of one small file fetch and decode
less and let the ondemand blob copy less around the recorded chunks. The
on-demand fetch size (`storage.fetch_size`) is independent of it and is
the read-ahead knob. `nydus check` reports the group, chunk, digest and
redirect counts and the payload size per blob.

#### Chunk dedup

A repeated large chunk is stored once per blob and fetched once per image. The
match is the chunk group digest alone, with no byte comparison.

- Build: a large chunk whose BLAKE3 digest repeats an earlier large chunk of the
	same blob takes the first copy's placement. Its EROFS chunk index points at
	the first copy's blocks, and no chunk group is written for it. Packed chunks
	keep their copies, so the content-defined group boundaries of similar images
	stay aligned. A build with `--digester none` or an `erofs-*` compressor
	stores every chunk. The build summary reports the deduplicated chunks as
	`DEDUPED CHUNK COUNT` and `DEDUPED CHUNK BYTES`.
- Merge: a large chunk of an upper layer whose one-chunk group digest matches a
	lower layer's has its chunk indexes point at the lowest copy. A repeat
	within one layer keeps the copy its build left. z_erofs layers, raw device
	layers and blobs without chunk group digests keep every copy. Merge changes
	only the emitted bootstrap; the source blobs keep every copy.
- Runtime: an on-demand read fetches the chunk group its chunk index names, so
	a repeated large chunk is fetched and cached once. Prefetch streams whole
	blobs and does not follow chunk indexes. Without an ondemand blob,
	`prefetch.scope=auto` resolves to `all` and also pulls the copies a merge
	left in the source blobs, so `nydus_cache_bytes{status="uncached"}` can stay
	above zero for copies nothing reads. An optimized image resolves `auto` to
	`ondemand` and streams the ondemand blob, which holds one copy per recorded
	chunk group (see [Blob prefetch](#blob-prefetch)).

#### Native EROFS output

`--compressor erofs-none`, `erofs-lz4` or `erofs-zstd` switches the data
region from chunk groups to a native EROFS layer device: the
bytes the kernel reads at offset 0 of a `device=` of a block-device mount.
`erofs-none` writes the chunks uncompressed at their block addresses (the
padded address space itself, tail padding included); `erofs-lz4` and
`erofs-zstd` build a z_erofs layer, see [z_erofs Layers](#z_erofs-layers). All
three work with both source types and with both image layouts: the output is
still a full blob, `--blob-dir` deposits it under its SHA256 and `--bootstrap`
optionally emits the standalone bootstrap, exactly like a chunk-based build.

A native full blob is `[layer data][bootstrap][footer]`: it carries **no blob
meta** and no `.blob.meta` sidecar, and the footer sets the `RAW_DEVICE`
incompat flag with a zero blob meta block count. There is no lazy loading of
native layers: the nydus daemons never fetch them on demand from a registry
(the registry backend rejects them), `nydus optimize` refuses them, and a
mount reads them as-is from a local store or, through the kernel, from the
block device. `--chunk-size` cuts `erofs-none` files; `--erofs-data-alignment`
(default `0`) aligns large files inside the layer data for block-level dedup;
`--digester` describes the chunk-based blob and is ignored.

### Export

`nydus export <BLOB> [-o <path>]`

A nydus full blob is self-describing: it carries the filesystem tree, the chunk
data and the footer of exactly one layer. Exporting it back into an OCI layer
tar stream therefore needs nothing but that one file — no merged bootstrap, no
lower layer, no storage backend, and no on-demand fetching.

Current CLI help:

```bash
nydus export -h
Export a nydus image as an OCI layer tar stream

Usage: nydus export [OPTIONS] <SOURCE>

Arguments:
	<SOURCE>  Specify the nydus full blob to export the OCI layer tar stream from

Options:
	-o, --output <OUTPUT>
		Specify the file path to save the exported tar stream (defaults to stdout) [env: NYDUS_EXPORT_OUTPUT=]
	-l, --log-level <LOG_LEVEL>
		Specify the logging level [trace, debug, info, warn, error] [env: NYDUS_EXPORT_LOG_LEVEL=] [default: info]
```

The exporter walks the embedded EROFS tree from the root inode and emits one
tar entry per inode, streaming file data straight out of the blob:

- Mode, uid, gid, size, rdev and mtime come from the inode. A non-zero
	sub-second mtime is emitted as a PAX `mtime` record.
- Extended attributes become PAX `SCHILY.xattr.*` records. The internal
	`trusted.nydus.*` attributes are dropped: they only drive the nydus runtime.
- Hard links reuse the first path visited. That entry is a regular file and
	every later path for the same inode becomes a tar hard link pointing at it.
- Symlink targets are written byte for byte, `.` components and repeated
	slashes included.
- Sockets cannot be represented in tar and are skipped with a warning.
- OCI whiteouts need no special handling. The tar builder retains `.wh.*` markers
	verbatim when it builds a layer, so they are ordinary inodes in the blob and
	round-trip as ordinary tar entries.

Current implementation notes:

- `<SOURCE>` must be a regular file, because the blob is memory-mapped.
- Without `--output` the tar goes to stdout; logging always goes to stderr,
	so the stream stays clean for piping.
- Entries follow EROFS directory order, which is sorted by name, so the output
	is deterministic for a given blob.
- The rebuilt tar is not a byte-for-byte copy of the layer the blob was built
	from: framing details such as the tar flavor and entry ordering are not
	recorded in the image. Content and metadata round-trip, the layer digest does
	not.

```bash
# Inspect a layer without mounting it.
nydus export layer.blob --output - | tar -tvf -

# Materialize the layer as an OCI layer tar.
nydus export layer.blob --output layer.tar
```

### Merge

`nydus merge [OPTIONS] <SOURCE>...`

The `nydus merge` command merges multiple layer blobs in order into a single
overlaid bootstrap in EROFS metadata format. Full-blob source paths are named
by their expected SHA256; nydusify may stage only their metadata tails in sparse
files. Merge validates the name and metadata layout, not the full data digest.
The content store or registry must have verified content identity before staging.
The emitted merged bootstrap records each source layer's
full-blob SHA256 in the device table and applies OCI whiteout
semantics so the final bootstrap reflects the merged filesystem view after
deletions and opaque-directory masking.

Current CLI help:

```bash
nydus merge -h
Merge multiple nydus layers into an overlaid bootstrap

Usage: nydus merge [OPTIONS] --bootstrap <BOOTSTRAP> <SOURCES>...

Arguments:
	<SOURCES>...  Specify the layers to stack, lower to upper: the layers' full blob paths named by their SHA256 (chunk-based or z_erofs, all of one kind); a z_erofs layer's standalone bootstrap from build --bootstrap is accepted too

Options:
	--bootstrap <BOOTSTRAP>
		Specify the file path to save the generated overlaid nydus bootstrap [env: NYDUS_MERGE_BOOTSTRAP=]
	--whiteout-spec <WHITEOUT_SPEC>
		Specify the whiteout specification to apply while merging layers [env: NYDUS_MERGE_WHITEOUT_SPEC=] [default: oci] [possible values: oci]
	-l, --log-level <LOG_LEVEL>
		Specify the logging level [trace, debug, info, warn, error] [env: NYDUS_MERGE_LOG_LEVEL=] [default: info]
```

Current implementation notes:

- Merge requires source blob file names to be 64-character SHA256 hex strings.
- Merge trusts the parsed source ID; use `nydus check` with complete blobs to
	verify their data/full-blob digests. Sparse metadata staging cannot prove
	the full-blob hash.
- Merge rebuilds an overlaid bootstrap by loading each source into an in-memory
	metadata tree, applying OCI whiteout rules, and emitting a new device table.
- Merge records each source full-blob SHA256, rather than the data-region
	digest stored in its embedded bootstrap, so the store/backend can resolve it.
- Merge points a repeated large chunk of an upper layer at the lowest layer's
	copy (see [Chunk dedup](#chunk-dedup)).
- Chunk-based merges preserve each file's original chunkbits. Native-z layers
	use the separate relocation path described below.
- When the first source is a z_erofs layer (`nydus build --compressor erofs-*`),
	every source must be one. Sources are the layers' full blobs named by their
	SHA256 like chunk-based layers (a standalone bootstrap written with
	`--bootstrap` is accepted too; its slot already carries that digest). The
	output is a multi-device bootstrap whose device `i + 1` is layer `i`'s blob;
	see [Merging z_erofs layers](#merging-z_erofs-layers).
- Mixed chunk-based/z_erofs inputs are rejected in either order. When z_erofs
	layers contain packed inodes, their packed compression algorithms must match;
	merging LZ4 and zstd packed streams requires reencoding and is not supported.

### Optimize

`nydus optimize [OPTIONS]`

The `nydus optimize` command builds a compact "ondemand" blob from a recorded
chunk group access pattern and rewrites the bootstrap so the runtime
prefetches it first. The ondemand blob holds the recorded
chunk groups, in first-access order, copied byte for byte out of their
source blobs — encoded payload, chunk lengths and digests — with a redirect
table naming the source blob and chunk group of every copy. Nothing is
decoded or recompressed, and the bootstrap keeps every chunk index pointing
at the source blobs: the ondemand blob is never read through the filesystem.
At mount time the phase-0 prefetch streams it in one sequential pass,
decodes each copy and writes it into the *source* blob's cache at the
source group's blocks, so the workload's early reads hit warm cache instead of
issuing scattered registry range reads.

Supported forms:

```bash
# Fetch the ondemand record live from a running mount's apiserver.
nydus optimize \
  --apiserver unix:///path/to/api.sock \
  --parent-bootstrap /path/to/parent-bootstrap \
  --bootstrap /path/to/bootstrap \
  --blob-dir /path/to/blobs \
  --config /path/to/config.yaml

# Or load the ondemand record from a previously saved JSON file.
nydus optimize \
  --trace-file /path/to/trace.json \
  --parent-bootstrap /path/to/parent-bootstrap \
  --bootstrap /path/to/bootstrap \
  --blob-dir /path/to/blobs \
  --config /path/to/config.yaml
```

Current implementation notes:

- `--type` selects the artifact to build; `ondemand`, the default and
	only value today, builds the ondemand blob described here.
- `--apiserver` is the apiserver address of a **running** `nydus fuse` mount
	(the same `unix:///path` form as `nydus fuse --apiserver`). Optimize fetches
	the access patterns live from its `GET /trace` endpoint
	(`{"version":1,"patterns":[{"blob_index":1,"chunk_group_index":4},...]}`,
	one entry per chunk group read); entries are deduplicated preserving
	first-access order. Run the workload against the mount before invoking
	optimize so the ondemand record is populated.
- `--trace-file` is the offline alternative to `--apiserver` (the two are
	mutually exclusive; one of them is required). It accepts the same versioned
	ondemand document as produced by the `/trace` endpoint, so a record captured
	from a pmem/core mount can be replayed without a live apiserver.
- `--parent-bootstrap` is the merged bootstrap to optimize; it is read-only, so
	optimize can be re-run against the same parent with new patterns.
- `--bootstrap` is the rewritten bootstrap output: the parent's inode tree
	and chunk indexes unchanged, an appended ondemand device slot, and the
	root `trusted.nydus.prefetch.blobs` xattr updated to list the ondemand
	device id first.
- `--blob-dir` receives the ondemand blob (named by its full SHA256) and its
	`<digest>.blob.meta` sidecar; the digest is printed in the summary table as
	`ONDEMAND BLOB DIGEST`, next to the `CHUNK GROUP COUNT` it copied.
- `--config` is the same storage config as `nydus fuse --config`: it names
	the backend the source blobs are read from. Consecutive recorded groups of
	one blob are read in one range request, and every copy is decoded once to
	validate it (CRC32C and, when the source carries digests, BLAKE3) before
	it is appended.
- Sources may use different file chunk sizes and group minimums. The output
	uses the largest source per-group bound and derives its `bytes_per_chunk_group_index`
	from the copied groups. Compressed sources must share one compressor
	(plain-stored groups fit under any compressor), because the copies are
	byte-exact; a source that is itself an ondemand blob is
	refused. Sources without digests (`--digester none`) make the ondemand
	blob digest-free too.
- The ondemand artifact layout is `[chunk groups][blob meta][footer]` with
	`bootstrap_size = 0` (no embedded bootstrap); its blob meta carries a
	ChunkGroupRedirectTable, see
	[Ondemand blob layout](#ondemand-blob-layout). It is
	fetched and checked like any blob but never builds a cache of its own.

### Check

`nydus check [OPTIONS]`

The `nydus check` command performs static inspection of a nydus / EROFS image
without mounting it. It prints image sizing, a full superblock dump, filesystem
summary data, and one grouped `Blobs` entry per external device.

Supported forms:

- `nydus check --blob <blob>`
- `nydus check --bootstrap <bootstrap>`
- `nydus check --bootstrap <bootstrap> --blob-dir <blob-dir>`
- `nydus check --bootstrap <bootstrap> --config <config.yaml>`
- `nydus check --bootstrap <bootstrap> --blob-dir <blob-dir> --output json`

Current implementation notes:

- `--blob` inspects the full nydus blob, locates the bootstrap through the
	footer, and verifies the data-region SHA256 against the device-table blob id.
- `--bootstrap` inspects metadata only and reports blob sizes from device-table
	block counts.
- `--blob-dir` is optional for static inspection and is used only to resolve
	referenced blob files and verify their digests.
- `--config` supplies the blob directory through the storage config's
	`backend.config.dir`; an explicit `--blob-dir` takes precedence when both are
	given. See [Storage config](#storage-config).
- After printing the report (table or JSON), the command exits non-zero for
	structural errors. With `--blob`, `--blob-dir`, or a configured blob directory,
	it also fails if any blob is unresolved or unverified, including a caller-named
	`--blob-id` whose digest cannot be verified. Metadata-only `--bootstrap`
	inspection does not require blob verification.
- Blob entries report `data_blob_digest`, `full_blob_digest`, blob_meta
	`max_bytes_per_chunk_group`, `bytes_per_chunk_group_index`, `chunk_group_count`,
	`chunk_compressor`, the chunk, digest
	and redirect counts (`BLOB META REDIRECTS` is non-zero only for an ondemand
	blob), and payload/compressed/uncompressed totals when the referenced blob
	can be resolved.
- `--blob-dir` resolves by scanning full blob candidates. Device slots normally
	store the data-region SHA256, while blob files are named by full blob SHA256
	when produced by `--blob-dir`. A slot whose id matches no digest falls back
	to the store entry of that file name (a blob built with `--blob-id`); it is
	reported with `SLOT DIGEST KIND named` and counts as unverified.
- Every blob entry carries a `VERIFIED` row: `yes` when the resolved file
	reproduces the slot id, `no` when it was resolved by name only, and
	`<unresolved>` when no candidate matched.
- z_erofs images (the `compr_cfgs` incompat feature) are checked as
	such: the incompat dump names `zero_padding`, `big_pcluster+compr_cfgs` and
	`fragments`; the summary counts `Z_EROFS FILES`, `Z_EROFS FRAGMENT FILES`
	and `Z_EROFS PCLUSTERS OUT OF RANGE` (HEAD/PLAIN lcluster addresses that no
	device covers, EOF indexes excluded, always 0 for a sound image), and the
	packed inode is walked too. The command fails when a mount could not read
	every file: a pcluster out of range, an LZ4 pcluster of more blocks than
	the superblock's `max_pclusterblks`, or a file in a data layout nydus does
	not decode (`OTHER LAYOUT FILES`, e.g. the compact indexes `mkfs.erofs`
	writes by default). Each device resolves to
	`<blob-dir>/<slot id>`, the layer's full blob
	(`SLOT DIGEST KIND z_erofs_device`); it verifies when the footer's data
	region spans the declared block count and the file's SHA256 equals the slot
	id (a bare data file without a footer is accepted as well). `nydus check
	--blob` on one z full blob verifies its data region like a chunk-based one.
	`CHUNK REFS` / `UNIQUE CHUNKS` then count the pclusters addressing that
	device.

### Preheat

`nydus preheat [OPTIONS]`

The `nydus preheat` command downloads every blob of an image into the local
cache directory and exits. It mounts nothing: a later `nydus fuse` of the
image over the same cache directory reads no data from the backend.

```text
download every blob ──▶ succeeded, exit 0
       │ first blob fails
       └────────────────▶ failed, exit 1
```

Supported form:

```bash
nydus preheat \
  --bootstrap /path/to/bootstrap \
  --config /path/to/config.yaml \
  --state-file /run/preheat/state.json
```

Current implementation notes:

- `--config` is the same storage config as `nydus fuse --config`. It names
	the backend, with its credential, and `storage.dir`, which is required.
	See [Storage config](#storage-config).
- The download is the blob prefetch of a mount with `prefetch.scope: all`,
	whatever scope the config names: `prefetch.concurrent_blob_count` blobs at
	once, each within `prefetch.request_timeout`. See
	[Blob prefetch](#blob-prefetch).
- A blob another process is prefetching into the same cache directory is not
	fetched twice: the preheat waits for that process, and a mount of the image
	sees every chunk group the preheat downloads the moment it is ready. See
	[Cross-process cache sharing and prefetch dedup](#cross-process-cache-sharing-and-prefetch-dedup).
- The first blob that fails ends the preheat: no further blob is started, and
	the blobs in flight stop before their next batch, or stop waiting for
	another process's prefetch lock. A read the backend refused after
	its own retries is sent once more at once, not after
	`prefetch.retry_interval`. What was downloaded stays in the cache, so the
	next preheat fetches only the rest, and an image whose blobs are all cached
	succeeds without a data read.
- A termination signal ends the process. The state file then still says
	`running`.
- `--log-level`, `--log-dir` and `--log-max-files` control logging: like a
	daemon subcommand, the process logs to a file under `--log-dir`.
- `--state-file` is one JSON document, replaced through a file next to it and
	a rename, so a reader never finds a part of one. It is written when the
	preheat starts, on every finished blob, every 5 seconds in between, and
	once with the final state:

	```json
	{
	  "state": "running",
	  "blobs": [
	    {
	      "digest": "sha256:c17e…",
	      "content_length": 1073741824,
	      "finished_content_length": 1073741824,
	      "is_finished": true
	    }
	  ],
	  "description": "",
	  "updated_at": "2026-11-23T08:00:00.123456789Z"
	}
	```

	- `state` is `running`, `succeeded` or `failed`.
	- `blobs` lists every blob of the image: the priority blobs in declared
		order, then the rest by index. `digest` names the blob as the registry
		does, and `is_finished` is set once the blob is downloaded completely.
	- `content_length` and `finished_content_length` of a blob are its
		uncompressed bytes and the ones the cache holds, as the
		`nydus_cache_bytes` gauge counts them: a native EROFS layer and an
		ondemand blob have `0` in both. Both are `0` until every blob's cache
		is open, which reads the blob's metadata.
	- `description` is the reason of a failure, empty otherwise: the error
		with its causes, led by the digest of the blob when a blob failed, at
		most 4096 bytes. It never holds a credential, and the query of a URL,
		which signs a redirected blob read, is left out.
	- `updated_at` is the time the document was written, in RFC 3339.

### Fuse

`nydus fuse [OPTIONS]`

The `nydus fuse` command mounts nydus metadata as a filesystem at the target
mountpoint. It is the host filesystem mount entrypoint; microVM integrations
can instead use [`nydus uffd`](#uffd), and block-device consumers
[`nydus nbd`](#nbd) or [`nydus ublk`](#ublk). During read path resolution, runtime
uses the blob id recorded in bootstrap metadata to locate the corresponding
blob under `--blob-dir` and then serves chunk data from that blob.

Current implementation notes:

- A termination signal requests startup cancellation or teardown of an owned
	mount while serving. A second signal forces exit without waiting for cleanup.
- After mounting, runtime starts background blob prefetch unless it is disabled
	through the storage config. See [Blob prefetch](#blob-prefetch).
- Optionally pass `--apiserver unix:///path/to/api.sock` for `/healthy`, `/metrics`,
	`/trace`, and `/api/v1/*` over one Unix HTTP listener. Without it no HTTP socket
	is created. See [Metrics](#metrics).
- When the service manager or supervisor sets `NOTIFY_SOCKET` (for example
	`nydus-snapshotter` or a systemd `Type=notify` unit), the daemon reports
	`READY=1` once it serves the mount and any configured API endpoint, and
	`STOPPING=1` when teardown begins. With `WATCHDOG_USEC` (such as systemd
	`WatchdogSec=` or `nydus-snapshotter`) it also sends `WATCHDOG=1` at half
	that interval from a dedicated thread. The keep-alive proves that the
	process exists and is scheduled, not that reads make progress: a blocked
	worker or an unreachable backend does not stop it. Without `NOTIFY_SOCKET`
	nothing is sent.

Current CLI help:

```bash
nydus fuse -h
Mount a nydus image through FUSE

Usage: nydus fuse [OPTIONS] --mountpoint <MOUNTPOINT>

Options:
	--blob-dir <BLOB_DIR>
		Specify the content-addressed store directory holding the blobs recorded in the bootstrap, named by their SHA256 [env: NYDUS_FUSE_BLOB_DIR=]
	--cache-dir <CACHE_DIR>
		Specify the directory path for persistent chunk cache files [env: NYDUS_FUSE_CACHE_DIR=]
	--config <CONFIG>
		Specify the file path to a YAML storage config providing backend/cache directories and prefetch options. When set, --blob-dir and --cache-dir can be omitted [env: NYDUS_FUSE_CONFIG=]
	--prefetch
		Specify whether to enable background blob prefetch after mounting. Off by default; when --config is provided, the config's `prefetch.scope` also turns it on [env: NYDUS_FUSE_PREFETCH=]
	--bootstrap <BOOTSTRAP>
		Specify the file path to nydus bootstrap [env: NYDUS_FUSE_BOOTSTRAP=]
	--blob <BLOB>
		Specify the file path to nydus blob [env: NYDUS_FUSE_BLOB=]
	--mountpoint <MOUNTPOINT>
		Specify the directory path to mount nydus filesystem [env: NYDUS_FUSE_MOUNTPOINT=]
	--apiserver <APISERVER>
		Optionally serve metrics and daemon API on this Unix socket, e.g. `unix:///run/nydus/api.sock` [env: NYDUS_FUSE_APISERVER=]
	-l, --log-level <LOG_LEVEL>
		Specify the logging level [trace, debug, info, warn, error] [env: NYDUS_FUSE_LOG_LEVEL=] [default: info]
	--log-dir <LOG_DIR>
		Specify the log directory [env: NYDUS_FUSE_LOG_DIR=] [default: /var/log/nydus/]
	--log-max-files <LOG_MAX_FILES>
		Specify the max number of log files [env: NYDUS_FUSE_LOG_MAX_FILES=] [default: 6]
```

Every daemon subcommand logs to a file under `--log-dir`. The file is rolled
when it reaches 10 MiB, and `--log-max-files` rolled files are kept, so a
daemon that logs a line per failed request cannot fill the disk.

Supported forms:

- `nydus fuse --blob <blob> --mountpoint <mountpoint>`
- `nydus fuse --bootstrap <bootstrap> --blob-dir <blob-dir> --mountpoint <mountpoint>`
- `nydus fuse --bootstrap <bootstrap> --config <config.yaml> --mountpoint <mountpoint>`

The fuse command rejects mixed or partial image input combinations outside
these forms.

`--cache-dir` is optional; without it (and without a cache directory from
`--config`), runtime fetches and validates requested blob_meta chunk groups using a
temporary cache directory that is removed on exit. When `--config` is provided,
`backend.config.dir` supplies the blob directory and `storage.dir` supplies
the cache directory, so `--blob-dir` and `--cache-dir` can be omitted. Explicit
`--blob-dir`/`--cache-dir` flags take precedence over the config. See
[Storage config](#storage-config).

The mount supports file handles (`FUSE_EXPORT_SUPPORT`): `name_to_handle_at`
and `open_by_handle_at` work on it, and a handle stays valid after the kernel
evicted the inode under memory pressure, since the inode numbers come from
the image. An overlayfs on top of
the mount, or a virtiofsd that keeps file handles instead of open files,
would otherwise fail with `ESTALE` on files chosen at random.

### Ublk

`nydus ublk [OPTIONS]`

The `nydus ublk` command serves a flattened nydus image as a read-only
`/dev/ublkbN` block device through the kernel's userspace block driver
(`ublk_drv`). The bootstrap sits at device offset `0` and every blob at the
`mapped_offset` recorded in its EROFS device slot, which is exactly the layout
the kernel EROFS driver expects from a single device — so the device can be
mounted with `mount -t erofs` and every filesystem operation above it runs in
the kernel, with no userspace round trip per file.

The ublk command is available only when Nydus is built with both the `cli` and
`ublk` features. It requires Linux 6.0 or newer with the `ublk_drv` module
loaded.

```bash
cargo build --release --features cli,ublk --bin nydus

sudo modprobe ublk_drv

sudo nydus ublk \
  --bootstrap /var/lib/nydus/image/image.boot \
  --config /etc/nydus/config.yaml
# prints e.g. /dev/ublkb0

sudo mount -t erofs -o ro /dev/ublkb0 /mnt/nydus
```

Options:

- `--bootstrap` selects the EROFS bootstrap used as device metadata. Its blob
  table drives the flattened layout, so multi-blob images need no extra flags.
- `--config` selects the regular Nydus backend, cache, and prefetch
  configuration. See [Storage config](#storage-config).
- `--dev-id` requests a specific device id; `-1` (the default) lets the driver
  allocate one.
- `--queues` sets the queue count. Each queue is one thread serving its I/O
  synchronously, so a single queue serializes the whole device. The default is
  one queue per host CPU, capped at 4.
- `--depth` sets the per-queue depth (default 128).
- `--io-buf-bytes` sets the per-request buffer size (default 512 KiB).
- `--unprivileged` creates the device with `UBLK_F_UNPRIVILEGED_DEV`.
- `--log-level`, `--log-dir`, and `--log-max-files` control service logging.

Blobs are prepared before the device path is printed, so a backend that cannot
serve a blob meta fails the daemon at startup rather than surfacing later as an
opaque `mount` failure. The device path is printed to stdout as its own line;
callers should match the `/dev/ublkb` prefix rather than assume it is the first
line, because structured logs may also go to stdout.

Unmount before stopping the daemon: the kernel cannot delete a mounted device,
so killing the daemon first leaks it. The daemon must also not share a mount
namespace with the mounter, or shutdown and unmount deadlock on each other.

See [Nydus ublk Block Device Target](ublk.md) for the flattened device layout,
device parameters, read path, queue model, and a comparison with the other
mount paths.

### UFFD

`nydus uffd [OPTIONS]`

The `nydus uffd` command serves a flattened nydus image to microVM processes
over a Unix stream socket. A microVM can expose an anonymous virtio-pmem VMA to
its guest, register the VMA with userfaultfd, and let Nydus resolve faults from
the bootstrap and decoded blob cache files. The guest mounts the resulting
device as EROFS.

The UFFD command is available only when Nydus is built with both the `cli` and
`uffd` features. The `uffd` feature gates the service and its FD-passing
dependency, so other Nydus library and builtin-core users do not include
the UFFD service path.

```bash
cargo build --release --features cli,uffd --bin nydus

nydus uffd \
  --bootstrap /var/lib/nydus/image/image.boot \
  --config /etc/nydus/config.yaml \
  --socket /run/nydus/uffd.sock
```

Options:

- `--bootstrap` selects the EROFS bootstrap used as device metadata.
- `--config` selects the regular Nydus backend, cache, and prefetch
  configuration.
- `--socket` is the Unix socket used by microVM clients.
- `--threads` optionally sets the Tokio runtime worker count; when omitted,
  Tokio chooses its default from available host CPUs.
- `--log-level`, `--log-dir`, and `--log-max-files` control service logging.

The service supports multiple connections, Zerocopy and Copy page-fault
policies, optional prefaulting of locally ready ranges, and stateless
`STAT`/`FETCH`/`PROBE` requests for clients that monitor userfaultfd themselves.
Termination signals stop the listener, drain connection tasks, remove the Unix
socket, and then exit the runtime.

See [Nydus UFFD Service and Wire Protocol](uffd.md) for the flattened device
layout, binary framing, SCM_RIGHTS FD rules, request/response formats, and
fault-handling responsibilities.

### Fanotify

`nydus fanotify [OPTIONS]`

The `nydus fanotify` command serves a Nydus image to the kernel EROFS driver as
an on-demand, **multi-device** mount. The bootstrap is a real local EROFS image
mounted directly, so mount and metadata reads (`ls`, `stat`) work off the local
bootstrap; each blob is a separate EROFS device backed by the core's sparse
cache file, marked for fanotify `FAN_PRE_ACCESS`. A cold blob-data read faults;
the daemon identifies the blob, fetches the range into its cache file, and
answers the event. This is the native-EROFS counterpart to `nydus uffd` (which
serves microVMs) and the successor to the deprecated EROFS-over-fscache path.

The fanotify command is available only when Nydus is built with both the `cli`
and `fanotify` features.

```bash
cargo build --release --features cli,fanotify --bin nydus

sudo nydus fanotify \
  --bootstrap /var/lib/nydus/image/image.boot \
  --config /etc/nydus/config.yaml \
  --mountpoint /mnt/erofs
```

Options:

- `--bootstrap` is the local mount source and metadata device.
- `--config` selects the regular Nydus backend, cache, and prefetch
  configuration; the blob cache files under the cache directory are the blob
  devices.
- `--mountpoint` is the EROFS mount target. When provided, the daemon mounts
  after the fanotify group is ready and unmounts on shutdown.
- `--fetch-concurrency` bounds how many blob fetches run concurrently
  (default `max(ncpu, 64)`). A busy pool queues tasks — backpressure —
  rather than denying reads. Admission is unbounded; there is no per-event
  byte cap or timeout (bounded fetch time comes from the backend's HTTP
  timeout + retries).
- `--log-level`, `--log-dir`, and `--log-max-files` control service logging.

The service marks every blob device and runs an event coordinator whose fetch
concurrency is bounded by the fetch pool; there is no per-event deadline
(bounded fetch time comes from the backend's HTTP timeout + retries). On
shutdown it denies outstanding events and unmounts **before** dropping the
fanotify group fd, whose release would fail-open residual events. Requires
`CAP_SYS_ADMIN` and Linux 6.15+.

See [Nydus Fanotify Pre-Content Service](fanotify.md) for the multi-device layout,
event ABI, event processing, service lifecycle, and constraints.

### NBD

`nydus nbd [OPTIONS]`

The `nydus nbd` command exposes the flattened nydus image (bootstrap plus all
data blobs) as a single read-only block device through the Linux NBD driver.
The kernel reads `/dev/nbdX`; each cold read fetches the covering blob ranges
into the local cache files on demand. The bootstrap keeps its device table, so
mounting the device as EROFS without `device=` options enables the kernel's
flatdev mode and every chunk resolves on the one device. This is the
block-device counterpart to `nydus fanotify`: it works on kernels without
`FAN_PRE_ACCESS` (Linux < 6.15) and needs only the `nbd` module and EROFS
support.

The NBD command is available only when Nydus is built with both the `cli` and
`nbd` features.

```bash
cargo build --release --features cli,nbd --bin nydus

sudo nydus nbd \
  --bootstrap /var/lib/nydus/image/image.boot \
  --config /etc/nydus/config.yaml \
  --device /dev/nbd0 \
  --mountpoint /mnt/erofs
```

Options:

- `--bootstrap` is the EROFS bootstrap served at the head of the device.
- `--config` selects the regular Nydus backend, cache, and prefetch
  configuration.
- `--device` is the NBD device node to attach. A device already serving
  another client (nonzero capacity) is refused.
- `--mountpoint` optionally mounts the device as EROFS once the session is
  live and unmounts it on shutdown; when omitted, only the device is attached
  and the caller mounts it.
- `--threads` sets the worker count (default: available CPU count, capped at
  16). Each worker is an independent kernel NBD connection, so backend
  fetches for concurrent reads overlap.
- `--timeout` (seconds, default 60, nonzero) is how long the kernel waits for
  one reply before failing the request; size it above the worst-case cold
  fetch from the backend.
- `--log-level`, `--log-dir`, and `--log-max-files` control service logging.

On shutdown, the first termination signal unmounts **before** tearing down
the NBD session — the unmount's own reads still need a live device — and a
second signal forces immediate exit. Requires root (NBD ioctls plus mount)
and the `nbd` kernel module.

See [Nydus NBD Service](nbd.md) for the wire framing, ioctl session setup,
request validation, and lifecycle details.

### Storage config

`nydus fuse`, `nydus uffd`, `nydus fanotify`, `nydus nbd`, `nydus ublk`, and
`nydus check` accept a shared YAML storage config through `--config <path>`. It centralizes the backend
directory, cache directory, and prefetch behavior so command-specific directory
flags can be
omitted.

```yaml
backend:
  type: local
  config:
    dir: /var/lib/nydus/blobs
storage:
  dir: /var/lib/nydus/cache
prefetch:
  concurrent_blob_count: 4
  concurrent_request_count: 4
  scope: auto
```

Fields:

- `runtime_dir` (default `/run/nydus`) is the absolute runtime directory
	holding the state shared between the nydus processes on the host, each
	component in a subdirectory of its own: `dragonfly` holds the Dragonfly
	seed peer cache files (see [Registry backend](#registry-backend)).
- `backend.type` selects the blob backend, either `local` or `registry`.
	- `local`: `config.dir` is the directory holding nydus blob files
		(equivalent to `--blob-dir`).
	- `registry`: serves blobs on demand from an OCI registry. See
		[Registry backend](#registry-backend) for the full field list. `nydus
		check` only supports the `local` backend.
- `storage.dir` is the persistent directory storing each blob's decoded chunk
	cache file (equivalent to `--cache-dir`). When unset (or the whole
	`storage` section is omitted), reads run diskless: a read fetches, decodes,
	and validates the chunk groups it touches from the backend directly, and
	nothing is written to disk. Validated decoded groups are kept in an
	in-memory LRU of at most 32 MiB (128 groups) shared by all blobs of the
	mount, so a run of small reads within one group fetches and decodes it
	once; groups larger than 8 MiB (a quarter of that budget) are not kept.
	Beyond that, the kernel page cache above the mount is the only reuse
	layer. Diskless mode applies to `nydus fuse` and `nydus check`; the modes
	that hand the cache file to the kernel (`fanotify`, `nbd`, `ublk`, `uffd`),
	`nydus optimize` and `nydus preheat` require a directory and reject its
	absence at startup,
	except that the kernel modes accept an image whose every blob is a native
	layer in a `local` store: its store file is handed to the kernel directly.
- `storage.skip_verify_checksums` (default `false`) skips checking fetched
	chunk groups against their `crc32c` before they are cached; set this to
	`true` when the transport is trusted end to end. Groups served from the
	cache are never checked again within a boot. Groups a restart left
	unconfirmed in the cache file are always checked against their `crc32c`
	and, when the blob meta records them, their BLAKE3 digests before they are
	reused (see
	[Cross-process cache sharing](#cross-process-cache-sharing-and-prefetch-dedup)).
- `storage.fetch_size` (default `2097152`, 2 MiB) is how many compressed
	bytes one on-demand backend read covers: the chunk groups whose compressed
	ranges overlap the fetch-size-aligned cell holding the missed group,
	trimmed at groups already cached or in flight, so one read never refetches
	cached bytes. Larger fetches make fewer, larger requests and win over high
	per-request latency; smaller fetches transfer fewer unused bytes and win
	over limited bandwidth. `0` fetches the missed group alone. The fetch size
	is independent of the image's `--chunk-size`: the same image serves every
	fetch size. See [Bootstrap plus blob-dir mount](#bootstrap-plus-blob-dir-mount)
	for the trade-off.
- `prefetch.concurrent_blob_count` (default `4`) caps how many blobs are
	prefetched concurrently.
- `prefetch.concurrent_request_count` (default `4`) caps how many concurrent
	backend read requests each blob issues during prefetch.
- `prefetch.request_timeout` (default `1h`, greater than `0s`) bounds how
	long prefetching one whole blob may take, while `http.request_timeout`
	bounds each backend request within it. A blob that exceeds it is aborted
	with a warning and prefetch moves on.
- `prefetch.scope` (default `auto`) selects which blobs to pull. `none`
	disables prefetch; `ondemand` prefetches only the "ondemand" ondemand blob
	`nydus optimize` emits (if any), landing the access-ordered hot set in the
	source blobs' caches while leaving backend bandwidth to on-demand reads;
	`all` prefetches every blob — the ondemand blob first, then the other
	priority blobs, then the rest; `auto` behaves like `ondemand` when a
	priority blob is an ondemand blob and like `all` otherwise, so an
	unoptimized image is still streamed in the background. A prefetch read the
	origin or Dragonfly answered with a `429`, `5xx` or `408` the transport's
	own retries did not cure is sent once more after `prefetch.retry_interval`;
	a transport failure, and a blob whose prefetch still fails, is logged and
	skipped. See [Blob prefetch](#blob-prefetch).
- `prefetch.retry_interval` (default `6h`) is the interval before such a
	prefetch read is sent once more, drawn at random between this and twice
	this so retry load spreads out instead of stampeding: by default the retry
	lands 6 to 12 hours later. The read starts over, so a redirect to a
	signed link is resolved through the registry again.
- `prefetch.delay` (default `10s`) is the delay of the prefetch after the
	mount, so it does not slow down the containers starting on the host; `0s`
	for no delay. The ondemand blob and on-demand reads are never delayed.

The whole `prefetch` block is optional and falls back to the defaults above;
individual fields may also be omitted independently. CLI directory flags
override the corresponding config directories. Runtime prefetch applies to
`nydus fuse`, `nydus uffd`, `nydus nbd`, and `nydus ublk`; static `nydus check`
does not start it. `nydus preheat` runs the prefetch of scope `all` in the
foreground, see [Preheat](#preheat).
Unknown `backend.type` values and unknown fields are rejected at load time.

Example invocations:

```bash
nydus fuse --bootstrap layer.bootstrap --config storage.yaml \
  --mountpoint /mnt/nydus
nydus uffd --bootstrap layer.bootstrap --config storage.yaml --socket /run/nydus/uffd.sock
nydus check --bootstrap layer.bootstrap --config storage.yaml
```

### Registry backend

The `registry` backend serves blobs on demand from an OCI registry instead of a
local directory. A blob id is the full-blob SHA256 digest, fetched via
`GET /v2/<repository>/blobs/sha256:<hex>` with HTTP range requests. A ready-to-edit
example lives at [`config/registry.example.yaml`](../../config/registry.example.yaml).

```yaml
backend:
  type: registry
  config:
    addr: http://127.0.0.1:5000
    repository: library/nydus-demo
    # base64-encoded `username:password`
    auth: dGVzdHVzZXI6dGVzdHBhc3N3b3Jk
    http:
      request_timeout: 1m
      request_read_timeout: 5s
      max_retries: 3
      tls:
        skip_verify: false
        ca_certs:
          - /etc/nydus/certs/registry-ca.pem
    # dragonfly:
    #   scheduler_endpoint: http://dragonfly-scheduler.dragonfly-system.svc:8002
    #   request_timeout: 1m
    #   request_read_timeout: 5s
    #   max_retries: 1
    # fallback:
    #   request_timeout: 1m
    #   request_read_timeout: 5s
    #   max_retries: 0
    #   rate_limit: 1
```

What a blob `GET` goes through follows the configuration:

| Configured | Blob `GET`s go through | An on-demand read they cannot serve |
| --- | --- | --- |
| `dragonfly` | the Dragonfly seed peers; `http.proxy` is not used | falls back to the origin, under `fallback` |
| `http.proxy`, no `dragonfly` | the proxy | falls back to the origin, under `fallback` |
| neither | the origin | fails |

Fields under `backend.config`:

- `addr` (required): registry address including the scheme, e.g.
	`https://registry-1.docker.io` or `http://127.0.0.1:5000`. The scheme
	selects between TLS and plain HTTP; a path becomes the prefix of the
	distribution API path, for a registry behind a reverse proxy.
- `repository` (required): image repository without tag/digest, e.g.
	`library/ubuntu`.
- `auth` (optional): base64-encoded `username:password` string, as the `auth`
	of a docker config.json. It answers a registry challenge: sent as `Basic`
	to the registry, or to its token service to fetch a bearer token, which
	the daemon renews on its own. Omit for anonymous / token-only registries.
	A value that is not base64 of `username:password` is refused at start.
- `registry_token` (optional): bearer token issued for the registry, as the
	`registrytoken` of a docker config.json, sent as `Bearer` before any
	challenge. The daemon cannot renew it: once the registry answers `401` it
	is dropped, and the auth handshake fetches a replacement, with `auth` when
	set.
- `http` (optional, defaults apply): the HTTP client settings of the
	requests to the origin registry — timeouts, retries, and TLS trust. The
	on-demand reads that fall back to the origin use the timeouts and retries
	of `fallback` instead, and share its TLS trust.
	- `request_timeout` (default `1m`): the timeout of a request to the origin
		registry, from connecting to the end of its body, in humantime format
		(e.g. `30s`, `1m`), greater than zero. It counts the time the cache
		takes to decode and write the body as it arrives.
	- `request_read_timeout` (default `5s`): the read timeout of a request to
		the origin registry, the longest wait for the connection, the response
		and each part of its body, greater than zero. The time the cache takes
		between two parts does not count. Kept short because a read holds the
		chunk group's cross-process fetch claim for its whole duration, and what
		queues up behind that claim are reader threads in the other instances
		sharing the cache directory.
	- `max_retries` (default `3`): maximum number of retry attempts per
		request, applied with exponential backoff by the HTTP client's retry
		middleware. A prefetch read still answered with a `429`, `5xx` or
		`408` after them is sent once more after `prefetch.retry_interval`,
		like one Dragonfly answers so; an on-demand read, and a prefetch read
		failing in transport, errors out. A body that breaks off fails the
		read.
	- `proxy` (optional): routes every registry request through an HTTP
		forward proxy. Requests keep their original upstream URL, so a proxy
		like a Dragonfly `dfdaemon` knows what to back-source. An on-demand
		read the proxy cannot serve (timeout, connection, `5xx`, `408`, `429`,
		an answer outside the range, or a body that breaks off) falls back to
		the origin (see `fallback`), like one through Dragonfly, and so does
		a token fetch; a prefetch read never does. A proxy that fails to
		connect is not retried: the requests fail at once, the on-demand
		reads falling back without a wait, until one request connects again
		5 seconds later. Not used when `dragonfly` is configured. Omit to
		connect directly to the origin.
		- `addr` (required): the proxy address including the scheme, e.g.
			`http://127.0.0.1:65001`.
	- `tls` (optional): the TLS settings for connections to the registry.
		- `skip_verify` (default `false`): skip TLS certificate verification.
		- `ca_certs` (optional): CA certificate paths with PEM format to trust
			in addition to the system roots; each file may bundle multiple
			certificates.
- `dragonfly` (optional): routes blob `GET`s through the Dragonfly client SDK
	(crate `dragonfly-client-request`) for P2P distribution, carrying a
	priority hint (`6` for on-demand reads, `3` for prefetch) plus the
	configured `request_timeout` per attempt; auth token fetches go directly
	to the origin registry through `http`. Only available when the
	binary is built with the `dragonfly` feature; a build without it rejects
	the block when the config is loaded. Omit to talk to the origin directly.
	With `http.proxy` configured too, Dragonfly comes first and no request
	goes through the proxy: the blob `GET`s go through the seed peers, and
	the fallback and the token fetches connect to the origin directly.
	A read of a daemon with this block is counted under the `source`
	`dragonfly`, or `fallback` once it fell back to the origin (see
	[Metrics](#metrics)).

	For an on-demand read the SDK retries a transient failure (timeout,
	connection, dfdaemon, `5xx`, `408`, `429`) up to `max_retries` times
	after a jittered exponential backoff, each attempt on the next seed peer
	serving the blob. A prefetch read never retries at once. Any other answer
	returns at once. What happens next depends on the read kind:

	| Dragonfly outcome | Prefetch | On-demand |
	|---|---|---|
	| `2xx` / `3xx` / `401` / `403` / `404` / other definitive `4xx` | Served as is: `401` runs the auth handshake and resends, `403` and `404` fail the read without retry or fallback | Same |
	| dfdaemon `400` (invalid request or URL) / `422` (the origin sent no `Content-Length`, or the piece length is invalid) | No retry, fail, no fallback | Same |
	| dfdaemon `507` (the seed peer has no room for the blob) | Sent once more after `prefetch.retry_interval`, no origin fallback; the blob's prefetch fails if that attempt fails too | Retried on the next seed peer up to `max_retries` times, then go back to the origin through the fallback rate limit |
	| `429` / `5xx` / `408` / dfdaemon `500` | Sent once more after `prefetch.retry_interval`, no origin fallback; the blob's prefetch fails if that attempt fails too | Retried on the next seed peer up to `max_retries` times, then go back to the origin through the fallback rate limit |
	| timeout / connection | Fails the read at once, no retry, no origin fallback | Retried on the next seed peer up to `max_retries` times, then go back to the origin through the fallback rate limit |
	| Body breaks off after a `206` | Fails the read, no retry, no origin fallback | Resumed by the SDK on the next seed peer for the bytes left, within the same `max_retries`; a seed peer that does not answer with exactly those bytes counts as a failed attempt. When the retries run out, the bytes left are read from the origin through the fallback rate limit |
	| Origin fallback: `5xx` / `408` / `429` / transport error | n/a | Retried by the fallback client's retry middleware up to `fallback.max_retries` times, none by default, every attempt waiting for its own `fallback.rate_limit` slot |

	Prefetch reads never fall back to the origin, so a Dragonfly outage
	degrades prefetch instead of flooding the registry, while on-demand reads
	stay served through the rate limited fallback path.

	- `scheduler_endpoint` (required): the Dragonfly scheduler service address
		with the scheme, e.g. `http://dragonfly-scheduler.dragonfly-system.svc:8002`.
		It is parsed as a URL, so spellings of one address, such as with a
		trailing `/` or an uppercase host, share one seed peer cache file.
	- `request_timeout` (default `1m`): the timeout of each attempt of a
		request through the seed peers, from connecting to the end of its body,
		greater than zero.
	- `request_read_timeout` (default `5s`): the read timeout of each attempt,
		the longest wait for the connection, the response and each part of its
		body, greater than zero.
	- `max_retries` (default `1`, at most `3`): Dragonfly retries of an
		on-demand read on a transient failure, each on the next seed peer after
		an exponential backoff. Prefetch reads never retry.

	The seed peers are shared between the nydus processes on the host
	through cache files in the `dragonfly` subdirectory of the top-level
	`runtime_dir`. Whichever process finds a cache file expired takes its
	lock file, lists the seed peers from the scheduler and checks their
	health, every 60s, then replaces the cache file with `rename(2)`; the
	others read it without waiting, using the expired seed peers while the
	listing runs, so the scheduler and the seed peers see one listing and
	one round of health checks per host instead of one per process. A
	listing that fails, takes longer than 15s or finds no seed peer keeps
	the seed peers known so far and is retried after 10s. A seed peer
	failing its health check stays on the consistent hash ring, so a blob is
	still read from its replica seed peers only: from the healthy one when
	the other fails, and when both do, an on-demand read goes to the origin
	while a prefetch read fails. Without a seed peer, an on-demand read
	waits at most `request_read_timeout` before going to the origin, and a
	prefetch read waits at most `prefetch.request_timeout` before failing.
	nydus creates the subdirectory with mode `0o755` at startup and fails to
	start when it cannot. A process that cannot open the cache file, such as
	one running as another user, lists the seed peers on its own.
- `fallback` (optional, defaults apply): the HTTP client an on-demand read
	falls back to the origin with when `dragonfly` or `http.proxy` cannot
	serve it. It is a client of its own, with its own timeouts and retries:
	it connects to the origin directly, never through `http.proxy`, and
	trusts what `http.tls` trusts. A fallback request the origin does not
	answer, or answers outside the range, fails the read as a
	`502 Bad Gateway` carrying the error.
	- `request_timeout` (default `1m`): the timeout of a request, from
		connecting to the end of its body, greater than zero.
	- `request_read_timeout` (default `5s`): the read timeout of a request,
		the longest wait for the connection, the response and each part of its
		body, greater than zero.
	- `max_retries` (default `0`): the maximum number of retry attempts per
		request, applied by the HTTP client's retry middleware. By default a
		request the origin fails is not sent again.
	- `rate_limit` (default `1`, i.e. 1 QPS per process): the rate limit of
		its requests, in requests per second, at least `1`. Every attempt —
		including each retry of a transient origin failure — waits for its own
		slot, so actual origin requests never exceed the limit. Only these
		reads are shaped; the direct path of a plain registry and the auth
		token fetches never are. On-demand group singleflight already dedupes
		concurrent readers per group, so the limiter queues at most one leader
		per cold group.

## Metrics

When `nydus fuse`, `nydus fileio`, or `nydus ublk` is started with
`--apiserver unix:///path/to/api.sock`, a small HTTP server is bound to that
Unix socket and serves the Prometheus text exposition at `GET /metrics`, the
liveness probe at `GET /healthy`, the recorded chunk access order at
`GET /trace`, the daemon's description at `GET /api/v1/daemon` and the
credential routes under `/api/v1/backend/auth`,
all described below. The socket is `0600`, so monitoring may need the
daemon's user. Any other path
returns `404`. Each service owns one image and serves that image's `Metrics`, so the
endpoint reports only that image. The server is torn down and the socket
unlinked when the service exits. Scrape it with, e.g.:

```bash
curl --unix-socket /run/nydus/api.sock http://localhost/healthy
curl --unix-socket /run/nydus/api.sock http://localhost/metrics
curl --unix-socket /run/nydus/api.sock http://localhost/trace
curl --unix-socket /run/nydus/api.sock http://localhost/api/v1/daemon
```

`GET /healthy` answers `200 OK` with an empty body while the API server is
serving, and `405` with `Allow: GET` for any other method.

`GET /trace` returns JSON like
`{"version":1,"patterns":[{"blob_index":1,"chunk_group_index":4},...]}`
listing each chunk group the workload read as a `(blob, chunk group index)`
pair in first-access order, deduplicated. Every group a read touches is
recorded, hit or miss, so the record names what was read rather than what a
fetch pulled. The blob index is the device id from the bootstrap device
table. The record feeds `nydus optimize` / `nydusify optimize`.

`GET /api/v1/daemon` describes the daemon, so a control plane learns what it
started without parsing `--version` output:

```json
{"version": "3.0.0", "git_commit": "1a2b3c4d5", "pid": 4242}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | string | Version of the build, as `nydus --version` prints it |
| `git_commit` | string | Git commit of the build, `unknown` when built outside a checkout |
| `pid` | integer | Process ID of the daemon |

A client ignores the fields it does not know: within `/api/v1` fields are only
ever added. The path carries the API version, so a daemon that does not serve
`/api/v1` answers `404`. The route answers `200`, or a `{"message": "..."}`
body with `405` and `Allow: GET` for any other method.

The basic credentials of the registry backend can be replaced without a
restart:

| Route | Body | Replaces |
| --- | --- | --- |
| `PUT /api/v1/backend/auth/basic` | `{"username": "<username>", "password": "<password>"}` | The basic credentials, which the config's `auth` carries as base64. Bearer tokens fetched with the old ones are dropped; a `registry_token` is kept, and the same credentials change nothing |

The route answers `204`, or a `{"message": "..."}` body with `400` for a
malformed body or a `username` holding a colon, `404` without a registry
backend, `405` with `Allow: PUT` for any other method, `408` when the body
takes over 5 seconds, and `500` when the backend fails otherwise. The
credential is never echoed.

Each completed backend request is also logged at `debug` level after it returns,
carrying the request source, transport, method, URL, request headers, response
status and headers (or an error), and the wall-clock duration.

For library embedders (no apiserver socket), every `NydusCore` owns a
`nydus_core::Metrics` of its own, `core.metrics()`, and a
`nydus_core::OndemandRecorder` of its own, `core.ondemand_recorder()`. The metrics
move only through the `collect_*_metrics` methods the data path calls; their
values are read from `core.metrics().registry()`, a `prometheus::Registry`:
`gather()` returns the metric families by name, label and value, and a
`prometheus::TextEncoder` turns them into the same text exposition the daemon
serves, which a hypervisor's stats endpoint can serve as is or parse with the
Prometheus client libraries (`expfmt` in Go, `prometheus-parse` in Rust); the
ondemand record is `core.ondemand_json()`.
Two cores never share a counter or an ondemand record, so a sandbox's endpoint reports
its image alone; `nydus fuse`, which builds its reader directly, creates the
one `Metrics` and `OndemandRecorder` of its mount the same way. A non-zero
`nydus_backend_read_total{type="ondemand"}` means the prefetch did not
cover the access pattern and the workload fell back to the network.

Exported metrics:

Every name is `nydus_<subsystem>_<operation>_<unit>`: the `nydus` namespace,
the module recording the metric as the subsystem (`backend` for the blob
backend's reads, `storage` for the prefetch tasks, `cache` for the chunk
groups the local blob cache serves and fills,
`fs` for the FUSE operations), then the operation in the singular, the way
dragonfly-client-metric names them. Counters end in
`_total`, byte counters in `_bytes_total`, duration histograms in
`_duration_milliseconds` (exponential buckets from 1 ms to 2^23 ms), the
gauge in its unit alone (`nydus_cache_bytes`). A count
with failures has a `_failure_total` twin counting them, the way
dragonfly-client-metric does, and a duration histogram observes the
successes alone. Dimensions are labels, each with a fixed vocabulary, the
`Display` of the enum that names it:

| Label | Meaning | Values |
| --- | --- | --- |
| `type` | what triggered the backend read, or what wrote the chunk group | `ondemand`, `prefetch`; on the cache writes also `redirect` |
| `source` | what the backend reads its bytes through | `local`, `http`, `http_proxy`, `dragonfly`, `fallback` |
| `reason` | why the cache write failed | `decode`, `checksum`, `io`, `unknown_source` |
| `status` | whether the image bytes are in the local cache | `cached`, `uncached` |
| `operation` | the FUSE operation | `lookup`, `read`, `getattr`, ... |

`source` follows the backend configuration: `local` for the local directory
backend, `http` for the registry backend reading the origin directly,
`http_proxy` when it reads the origin through `http.proxy`, and `dragonfly`
for the registry backend with `dragonfly` configured. An on-demand read the
proxy or the seed peers could not serve falls back to the origin, under
`fallback.rate_limit`, and is counted under `fallback` from then on,
whether the origin serves it or fails it. A read that fails without falling
back, on a `403` or `404` of the proxy or the seed peers, stays under the
configured source, and so does one that fails on its token fetch or on a
redirect without a `Location`. Each fallback is also in the logs as
`request failed, falling back to the origin`.

Backend (`nydus_backend_*`):

- `nydus_backend_read_total{type,source}`,
	`nydus_backend_read_failure_total{type,source}` — backend range reads,
	failed ones included, and the failed ones alone. A read counts once,
	however many seed peers it tried and whether it fell back to the origin.
- `nydus_backend_read_bytes_total{type,source}` — compressed bytes the
	successful reads returned.
- `nydus_backend_read_duration_milliseconds{type,source}` — duration
	histogram of the successful reads, from the request until the reader took
	the last byte. The reader's own pace is part of it: a registry read
	buffers four body chunks ahead of its reader and then waits for it, and a
	local read is timed until its reader is dropped. A busy CPU or a slow
	disk behind the reader, decompressing, verifying and writing the cache,
	raises it the way a slow backend does, so read it as an upper bound on
	the backend's latency, not as the network's alone.
- `nydus_backend_fetch_token_total`, `nydus_backend_fetch_token_failure_total`,
	`nydus_backend_fetch_token_duration_milliseconds` — registry bearer token
	fetches triggered by `401 WWW-Authenticate: Bearer` challenges
	(deduplicated per concurrent handshake), how many failed, and the
	duration histogram of the successful ones.

Storage (`nydus_storage_*`):

- `nydus_storage_prefetch_task_total`,
	`nydus_storage_prefetch_task_failure_total` — blob prefetch attempts and
	how many failed.

Cache (`nydus_cache_*`):

- `nydus_cache_read_total`, `nydus_cache_read_bytes_total` — chunk groups
	an on-demand read found in the local cache, needing no backend read, and
	their uncompressed bytes. Only on-demand reads read the cache: a chunk
	group it did not hold is fetched from the backend and counted as a write
	below, and a prefetch skipping a chunk group another reader or process
	already cached is no read at all.
- `nydus_cache_write_total{type}`,
	`nydus_cache_write_failure_total{type,reason}`,
	`nydus_cache_write_bytes_total{type}` — chunk groups written into the
	cache, failed ones included, the failed ones alone, and the uncompressed
	bytes of the successful ones: `type="ondemand"` after an on-demand miss,
	`type="prefetch"` by the prefetch of a regular blob, `type="redirect"`
	filled into a source blob from the ondemand blob during
	phase-0 prefetch. A failure is a group that did not reach the cache,
	`reason` saying why: `checksum`, its crc32c mismatched the blob meta
	(corruption in transit or at rest); `decode`, it did not decompress to
	its declared size, or on a `redirect` fill the redirect points past its
	source blob's chunk groups (a stale optimize artifact); `io`, the cache
	file refused the write, a full disk for one, in which case a FUSE read is
	still served from the backend, uncached, while the frontends that hand
	the cache file to the kernel fail the read; and on the `redirect` fills `unknown_source`,
	the redirect names a blob the image does not have. Normally zero. Summing `type="ondemand"` across the instances sharing a
	cache directory shows how much duplicate fetching they do. After an
	optimized mount's prefetch quiesces,
	`nydus_cache_write_total{type="redirect"}` equals the number of recorded
	chunk groups filled into local storage.
- `nydus_cache_bytes{status}` — a gauge of the image the cache serves,
	its uncompressed bytes split by whether the cache file holds them:
	`status="cached"` the chunk groups ready in the cache file, whoever
	wrote them, `status="uncached"` the rest. It is computed when `/metrics`
	is gathered, by a collector reading the chunk group maps every process
	using the cache directory shares (the way the prometheus crate's process
	collector reads `/proc`), so a group another daemon filled counts the
	moment it is ready. The label partitions the image, so
	`sum without (status) (nydus_cache_bytes)` is the image's total, every
	chunk group of the blobs opened so far (every blob up front for the
	kernel-served modes, lazily for FUSE) with the ondemand blob
	excluded since its groups land in their source blobs, and
	`nydus_cache_bytes{status="cached"} / ignoring (status) sum without
	(status) (nydus_cache_bytes)` is how much of it is cached. The way
	mysqld_exporter's `mysql_global_status_innodb_buffer_pool_pages{state}`
	splits a cache's pages, never a label mixing a total with its part.

Filesystem (`nydus_fs_*`):

- `nydus_fs_op_total{operation}`, `nydus_fs_op_failure_total{operation}` — FUSE
	operations by op (`read`, `lookup`, `getattr`, ...), failed ones
	included, and the failed ones alone. A `lookup` of a name the directory
	does not hold and a `getxattr` of an attribute the file does not carry
	(`ENODATA`) are not failures.
- `nydus_fs_op_duration_milliseconds{operation}` — duration histogram of the
	successful FUSE operations by op.


## Artifact Model

### Build outputs

`nydus build` can materialize up to two distinct artifacts:

1. Full blob.
2. Optional standalone bootstrap.

Current output shapes:

- `--blob <path>` writes one full blob exactly at `<path>`.
- `--blob-dir <dir>` writes one full blob at `<dir>/<full_blob_sha256>`.
- `--bootstrap <path>` additionally writes a standalone metadata-only bootstrap.

### Full blob byte layout

The full blob is the primary layer artifact. Its byte layout is:

1. Encoded data region.
2. Optional zero padding to the next 4 KiB boundary.
3. Bootstrap region.
4. Optional zero padding to the next 4 KiB boundary.
5. Blob meta region (absent for native `erofs-*` layers).
6. Footer.

The order matters: the file is `data + bootstrap + blob_meta + footer`, not
`bootstrap + data`. The data region is first so build can append encoded chunk
groups directly into the final artifact without copying them behind metadata
later.

```text
full blob file: <full_blob_sha256>

+-------------------------------+  byte 0
| encoded data region           |
| chunk groups, each one zstd   |
| frame or stored plain         |
+-------------------------------+  byte = footer.compressed_data_offset + footer.compressed_data_size
| padding to 4 KiB alignment    |
+-------------------------------+  byte = footer.bootstrap_offset
| bootstrap (zstd frame)        |
|  decodes to the EROFS image:  |
|  block 0                      |
|  +-------------------------+  |
|  | 0x0000..0x03ff zeros    |  |
|  | 0x0400..0x047f sb       |  |
|  | 0x0480.. device slots   |  |
|  | rest of block 0 = zeros |  |
|  +-------------------------+  |
|                               |
|  device table may continue   |
|  through later head blocks   |
|  meta_blkaddr..N-1           |
|  +-------------------------+  |
|  | inode slots             |  |
|  | inode xattr bodies      |  |
|  | chunk index arrays      |  |
|  | directory data blocks   |  |
|  +-------------------------+  |
+-------------------------------+  byte = footer.bootstrap_offset + footer.bootstrap_size
| padding to 4 KiB alignment    |
+-------------------------------+  byte = footer.blob_metadata_offset
| blob meta                     |
| header, then tables           |
| groups, chunks, digests       |
| zero padding to 4 KiB         |
+-------------------------------+  byte = footer.blob_metadata_offset + footer.blob_metadata_size
| blob footer                   |
+-------------------------------+  EOF
```

The footer is fixed at 4096 bytes and is always located at EOF. The fields
occupy the first 80 bytes; the remaining bytes are reserved — writers zero
them, readers ignore them, and corruption is caught by the footer crc32c.
There is no version: unknown `feature_compat` bits are ignored and unknown
`feature_incompat` bits reject the blob, like the blob meta header. A new
field takes reserved bytes together with a feature bit announcing it.

```text
BlobFooter

u8  magic[8]           "NDFOOTER", raw ASCII bytes written as-is
u32 feature_compat     unknown bits ignored
u32 feature_incompat   unknown bits reject the blob
u32 crc32              crc32c over footer bytes with this field zeroed
u32 bootstrap_crc32    crc32c over the whole bootstrap region, padding
                       included; zero without a bootstrap
u64 compressed_data_offset
u64 compressed_data_size
u64 bootstrap_offset
u64 bootstrap_size              4 KiB multiple, zero for an ondemand blob
u64 bootstrap_compressed_size   exact zstd frame bytes when the
                                BOOTSTRAP_ZSTD feature is set, else 0
u64 blob_metadata_offset
u64 blob_metadata_size          4 KiB multiple, zero exactly when the
                                RAW_DEVICE feature is set
u8  reserved[4016]     writers zero, readers ignore
```

The `magic + feature_compat + feature_incompat + crc32` prefix matches the
blob meta (`NDBLMETA`).

Reader validation requires:

```text
compressed_data_offset + compressed_data_size <= bootstrap_offset
bootstrap_offset + bootstrap_size <= blob_metadata_offset
blob_metadata_offset + blob_metadata_size <= footer_offset
```

The inequalities allow alignment padding between regions, and a newer
writer may add a region between the blob meta and the footer. Offsets, region
sizes except the compressed data size, and the footer offset must be 4 KiB
aligned. Every offset and size is a byte count. Opening the embedded
bootstrap (merge, check, single-blob mounts) verifies `bootstrap_crc32`
before decoding it.

The bootstrap region stores the metadata-only EROFS image as a single zstd
frame (footer incompat flag `BOOTSTRAP_ZSTD = 1 << 0`), padded with zeros to
the 4 KiB region boundary; `bootstrap_compressed_size` carries the exact frame
length so readers decode without trusting the zero tail. An empty bootstrap
(ondemand blobs) keeps the flag clear and the size zero. When `--bootstrap` is
specified, its inode metadata comes from the decoded region, but the device
table is retargeted to the full-blob digest and flattened mapped addresses, and
the superblock checksum is recomputed. The standalone file is therefore not
byte-for-byte identical to the embedded bootstrap.

A native `erofs-*` layer sets the incompat feature `RAW_DEVICE = 1 << 1`: its
data region is the raw EROFS device the kernel reads, there is no blob meta
region (`blob_metadata_size` is zero) and a bootstrap is mandatory. Readers that
do not know the feature reject the blob; readers that do never fetch it on
demand.

### Bootstrap region details

Within the bootstrap region:

- `superblock.blocks` counts only bootstrap blocks, not the entire full blob.
- the device table starts in block 0 immediately after the superblock.
- the metadata area starts at `superblock.meta_blkaddr` and contains inode
	bodies, xattrs, chunk index arrays and directory data. This is block 1 for
	up to 23 device slots; a larger device table occupies additional head blocks.
- the first 32-byte slot of the metadata area stays empty, so the root inode
	has nid 1 and no inode has nid 0. A kernel EROFS mount reports the nid as
	`d_ino`, and glibc before 2.37 drops a `readdir` entry whose `d_ino` is 0:
	with the root at nid 0, `.` and `..` of the root and `..` of its
	subdirectories went missing from listings.
- directories are laid out like `mkfs.erofs` does: the full 4KiB blocks of
	dirent data go to the data area, and the partial last block is packed right
	behind the inode header (`EROFS_INODE_FLAT_INLINE`, `i_size` is the exact
	used length) whenever header + xattrs + tail fit in the inode's block. A
	directory whose data ends on a block boundary, or whose tail does not fit,
	stays `FLAT_PLAIN` with block-padded data. Looking a name up in a small
	directory therefore costs one metadata block instead of two.
- inodes are allocated breadth first: the root, then for each directory (in
	that order) all of its children back to back, hardlinked inodes once under
	their first parent, and inodes outside the tree (the z_erofs packed inode)
	last. A directory's inline dirents and its children's inodes thus share a
	few consecutive blocks, so listing or `stat`-ing siblings touches one or two
	metadata blocks rather than one per child. Both rules shrink the merged
	bootstrap several-fold and cut the metadata reads of a cold start; they apply
	to every image nydus builds or merges.

### Automatic FUSE xattr optimization

Build, merge, and optimize record `trusted.nydus.no_xattr` with the exact value
`1` on the bootstrap's root inode when the final tree contains no FUSE-visible
xattrs. This is an EROFS inode xattr inside the bootstrap bytes, not an xattr
on the host bootstrap file, an EROFS feature bit, or a blob footer flag.

The shared build/merge/optimize flattening traversal accumulates whether any
emitted inode has visible xattrs and finalizes the root marker before metadata
layout. No separate inode-list scan is needed. Inherited root markers are
replaced or removed, so an upper layer's marker
cannot hide attributes on surviving lower-layer inodes. Root `trusted.nydus.*`
attributes are internal and excluded from the decision; attributes on all
other inodes count, including empty values and internal-looking names, because
FUSE only hides that namespace on the root inode. Visible attributes are always
serialized, regardless of the optimization.

Bootstrap renderers preserve the finalized attributes and do not recompute
the marker. Code that constructs inode lists directly or changes visible xattrs
after flattening must finalize or invalidate the root marker before rendering.
Adding root internal prefetch attributes does not change the decision.

FUSE reads the root marker once during initialization. The exact name and value
enable `ENOSYS` replies for getxattr/listxattr, allowing Linux FUSE to stop
forwarding subsequent requests for each operation. Missing or unknown values
do not enable the optimization. There is no CLI or environment override and no
full-tree mount-time scan. Root metadata read errors fail initialization rather
than being mistaken for absence of xattrs.

The marker is present in embedded, standalone, merged, and optimized bootstraps
when their final tree qualifies. It is hidden by the existing root internal
xattr filter and omitted from exported OCI tar attributes. Non-FUSE readers
and native EROFS mounts do not use it to disable xattr support.

## On-disk Metadata Design

### Superblock

The superblock continues to provide:

- `extra_devices`
- `devt_slotoff`
- primary image block count
- native EROFS `sb_checksum` verification for the bootstrap image

It does not carry the blob identity itself. It only points to the device table.
Both per-layer bootstraps generated by `nydus build` and merged bootstraps
generated by `nydus merge` pass through the same bootstrap writer, so both set
`EROFS_FEATURE_COMPAT_SB_CHKSUM` and write the EROFS superblock crc32c.

### Device table and chunk address semantics

Each external blob device is represented by one `ErofsDeviceSlot` entry.

The entire `tag[0..64]` stores 64 lowercase SHA256 hex characters, not a raw
32-byte digest followed by zeros. The embedded single-layer bootstrap identifies
the encoded data region; the standalone bootstrap and merge output identify
the full blobs in the store. Optimize appends the full digest of its ondemand
artifact without changing the original source-blob identities.

`blocks_lo` stores the decoded external-device block count. `uniaddr_lo` stores
its mapped start for flattened layouts; `blocks_hi`, `uniaddr_hi` and reserved
bytes are zero. These are 32-bit fields with the bounds described above.

Regular file chunk indexes continue to use `blkaddr` and `device_id`, where:

- `device_id` is only a device-table index;
- `blkaddr` for external data is a logical uncompressed external-device block
	address and is not rebased by the bootstrap size.

Example:

```text
first logical external data block starts at offset 0
	blkaddr = 0
	logical byte offset = 0 * 4096

blob_meta then maps that logical byte offset to a compressed range in the full
blob's data region. ChunkGroupIndexTable gives the group covering the index entry
start; comparing with the next group start corrects the answer at most once.
The ChunkGroupTable entry gives
the encoded `compressed_offset` (for example 0 for the first encoded
chunk_group).
```

Blob identity is therefore attached to the device slot, not to the chunk index
and not to the superblock directly.

### Blob ID semantics

An embedded single-layer bootstrap stores the SHA256 of its encoded data
region. Standalone and merged bootstraps instead name the full blobs used by
the content store or registry.

This avoids a self-reference problem:

- the full blob contains bootstrap metadata;
- bootstrap metadata contains the blob identifier;
- hashing the full file while embedding that hash into the file would be circular.

At the same time:

- the full blob file name written by `--blob-dir` is the SHA256 of the whole
	full blob artifact;
- only the embedded bootstrap's self-reference uses the data-region SHA256;
	standalone and merged device slots use full-blob SHA256. An explicit
	`--blob-id` override is supported only for local filename-based resolution.

### Blob meta region layout

Chunk-based blobs contain this metadata both as a `.blob.meta` sidecar and
verbatim before the full blob's footer. Native `erofs-*` blobs omit it.
There is no format version: compatibility is decided EROFS-style by feature
bits in the header and in every table header, so a newer writer can add
tables, table header fields and entry fields that older readers skip.

The encoded payload contains tightly concatenated chunk bytes, while the
cache address space starts every chunk on a 4096-byte boundary. Groups tile
both spaces without additional group padding.

```text
Header (24 bytes)
table_count tables back to back, each at the next 8-byte boundary:
  ChunkGroupTable        type 1  24-byte header + (group_count + 1) * 24 bytes
  ChunkLengthTable        type 2  16-byte header + chunk_count * 4 bytes
  ChunkGroupIndexTable type 3  24-byte header + ceil(cache_bytes / bytes_per_chunk_group_index) * 4 bytes
  ChunkGroupDigestTable       type 4  24-byte header + group_count * 32 bytes, when enabled
  ChunkGroupRedirectTable     type 5  16-byte header + group_count * 8 bytes, ondemand blobs only
Zero padding to a 4096-byte multiple
```

All integers are unsigned and little-endian. Writers zero every reserved
field, the alignment and the tail padding; readers ignore them, and
corruption there is caught by the crc32c. The file must end exactly at the
4096-byte boundary after the last table, so no byte is undescribed.

#### Header

| Offset | Field | Bytes | Meaning |
|---:|---|---:|---|
| 0 | `magic` | 8 | ASCII `NDBLMETA` |
| 8 | `feature_compat` | 4 | Compatible features; unknown bits are ignored |
| 12 | `feature_incompat` | 4 | Incompatible features; unknown bits reject the file. None is defined yet |
| 16 | `crc32` | 4 | CRC32C of all metadata including padding, with this field zeroed |
| 20 | `table_count` | 2 | Tables following the header |
| 22 | `reserved` | 2 | Writers zero it, readers ignore it |

The first 20 bytes (`magic`, both feature words, `crc32`) are frozen for
every nydus record format, including the footer: any reader can always tell
whether it supports a file. The header holds only what concerns the whole
file; parameters of a table live in that table's header extension.

#### Table header

Every table starts with a 16-byte header; a table type may define an
optional header extension behind it and then declares the larger
`header_size`; entries start at `header_size`. The first table
starts at offset 24, and each next one at the first 8-byte boundary after
the previous table, so the headers alone describe the layout.

| Offset | Field | Bytes | Meaning |
|---:|---|---:|---|
| 0 | `type` | 2 | Nonzero and unique; `0x8000` and above are private |
| 2 | `header_size` | 2 | At least 16 and the known size, a multiple of 8 |
| 4 | `feature_compat` | 2 | Compatible table features; unknown bits are ignored |
| 6 | `feature_incompat` | 2 | Incompatible table features; unknown bits reject the file. None is defined yet |
| 8 | `entry_size` | 4 | Bytes per entry, at least the known entry size |
| 12 | `entry_count` | 4 | Entries |

Types 1 through 5 are the core tables above; nydus allocates the next ones
from 6. ChunkGroupTable, ChunkLengthTable and ChunkGroupIndexTable are
mandatory. Every table, whatever its type, is subject to the same rule:
unsupported `feature_incompat` bits reject the file, and a table of unknown
type is otherwise skipped. A new table that older readers may ignore leaves
`feature_incompat` zero; one they must understand sets an incompat bit.

A table is exactly `header_size + entry_size * entry_count` bytes. Readers
reach entry `i` at `header_size + i * entry_size`, so a newer writer may
append fields to a table header or to every entry; older readers read the
fields they know and skip the rest. A changed meaning needs a new table
type or an incompat feature instead.

Header extensions, optional per table type:

| Table | Offset | Field | Bytes | Meaning |
|---|---:|---|---:|---|
| ChunkGroupTable | 16 | `max_blocks_per_chunk_group_bits` | 1 | A chunk group covers at most `4096 << value` bytes; at most 19 (2 GiB) |
| ChunkGroupTable | 17 | `compressor` | 1 | 0 plain, 1 Zstandard, 2 LZ4; unknown values reject the file |
| ChunkGroupTable | 18 | `reserved` | 6 | Writers zero it, readers ignore it |
| ChunkGroupIndexTable | 16 | `blocks_per_chunk_group_index_bits` | 1 | Lookup span is `4096 << value` bytes; at most `max_blocks_per_chunk_group_bits` |
| ChunkGroupIndexTable | 17 | `reserved` | 7 | Writers zero it, readers ignore it |
| ChunkGroupDigestTable | 16 | `algorithm` | 1 | 1 BLAKE3 group digest; a reader that does not know the value treats the blob as undigested |
| ChunkGroupDigestTable | 17 | `reserved` | 7 | Writers zero it, readers ignore it |

The default `max_bytes_per_chunk_group` is 8 MiB (bits 11), and `bytes_per_chunk_group_index`
2 MiB (bits 9). Setting the group minimum to 4, 8 or 16 MiB writes
blocks_per_chunk_group_index_bits 10, 11 or 12 respectively. File chunk size and
build-time grouping threshold are not recorded. Optimized blobs derive
their own `bytes_per_chunk_group_index` from the copied groups, so their `blocks_per_chunk_group_index_bits` is not
necessarily 9.

#### ChunkGroupTable

Each entry is 24 bytes; offsets below are relative to its start.

| Offset | Field | Bytes | Meaning |
|---:|---|---:|---|
| 0 | `compressed_offset` | 8 | Encoded group start relative to the blob data region |
| 8 | `logical_block_offset` | 4 | Group start in the logical address space the cache mirrors, in 4096-byte blocks |
| 12 | `first_chunk_index` | 4 | First entry of this group's run in ChunkLengthTable |
| 16 | `uncompressed_size` | 4 | Sum of actual chunk lengths, excluding block padding; not the logical size |
| 20 | `uncompressed_crc32` | 4 | CRC32C of the decoded, tightly packed bytes |

Subtract the current entry from the next to obtain encoded length, cache
block count and chunk count. All three starts increase strictly for real
groups. The block and chunk starts begin at zero; the first compressed
offset may be larger, so a newer writer may put bytes ahead of the first
group in the data region. A group holding one chunk of at least
`bytes_per_chunk_group_index` is a large chunk; any other group is a pack.
There is no special zero-member representation.

The last entry ends the table: its first three fields contain total data
bytes, total cache blocks and total chunks; its payload size and CRC fields
are reserved (written zero, ignored by readers).
The group count is therefore the entry count minus one; the header does not
store it. The last entry has no ChunkGroupDigestTable or ChunkGroupRedirectTable entry. An empty
blob has just this zero last entry and no other table entries.

Stored size equal to decoded payload size means plain data, even if the
ChunkGroupTable header declares a compressor. Otherwise the payload is compressed; the builder
stores it plain unless compression saves at least 30%. Runtime backends add
the data-region base offset before issuing the encoded range read.

#### ChunkLengthTable

Each entry is a nonzero `chunk_byte_length` stored as a four-byte integer.
Every stored chunk has an entry, including large chunks. The table is ordered
by group, then by chunk within each group. Holes have no entry or payload.

Chunk lengths sum to the group's decoded payload size. Their individually
rounded block counts sum to the group's cache span. Thus the same lengths
split the tight payload and recover each chunk's block-aligned cache address.

#### ChunkGroupIndexTable

Each entry is a four-byte `group_index` naming the group covering the
corresponding index entry's **first byte**. Every non-final group must span at
least one index entry; the final group may be shorter. The table is mandatory
for every nonempty blob, including ondemand blobs.

For a checked cache byte offset:

```text
span_index = cache_byte_offset / bytes_per_chunk_group_index
group_index = ChunkGroupIndexTable[span_index]
if cache_byte_offset >= ChunkGroupTable[group_index + 1].uncompressed_block_offset * 4096:
    group_index += 1
```

At most one group boundary lies inside a index span, so this is worst-case
O(1): direct indexing, one comparison and at most one increment. There is no
binary-search fallback, bitmap or popcount. At the default `bytes_per_chunk_group_index` the index
costs four bytes per 2 MiB of cache address space.

The parser verifies the crc32c and the feature words, bounds every table of
the directory, resolves the known tables through their headers with checked
arithmetic, cross-checks their entry counts against the ChunkGroupTable
last entry, then validates every chunk, group and index entry. The mapped
reader verifies the index in place; it does not allocate or rebuild a second
lookup structure. File mappings still consume page-cache memory when
accessed. The bytes are kept verbatim, so saving or caching a loaded blob
meta preserves the tables the reader does not know.

#### Chunk group digest

- The digest table has one entry per chunk group: entry `i` names group
	`i`'s content, the BLAKE3 digest of the group's chunks back to back with
	no padding, which is the group's uncompressed payload. A group holding
	one chunk therefore carries that chunk's plain content digest, so every
	chunk of at least the chunk group minimum size is addressable by its
	content digest. The table uses 32 bytes per group rather than per chunk,
	so its reduction depends on the number of chunks per group. These digests
	are the identities a content-addressed cache uses for groups.
- The runtime checks a fetched group against its `crc32c` only
	(`storage.skip_verify_checksums`); the digest names it. A group a restart
	left unconfirmed in the cache file is always checked against both before
	it is reused.

Redirect details (ondemand blobs only):

- Entry `i` is 8 bytes: a two-byte nonzero `source_blob_index`, the EROFS
	device index of a source blob, two reserved bytes, and a four-byte
	`source_chunk_group_index`, a group within it.
	Group `i`'s encoded bytes, payload size, chunk lengths,
	digest and `crc32c` are those of the source group, copied verbatim, so
	the ondemand blob preserves each source's chunk lengths and compatible
	compressor and is decoded with the same code path. Its groups tile their own address space
	in access order (the ondemand blob's `uncompressed_block_offset` values are its own), with
	a power-of-two `bytes_per_chunk_group_index` no larger than any non-final copied group.
- The runtime never builds a cache for an ondemand blob: each decoded group is
	written into the source blob's cache at the source group's blocks and
	marked ready there. See [Ondemand blob layout](#ondemand-blob-layout).

Address-to-group lookups are O(1) and need no derived index: ChunkGroupIndexTable names the group
of an address (see above), the group row and its successor bound the backend
range, the address span and the chunk run, and a chunk within a pack is
found by walking the run's lengths (at most a group span of them). The
reader validates the tables once and then maps the region read-only;
no auxiliary lookup table is built in memory at open. Range reads spanning
several groups, fetch-window planning, decoding and validation still cost
time proportional to the groups or bytes processed. Cache hits read the
decoded cache directly; misses fetch, decode, validate and scatter chunks
before publishing readiness. The cache readiness bitmap is separate from
the immutable metadata's address index.

The writer does not bias `compressed_offset` by the bootstrap size. Only the
data region as a whole is padded to a 4 KiB boundary (so the embedded
bootstrap that follows starts on a block); chunk groups themselves are not
individually padded.

### Blocks, chunks and chunk groups

The units live in two address spaces: blocks and chunks are defined on the
**decoded** (uncompressed, padded) external-device address space that EROFS
chunk indexes point into, while chunk groups map consecutive spans of it onto the
**encoded** data region stored in the full blob. The figures below use
1 MiB chunks (256 blocks) and a 64 KiB chunk group minimum size
(`--chunk-size 1mib --chunk-group-minimum-size 64kib`), so that a medium
chunk shows up as a group of its own and a pack of small files stays
short; with the defaults (2 MiB chunks and a 2 MiB minimum) A p1 below
would join the pack instead.

Chunks are split **per file**: every regular file is cut independently into
`--chunk-size` chunks, and a file's final chunk keeps only its real size
instead of being padded to a full chunk:

```text
           file A (1 MiB + 700 KiB)   file B (2 MiB)           file C (300 B)
           +--------+------+    +--------+--------+    +---+
           | A p0   | A p1 |    | B p0   | B p1   |    | C |
           |1 MiB   |700KiB|    | 1 MiB  | 1 MiB  |    |300|
           | BLAKE3 |BLAKE3|    | BLAKE3 | BLAKE3 |    |   |
           +--------+------+    +--------+--------+    +---+
```

A fully-zero chunk — a real filesystem hole reads back as zeros, and so does
zero-filled data — is never stored: the builder emits the standard EROFS null
chunk index (`startblk_lo == 0xffffffff`, unused high fields zero) instead. Hole chunks occupy no
bytes in the data region, get no chunk entry, and never touch the blob cache
at runtime: the core read paths satisfy them with zeros directly, and native
EROFS mounts decode the null address in-kernel the same way.

The chunks are then placed into chunk **groups**, laid out back to back in
the decoded address space, each spanning exactly its chunks' blocks. A whole
chunk — A p0, B p0, B p1 — or one that reaches the chunk group minimum
size (64 KiB here) — A p1, 700 KiB — is a group of its own, its encoded
bytes one frame that a content-addressed cache can serve by the chunk's
digest. Smaller chunks are packed in order: C (300 bytes, one block) opens
a shared group and the small files after it join it, each starting on its
own 4 KiB block, until a chunk's digest marks a boundary once the pack
spans the chunk group minimum size (low six bits zero) or twice it (low
five bits
zero), or one would take the pack past four times the minimum, and the
pack closes there. A large chunk arriving in
between closes as its own group without disturbing the pack. Groups are
emitted in index order, and the chunk indexes take their block addresses
from the finished layout:

```text
blkaddr    0        256      512      768      943 944  ..
           |        |        |        |        |   |
           +--------+--------+--------+--------+---+-+-+---
           | A p0   | B p0   | B p1   | A p1   |C|D|..| ..
           +--------+--------+--------+--------+---+-+-+---
group      0        1        2        3        4
ChunkGroupTable: uncompressed_block_offset 0, 256, 512, 768, 943, ..;
			payload_size 1048576, 1048576, 1048576, 716800, |C|+|D|+..;
			first_chunk_index 0, 1, 2, 3, 4, 7 (group 4 holds three chunks)
ChunkLengthTable: 1048576, 1048576, 1048576, 716800, 300, |D|, ..
```

Within a group the chunks' **bytes** are the group's payload, back to back
with no tail padding (C's 300 bytes, then D, ...); the group is compressed
as one zstd or LZ4 stream and the groups are packed back to back as the
data region:

```text
           group 0   group 1   group 2   group 3   group 4        group 5
           | A p0    | B p0    | B p1    | A p1    | C, D, ..     |
           v         v         v         v         v              v
+-----------+---------+---------+---------+--------------+----------+---
| zstd(A p0)|zstd(Bp0)|zstd(Bp1)|zstd(Ap1)|zstd(C,D,..)  | group 5  |
+-----------+---------+---------+---------+--------------+----------+---
^ compressed_offset(0) = 0                               ^ compressed_offset(5)
```

A group that does not shrink below 70% of its payload is stored plain
instead, its chunks then sitting at their dense offsets. Every group carries
a CRC32C over its decoded payload.

The group is the compression, on-demand read and cache-fill unit: a read of C
fetches and decodes group 4 (with the groups of its fetch-size cell) and
nothing else of the blob, then writes the group's chunks onto their blocks,
leaving the tail of each block zero.

Hash and validation summary:

- **BLAKE3 per chunk group** (blob meta digest table, one entry per group)
	— the content identity of the group, BLAKE3 over its decoded payload,
	for a large chunk the chunk's own digest (see
	[Chunk group digest](#chunk-group-digest)); what a mount checks a group
	in the cache against, with its CRC32C, after a restart.
- **CRC32C per chunk group** (blob meta chunk group entry) — validated after
	every fetch and decode, on demand and prefetch alike.
- **SHA256 over the data region** — written into the bootstrap device slot as
	the blob id.
- **SHA256 over the whole full blob** — the artifact file name (`--blob-dir`)
	and the OCI layer digest.
- **CRC32C in the blob meta header and blob footer** — checked before either
	structure is trusted; the footer's `bootstrap_crc32` covers the embedded
	bootstrap region, checked before it is decoded.

### Ondemand blob layout

`nydus optimize` emits one extra "ondemand" blob and appends it to the image
as a new layer. It is a full blob without an embedded bootstrap
(`bootstrap_size = 0`) whose blob meta carries a ChunkGroupRedirectTable:
every chunk group is a byte-exact copy of a recorded chunk group of a source
blob — encoded payload, payload size, chunk lengths, digest and CRC32C —
laid out in first-access order, and the redirect table names the source
blob and chunk group of each copy. Groups are decoded for validation but
their encoded bytes are copied without recompression, so the blob shares the sources' compressor
and introduces no new filesystem addresses.

```text
ondemand blob — named by SHA256(full blob), one new nydus layer

+--------------------------------+  byte 0
| chunk groups                   |
|  verbatim copies of the recorded |
|  source groups, in first-access|
|  order                         |
+--------------------------------+
| blob meta (has ChunkGroupRedirectTable)  |
|  Header (24 bytes, crc32c)      |
|  ChunkGroupTable                    |
|  ChunkLengthTable                    |
|  ChunkGroupIndexTable             |
|  ChunkGroupDigestTable                   |
|  ChunkGroupRedirectTable                 |
|   (source blob, source group)  |
+--------------------------------+
| footer (bootstrap_size = 0)    |
+--------------------------------+
```

The rewritten bootstrap appends the ondemand blob as a new device slot and
leaves every chunk index untouched: the filesystem keeps reading the source
blobs, and the ondemand blob is never addressed through it. The root inode's
`trusted.nydus.prefetch.blobs` xattr lists the ondemand device first, so
phase-0 prefetch streams it in one sequential pass and writes each decoded
group into the *source* blob's cache at the source group's blocks, marking the
source group ready:

```text
phase-0 prefetch of the ondemand blob

fetch groups -> decode -> CRC32C check -> <source digest>.blob.data at the
                                          source group's blocks
                                          + source group map bit set
```

The workload's reads of the recorded groups are then cache hits on the source
blobs; a source blob is only fetched for groups the record did not cover.
Source groups another process already cached are skipped without being
fetched, so a node running several instances of the image streams each hot
group once. The ondemand blob never builds a cache file of its own, and an
ondemand blob is never itself a source for another `nydus optimize` run (the
command refuses it). See [Optimize](#optimize) for the CLI and
[Blob prefetch](#blob-prefetch) for the scheduling details.

### Merge output

The merge command emits an overlaid standalone bootstrap that references one or
more previously built full blobs. A repeated large chunk of an upper layer
points at the lowest layer's copy (see [Chunk dedup](#chunk-dedup)).

## z_erofs Layers

The chunk-based format above keeps file data in nydus-defined chunk groups
that a nydus daemon fetches on demand and decodes. `nydus build --compressor
erofs-lz4` or `--compressor erofs-zstd` instead produces a native **z_erofs**
layer: the data region is an EROFS device the kernel decompresses itself
(`--compressor erofs-none` produces the uncompressed native counterpart, the
padded chunk address space as a device). Native layers are made for block
devices: a kernel mount reads the store file directly as a `device=` (a cloud
disk such as EBS, a local volume, a virtio-blk image: no daemon, per-request
charging, so the layout minimises read requests). They are never lazily
loaded by the nydus daemons — the registry backend rejects them and the
on-demand frontends have no cache file for them; `nydus fuse` and `nydus
export` read them whole from a local store, decompressing pclusters in
userspace, which is how `nydusify check` and the nydus-to-OCI conversion
handle them on any kernel.

### Layer layout

A native layer is a full blob without the blob meta region (`[layer
data][bootstrap][footer]`, see [Full blob byte layout](#full-blob-byte-layout)):

- **Layer data**: the raw EROFS data region at offset 0, nothing else. For
	z_erofs it is LZ4 or zstd pclusters of at most 64KiB plus the packed inode;
	for `erofs-none` it is the padded chunk address space. It is an EROFS
	*extra device*.
- **Bootstrap**: a complete single-layer EROFS image (`[head | metadata]`)
	whose device table has one slot mapping the layer data just past the
	bootstrap, on a 512KiB boundary. The embedded copy names the data region by
	its SHA256 (the file cannot contain its own digest); the standalone copy
	written by `--bootstrap` names the full blob, i.e. the store file. Either
	mounts on its own with `device=<layer data>`.
- **Footer**: `RAW_DEVICE` incompat feature, `blob_metadata_size = 0`. There
	is no blob meta and no `.blob.meta` sidecar: nothing describes fetch
	granularity because nothing fetches the layer on demand.

Inside the layer data:

- Regular files larger than 64KiB become `COMPRESSED_FULL` inodes: full
	lcluster indexes (8 bytes per 4KiB logical block) behind the inode header,
	HEAD1 pclusters spanning several lclusters with `CBLKCNT` carrying the
	physical size (`BIG_PCLUSTER`), compressed payload tail-aligned in its
	pcluster (`ZERO_PADDING`), and per-lcluster PLAIN blocks whenever a window
	does not shrink by a block (the `mkfs.erofs` layout). Pclusters are packed
	greedily with `LZ4_compress_destSize`: each consumes as much source as
	fits into 64KiB of output, rounded down to whole lclusters. A compressed
	last pcluster that ends inside an lcluster indexes only its whole
	lclusters and is closed by a PLAIN index at the EOF offset with block
	address 0, as `mkfs.erofs` writes it: kernels before 6.0 size the last
	extent up to the next HEAD index and would otherwise fail to decompress
	it.
- Regular files of at most 64KiB are **fragments**: their bytes are appended
	to one packed stream, compressed as it fills into the **packed inode** (a
	regular compressed file outside the tree, referenced by the superblock's
	`packed_nid`, `FRAGMENTS` incompat, kernel 6.1+). The file's 8-byte map
	header has bit 63 set and holds its offset in the packed inode. Neighbouring
	small files thus share pclusters and one read serves many of them — this is
	what cuts the request count for `node_modules`-style trees.
- Empty files are `COMPRESSED_FULL` inodes with no lclusters.
- With `--erofs-data-alignment N`, a file of at least `N` bytes that is not a
	fragment starts on an `N`-byte boundary **of the layer data** (zero-filled
	gap, no pcluster references it). Identical large files then occupy
	identical blocks regardless of their neighbours, so a volume that
	deduplicates or snapshots
	at a fixed granularity (2MiB on common cloud disks) sees stable blocks.
	Because the alignment is relative to the data file, not to the image
	address space, `merge` may map the device anywhere. The blob file has to
	sit on that grid of the volume as well: `build` allocates it ahead of the
	writes in steps of `N` (at least 2MiB), which ext4 with 4KiB blocks places
	on boundaries of the step while the volume has free runs of that size and
	alignment; on XFS use `su=2m` / `extsize 2m`.
- The builder compresses on a worker pool: file data (and the packed
	stream) is cut into 4MiB segments handed to `min(CPUs, 8)` threads, and
	segments are committed to the blob strictly in submission order, so the
	output depends only on the source bytes (deterministic, reproducible
	digests), never on scheduling. A pcluster never spans a segment boundary
	(at most one under-filled pcluster per 4MiB, well under 1% of size).
	Inode metadata of a file is finalized when its last segment lands, so
	the builder still streams: the tar is read once, no rootfs is staged, and
	memory stays bounded regardless of layer size (16 segments in flight
	plus their outputs).

The superblock declares `ZERO_PADDING | BIG_PCLUSTER (= COMPR_CFGS) |
CHUNKED_FILE | DEVICE_TABLE` plus `FRAGMENTS` when a packed inode exists, the
algorithm bit in `available_compr_algs` (LZ4 = bit 0, zstd = bit 3), and the
matching `COMPR_CFGS` records right after the superblock — LZ4 `{max_distance
65535, max_pclusterblks 16}`, zstd `{format 0, windowlog 19 - 10}` (a 512KiB
window, what erofs-utils picks for 64KiB pclusters) — so the device table
starts at slot 10 (byte 1280) like `mkfs.erofs`. Each inode's map header
names its algorithm in `h_algorithmtype`; `merge` declares the union of its
layers' algorithms. Directory and symlink data blocks resolve through the
device table like file data, which is why the layer device must be mapped
past the bootstrap.

zstd pclusters are independent standard frames (level 3), found by the same
fitblk search erofs-utils uses (zstd has no `compress_destSize`), which costs
several times the LZ4 build CPU for a noticeably smaller store. Kernel mounts
need 6.10+ (`CONFIG_EROFS_FS_ZIP_ZSTD`); `nydus fuse` decodes either in
userspace.

The readers accept the `FRAGMENT_PCLUSTER` tail-fragment form `mkfs.erofs
-Efragments` emits (a file's last extent in the packed inode) but the builder
does not produce it: it did not reduce request count or start time on the
images measured and read slightly more bytes.

### Merging z_erofs layers

`nydus merge --bootstrap out.img /store/<l0> /store/<l1> ...` takes the
layers' full blobs (or their standalone bootstraps) and emits one multi-device
bootstrap:

- device `i + 1` is layer `i`'s blob, named by its SHA256 and placed back to
	back in the mapped block space on 512KiB boundaries past the merged
	bootstrap; every HEAD/PLAIN lcluster address in the copied inode tails but
	an EOF index's is shifted by the difference between the layer's and the
	merged mapping;
- OCI whiteouts are applied and the k-way path merge is the same as for
	chunk-based layers;
- the layers' packed inodes are concatenated into one (each is block padded by
	the builder so the lcluster grids line up) and every fragment offset is
	shifted by the packed bytes of the layers below it.

The blobs are untouched, so a store shared by many images keeps one copy of
each layer, and the same merged bootstrap drives both mount paths below.

### Mounting

Kernel mounts read the store files as devices:

```bash
# One layer.
mount -t erofs -o device=/store/<sha256> layer.meta /mnt

# A merged image: one device= per slot, in device table order (nydus check
# prints them as "Blobs" entries).
mount -t erofs -o "device=/store/<l0>,device=/store/<l1>,..." out.img /mnt
```

The bootstrap and the devices can be block devices (kernel 6.1+ with
fragments, 5.16+ without) or regular files on a filesystem (file-backed EROFS,
kernel 6.12+; file-backed I/O is capped at 64KiB per request, one pcluster).
The kernel only reads the leading data region of each store file.

`nydus fuse` mounts a native image from a local store without any cache
(`--blob-dir /store`), decompressing pclusters per read in userspace; this
needs no z_erofs support from the kernel and is what `nydusify check` uses.
The on-demand frontends (`ublk`, `nbd`, `fanotify`, `uffd`) serve native
layers from a `local` store by handing the store file itself to the kernel:
it is already complete, so nothing is fetched, and no `storage.dir` is needed
when every blob is native. Registry backends do not serve native layers.

### Checking

`nydus check --bootstrap out.img --blob-dir /store` resolves every device by
its slot id, verifies size and SHA256 (see [Check](#check)), counts z inodes and
fragments, and reports any pcluster address outside the device table.

## Build Pipeline

The build pipeline follows this sequence:

1. Walk the source directory and build the in-memory inode tree.
2. Assign file chunk indexes into a logical uncompressed external-device address
	space. Every chunk (a file of at most the chunk size, or one chunk of a
	larger file) starts on its own block and advances by its real block-aligned
	size, so only a chunk's final block carries zero padding (no full-chunk zero
	runs).
3. Feed the chunks' bytes (without the tail padding) into the chunk group
	builder, which lays the groups out back to back: a chunk that
	reaches the chunk group minimum size is a group on its own, smaller chunks
	join the one open pack in order, which closes at a content-defined
	boundary (a digest with six low zero bits once the pack spans the pack
	minimum, five once it spans twice that) or when a chunk would take it
	past four times the minimum. Every chunk length, including large chunks,
	is recorded in ChunkLengthTable. The chunk
	index handed back for each chunk is a placeholder until its group closes.
4. Compute BLAKE3 digests over every chunk and CRC32C over
	each chunk group payload.
5. Compress each chunk group according to the blob_meta header compressor and append
	the encoded bytes directly to the data region, in group index order. Encoded
	chunk groups are packed back-to-back with no inter-chunk group padding. For
	zstd and LZ4, chunk groups that do not shrink to at most 70% of their payload
	are stored plain and marked by `compressed_size == uncompressed_size`.
6. Compute SHA256 over the encoded data region as those bytes are written and
	write it into the bootstrap device slot tag.
7. Close the remaining groups, resolve every placeholder chunk index to its
	group's start block plus its offset within the group, and serialize the
	bootstrap bytes in memory.
	External chunk `blkaddr` values stay logical and are not rebased by the
	bootstrap size. The bootstrap includes the native EROFS superblock
	checksum.
8. Optionally persist the standalone bootstrap.
9. Append `aligned bootstrap + aligned blob_meta + footer` after the data
	region. Blob meta carries its own header crc32c. The full blob SHA256 continues
	from the data-region hash state while these bytes are appended, so the final
	artifact digest is computed without re-reading the file.
10. Move or keep the full blob at the requested output path, then write the
	standalone `.blob.meta` copy beside that full blob.

Full blob output is sequential. This allows `--blob` to target a FIFO: data
bytes are written first, then the bootstrap bytes, then one serialized blob meta
buffer, then the fixed footer. The build path does not seek within the full blob
output.

This layout is intentionally footer-based. A header-based variant would need to
reserve a header at byte 0 and backpatch it after bootstrap/blob_meta offsets are
known. That is possible with `pwrite`, but a normal SHA256 stream cannot revise
bytes that were already fed into the hasher. A header design would therefore
need a second pass over the completed file, a precomputed header, a digest that
excludes mutable header bytes, or a different tree-hash construction. The footer
keeps the artifact append-friendly and permits one-pass full-blob digesting.

## Reader and Mount Design

### Direct blob mount

When mounting with `--blob`:

1. Read the fixed footer from EOF.
2. Map the embedded bootstrap region as the primary EROFS image.
3. Read device slots and resolve the full blob through the local backend.
4. Use a temporary local cache for the mount lifetime. The cache downloads the
	standalone blob meta into that cache, verifies its header crc32c, reads it for
	chunk group lookup, fetches encoded chunk groups from the data region, and
	validates each decoded group.

### Bootstrap plus blob-dir mount

When mounting with `--bootstrap + --blob-dir`:

1. Open the bootstrap.
2. Read every external device slot.
3. Extract the raw 32-byte blob id from each slot tag.
4. Resolve the full blob from `blob-dir` by scanning footer-bearing candidates
	and matching the SHA256 of each data region.
5. `--cache-dir` selects the persistent local cache; otherwise runtime creates a
	temporary local cache for the mount lifetime.
6. Before chunk lookup, check the cache directory for `<full_blob_digest>.blob.meta`.
	If it is absent, or the copy there no longer parses (a crash or the disk
	left it empty or damaged), download the standalone blob meta from the local
	backend into the cache directory, replacing the copy. The cache verifies the
	blob meta header crc32c before mmaping the cached file and using its tables.
7. Reads use logical uncompressed offsets from inode chunk indexes. The cache
	layer names the chunk groups covering the requested range with one cell
	table lookup per end, ensures each is fetched, decoded
	from the data region (checking the group's CRC32C unless
	`storage.skip_verify_checksums` is set) and written onto its
	blocks, and then reads the bytes straight out of the cache file. The cache
	file mirrors the padded decoded address space, so once the covering groups
	are ready the absolute offset indexes directly into it for a single
	contiguous read — no chunk-level lookup is needed on the read path.

A miss does not fetch its group alone. The cache splits the **compressed**
data region into cells of `storage.fetch_size` bytes (default 2 MiB) and,
on a miss, issues one range read for every group whose compressed range
overlaps the missed group's cell — trimmed at groups that are already cached
or already being fetched — and decodes each group while the rest of the read
is still arriving, a zstd group as its own bytes arrive, then validates,
writes and publishes it. A read that breaks off keeps the groups it already
published, so the next one fetches only the rest. The fetch size is a
runtime choice, independent of the image's chunk size; groups tile the data
region back to back, so a fetch is always one
contiguous range, and because it is measured in compressed bytes it bounds
the transfer rather than the decoded span. The fetch size sets the
request/byte trade-off: the blobs compress several-fold, so a fetch of `W`
compressed bytes decodes to a multiple of `W` in the cache, and every extra
group a fetch pulls in is decoded onto the cache whether or not the workload
reads it. Larger fetches cut the request count and help on high-latency
links; smaller fetches transfer fewer unused bytes and help on
bandwidth-bound links and small disks. The 2 MiB default takes about a third
of the requests off the previous chunk-group format for a moderate byte and
cache cost, where 4 MiB roughly doubles the cache. Deployments that are short
on bandwidth or disk should lower `fetch_size`; latency-bound ones can
raise it. Optimized images (see [Optimize](#optimize)) sidestep the trade-off:
their ondemand blob is prefetched whole into the source caches, so the fetch
size only governs the residual misses.

Every chunk group a read touches is also recorded in the on-demand access
trace, whether it hit or missed, so `/trace` names the groups the workload
read and `nydus optimize` copies exactly those (see [Optimize](#optimize)).

External blob reads always go through the blob_meta-aware cache abstraction;
the runtime never reads external blob data by direct mmap offsets.

On-demand and diskless group reads own their temporary input/output buffers.
Buffers of at least 1 MiB use private anonymous mappings, which are unmapped
when the buffer owner is dropped instead of remaining in allocator arenas.
On Linux, mappings of at least 2 MiB also receive a best-effort transparent
huge-page hint to reduce page faults during decoding. This neither requires
reserved huge pages nor changes system-wide settings; allocation still works
if the kernel cannot provide huge pages. The mapping lifetime is unchanged.
Smaller buffers use ordinary vectors. Zstandard decodes directly into the
declared-size output slice, and an unexpected decoded length remains an error.
This changes temporary memory management, not the persistent data cache or
fetch concurrency. Prefetch workers take fresh buffers for every batch, so a
worker holds the chunk groups of its batch rather than the largest it has seen.

Further measures keep the footprint of a mount service small. The
standalone bootstrap is mapped with a read-ahead hint (`MADV_WILLNEED`) rather
than pre-faulted, so the whole file is pulled into the page cache but only the
metadata actually touched counts toward RSS. The blob meta sidecars of the
cache directory are mapped as well rather than read into memory. The
asynchronous log writers queue at most 1024 lines each instead of the crate
default of 128k, which alone pinned about 4 MiB per appender. The `nydus`
binary allocates with mimalloc, and the long-running services set its options
before the first allocation, each unless its `MIMALLOC_*` environment variable
is already set: transparent huge pages are disabled for the process
(`MIMALLOC_ALLOW_THP=0`, which also leaves the huge-page hint of the fetch
buffers above without effect in these services), freed pages go back to the
OS at once (`MIMALLOC_PURGE_DELAY=0`), objects over 4 MiB are mapped from the
OS (`MIMALLOC_ARENA_MAX_OBJECT_SIZE=4MiB`, which keeps the zeroed 16 MiB
request buffer of every FUSE thread untouched), and arenas are reserved
64 MiB at a time (`MIMALLOC_ARENA_RESERVE=64MiB`). On glibc, the `nydus` binary caps malloc at
two arenas and fixes the mmap threshold at 512 KiB (trim threshold 1 MiB) for
the long-running services only; build, check, merge, export and optimize keep
the allocator defaults. Explicit `MALLOC_ARENA_MAX`, `MALLOC_MMAP_THRESHOLD_`,
`MALLOC_TRIM_THRESHOLD_` or `GLIBC_TUNABLES` in the environment disable this
built-in tuning.

The local backend opens source blob files lazily when read IO is first issued and
caches the file descriptor for later `pread` calls. The persistent local cache
opens `<full_blob_digest>.blob.data` when the blob's cache opens and holds that
descriptor for the cache's lifetime, serving every `pread`/`pwrite` through it:
a data file removed underneath is never reopened by path, which would put a new
empty file under the old ready bits. Cache artifacts are named by the full
blob digest:

- `<full_blob_digest>.blob.data` stores decoded uncompressed data. Remove it
	whole, never truncate it: a fully cached blob is read through a mapping, and
	a running daemon faults (`SIGBUS`) on a mapped page truncated away.
- `<full_blob_digest>.blob.meta` stores the verified blob meta copy cached from
	the local backend.
- `<full_blob_digest>.group.map` records which chunk groups have been decoded
	(a shared readiness bitmap, one bit per group, see
	[Cross-process cache sharing](#cross-process-cache-sharing-and-prefetch-dedup));
	byte `N` of the same file also carries the cross-process fetch claim for
	group `N` (an OFD byte-range lock spanning the groups of one fetch; the
	bytes' contents are unaffected).
- `<full_blob_digest>.prefetch.lock` is the cross-process prefetch lock file
	(empty; only its `flock` state matters).
- `<full_blob_digest>.gc.lock` is the cross-process GC lease lock file
	(empty; `BlobCaches` acquires a blocking shared `flock(LOCK_SH)` eagerly on
	every cached non-raw blob and refreshes its `mtime` on open and exit so
	cache GC never evicts an in-use blob and tracks recency via `mtime`).

The cache data file mirrors the decoded address space one-to-one, so a group's
chunks land at their `blkaddr * 4096` and EROFS chunk `blkaddr` offsets index
into it directly:

```text
cache directory, artifacts named by SHA256(full blob) = <hex>

<hex>.blob.data — decoded data, sparse; filled group by group
+-----------+-----------+-----------+-----------+---
|  group 0  |  (hole)   | groups 2-5|  (hole)   | ...
|  decoded  |           |  decoded  |           |
+-----------+-----------+-----------+-----------+---
^ byte offset = the group's uncompressed_block_offset * 4096; written only after
  decode + CRC32C (+ digest validation when enabled) succeeds

<hex>.blob.meta — verified blob meta copy (read into memory for group/chunk lookup)
Header            CRC32C, counts and address geometry
ChunkGroupTable        data/block/chunk starts, payload sizes and CRC32C
ChunkLengthTable        u32 length for every stored chunk
ChunkGroupIndexTable u32 group index per `bytes_per_chunk_group_index`
ChunkGroupDigestTable       BLAKE3 per group, when enabled
ChunkGroupRedirectTable     source blob and group, for ondemand blobs only

<hex>.group.map — shared readiness bitmap, MAP_SHARED + atomic bit ops
+---------------------------------+----------------------+
| 4 KiB header (NDGRPMAP, features| 1 bit per group ...  |
| count, ready count, state, boot)|                      |
+---------------------------------+----------------------+
  bits set only after the group's bytes are resident in .blob.data;
  bits only count within the boot the header names (see below);
  the ALL_READY header state bit latches once every bit is set;
  byte N also carries the OFD lock claiming group N's fetch

<hex>.prefetch.lock — empty; exclusive flock serializes prefetch owners

<hex>.gc.lock — empty; shared flock held by running nydus processes, exclusive flock taken by cache GC before eviction
```

### Blob prefetch

After a successful mount, `nydus fuse` spawns a background prefetcher that warms
the local cache so later on-demand reads hit decoded data instead of fetching and
decoding chunk groups synchronously. Prefetch is **off by default**: enable it with the
`--prefetch` flag, or through the storage config `prefetch.scope` (either one
turns it on); the config's `prefetch` block also sizes the worker pool. See
[Storage config](#storage-config).

Per-blob prefetch streams chunk groups into the cache:

- Prefetch reads the data region in batches of consecutive chunk groups
	whose compressed bytes add up to `storage.fetch_size` (default 2 MiB),
	so prefetch and on-demand reads issue backend requests of the same size;
	a zero fetch size reads group by group.
- For each batch it issues a single contiguous backend range read and, as
	the bytes arrive, decodes each contained chunk group (plain copy, zstd or
	LZ4), validates the group's length and CRC32C, writes the decoded bytes
	to the cache file at the chunks' padded blocks, and marks the group ready
	in the group map.
- Each blob's batches are fetched by up to
	`prefetch.concurrent_request_count` workers (default `4`), handed out in
	blob order; the first batches are single groups (a "ramp") so the head of
	an ondemand blob — the workload's first reads — lands within one round trip
	while the rest streams in full batches.
- Prefetch uses its own decode buffer and takes no group locks. The group map
	bits are updated atomically and `set_ready` is idempotent, so racing with a
	FUSE read at worst decodes the same group twice into identical bytes at the
	same offset. This keeps prefetch fully decoupled from, and non-blocking to,
	the on-demand read path.
- Chunk groups already marked ready (for example, fetched on demand or from a
	previous run's persistent cache) are trimmed off the ends of a batch; a
	batch that is entirely ready costs no backend read.

Prefetch scheduling across blobs has two phases; `prefetch.scope` picks what
each phase covers. `auto` (the default) is resolved on the prefetch thread once
the priority blobs' metas are known: it becomes `ondemand` when one of them is
an ondemand blob and `all` otherwise, so an optimized image spends backend
bandwidth only on its hot set while an unoptimized one is still streamed the
way a classic nydusd mount would. The resolution is logged.

1. Priority blobs are prefetched first, sequentially, in the order listed by the
        root inode's `trusted.nydus.prefetch.blobs` xattr (a comma-separated list of
        device ids). The list is deduplicated and filtered to existing devices. The
        "ondemand" priority blobs (their blob meta carries a ChunkGroupRedirectTable) are
        always streamed first regardless of their position in the list. Under
        `ondemand` they are the only blobs warmed; other priority blobs are skipped
        so backend bandwidth is not spent pulling whole source blobs. Under `all` the
        other priority blobs follow, and the groups the ondemand blob stream already
        filled in their caches are trimmed off their batches.
2. Only when `prefetch.scope` is `all`, the remaining blob devices are then
        prefetched concurrently by a worker pool sized to
        `min(prefetch.concurrent_blob_count, remaining)` (default `4`), each
        blob issuing up to `prefetch.concurrent_request_count` concurrent
        backend requests (default `4`). Under
        `ondemand` and `auto` a pool of the same size instead opens every blob's
        cache (fetches and validates the blob metas, creates the sparse files)
        without pulling data, priority blobs first and running alongside phase 1
        rather than after it; the `auto` decision reuses those opens. An
        optimized image lists every blob in its prefetch xattr, so without this
        the phase 1 ondemand blob checks alone would open the caches
	one blob at a time; with it neither those checks, nor the redirect fills
	into the source caches, nor a later first read of any blob, nor a
	block-device frontend's probe of many blobs right after the device appears
	pays the round trips serially.

The ondemand blob (produced by `nydus optimize`, listed first in the xattr,
its blob meta carrying a `ChunkGroupRedirectTable`) is streamed in the order
it was packed — the
workload's first-access order — and every decoded group is written into its
**source** blob's cache at the source group's blocks (after the length and
CRC32C checks) and marked ready there, so the earliest reads find their
groups resident first; the ramp above puts its first groups on the wire in
parallel before the bulk follows. The ondemand blob never builds a cache
file of its own. Groups whose source is already cached — by another process
sharing the directory, or by a previous run — are trimmed off the batches
and not fetched. Per-group failures (decode or CRC errors, an unknown source
blob, a failed fill) are logged, counted in
`nydus_cache_write_failure_total{type="redirect"}`
and skipped, so a bad copy can only lose warmup, never poison a source cache
or abort the prefetch. The prefetch logs how long the ondemand blob took and
how many groups it filled and skipped, so operators can tell whether the
warmup outran the workload.

### Cross-process cache sharing and prefetch dedup

Many identical instances cold-starting on one node (for example, dozens of
hypervisor-embedded cores mounting the same optimized image) all target the
same cache directory, the same blobs, and the same access-ordered hot set.
Without coordination each instance would stream the whole ondemand blob and
decode every group independently — N× the backend traffic, decode CPU, and
cache writes for identical bytes. Two mechanisms make the warmup effectively
single-instance while leaving the on-demand read path untouched.

**Shared group map bitmap.** The `<digest>.group.map` file is a 4096-byte
header followed by one readiness bit per chunk group. The header carries the
8-byte ASCII magic `NDGRPMAP` (same raw-bytes style as the blob meta's
`NDBLMETA`), the `feature_compat` and `feature_incompat` words at offsets 8
and 12 (the blob meta prefix, without a crc32 since the file is mutable), the
group count at 16, a mutable ready-group counter at 20, a mutable `state`
word at 24 whose bit 0 is `ALL_READY` and the `boot_tag` at 28 naming the
boot the bits belong to; the rest of the header page is
reserved and zero. Readers require the file to be at least header plus
bitmap long and ignore any bytes past the bitmap, which a newer writer may
append behind a compat feature bit. The blocks of the whole file are reserved
when it is created, so a store through the mapping never has to allocate one:
on a full disk such a store would end the process with `SIGBUS`. The whole
file is mapped `MAP_SHARED`
and every bit access goes through atomic operations (`Acquire` loads,
`fetch_or` with `AcqRel` to set), so `set_ready` updates made by one process
are immediately observed by every other process sharing the cache directory
through the shared page cache — no reopen, no polling, no IPC. Modeled on the
nydus chunk-state `PersistMap`. Two details matter for concurrent creation and
crash safety:

- Racing creators run the same idempotent sequence (`set_len` to the expected
	size, then write the identical header bytes). The window where one process
	maps a fully sized but still all-zero header is detected at open and healed
	by rewriting the header; a non-zero header with a wrong magic is rejected as
	corrupt instead of silently reinitialized.
- Bits are set only after the decoded, validated group bytes have been
	written to the cache data file, and persistence rides on regular kernel
	writeback of the dirty mapping — there is no per-bit write syscall on the hot
	path. Writeback orders nothing, though: after a power loss or a kernel crash
	a bit may have reached the disk while its group's bytes did not. So the bits
	only count within the boot that published them. `boot_tag` is the first
	four bytes of `/proc/sys/kernel/random/boot_id` (never zero; zero, as in
	maps written before the field existed, names no boot), and the first open
	of a blob after a restart clears its bits, under the reset lock, before
	recording the current tag; later openers find the tag current and keep the
	bits. Clearing keeps the data: a cleared group whose bytes are in the cache
	file is read back on its next miss, checked against its crc32c and, when
	the blob meta has one, its digest — always, `skip_verify_checksums` or not —
	and published without a fetch; only groups that fail the check are fetched.
	The check runs under the same in-process flight and cross-process window
	claim as a fetch, and prefetch does the same for its batches. A cache data
	file that is missing or not the size of the blob's address space when the
	cache opens clears the bits the same way. Within a boot, ready groups are
	served without any check.

`is_all_ready()` is the O(1) fast path: the process that flips the last
missing bit (tracked by the shared ready counter) latches the sticky
`ALL_READY` flag in the header, and from then on a single atomic load answers
"is this blob fully cached?" for every process. Per-event handlers — uffd page
faults, FUSE reads — consult it before any
per-group bookkeeping (`ensure_range` and `ready_ranges` short-circuit on it),
so a fully warmed blob costs one load per request instead of a bitmap walk.
`check_all_ready()` falls back to scanning the shared bitmap (masking the partial
final byte) when the flag is not yet set, and latches the flag when the scan
proves completion — this also heals the rare counter skew left by a process
that died between setting the last bit and bumping the counter, as does the
same reconciliation at every `open`. A successful `prefetch_all` additionally
runs this authoritative scan before returning, so once a full prefetch
completes, `is_all_ready` is guaranteed to answer true even in the presence of
historical counter skew.

**Per-blob prefetch flock.** Blob-level prefetch — and only prefetch — is
serialized across processes with an exclusive `flock` on
`<digest>.prefetch.lock`, taken at the top of the per-blob prefetch entry point
(modeled on the nydus blob prefetcher):

- The lock is polled non-blocking with a 200ms sleep between attempts, so a
	waiter can observe progress while it waits: a waiter gives up on the lock as
	soon as the shared group map reports every group ready (its own prefetch then
	reduces to a cheap all-ready scan). It waits at most 30s, or the shorter
	`prefetch.request_timeout`, then prefetches without the lock; an interrupted
	prefetch stops waiting at once.
- Locking failures (unopenable lock file, unexpected errno) degrade to
	prefetching without the lock — correctness never depends on it, only the
	cross-process dedup guarantee does.
- The guard is the open file descriptor: dropping it — including by process
	death — releases the lock, so a crashed owner is taken over by a waiter, and
	the ready-skip logic resumes the warmup exactly where the crashed owner left
	off.
- **On-demand reads never touch the prefetch lock.** A cold group hit by a page
	fault is never queued behind a whole-blob warmup; it coordinates at group
	granularity instead (below).

**Per-group fetch claim.** On-demand reads coordinate at group granularity
with byte-range locks on the `<digest>.group.map` file, where byte `N` stands
for group `N` — one descriptor per blob however many groups it has, and no
extra sidecar. A reader that finds a group cold claims the bytes of the
whole fetch it plans (the missed group and the rest of its fetch-size cell),
and readers in the other instances that miss on any group of that fetch
block until the claim is released, which the fetcher does immediately after
publishing the groups in the shared group map. Waiters therefore re-check
readiness, trim their own fetch to what is still missing, and almost always
find nothing left, so a cold group costs one backend fetch per node rather
than one per instance.

- The claims are **open file description locks**, so the kernel releases them
	when the descriptor closes, including on process death. A fetcher that crashes
	mid-flight hands the group to a waiter instead of wedging it.
- Waiting blocks in the kernel rather than polling, so the handover follows the
	release immediately. What bounds the wait is the fetcher, not the waiter:
	every backend read carries a timeout (hence the short registry
	`request_read_timeout` default, with `request_timeout` above it), so a claim is always released. **A claim must never be held across
	an operation that cannot time out** — what queues up behind it are reader
	threads. The wait is interruptible, so shutdown still works.
- The in-process fetch flight elects a single fetcher per group before any of
	this (one flight covers every group of the fetch it issues, so threads
	missing on neighbouring groups join it instead of fetching again), which is
	what makes a descriptor-owned lock meaningful: two threads locking the same
	bytes through one descriptor would both succeed and neither would wait.
- A filesystem that cannot provide the lock degrades to fetching without
	coordination, exactly as before this existed — a missing optimisation must
	never fail a read.

**Batch skipping.** A waiter that eventually acquires the prefetch lock (or a
restart replaying the warmup) must not re-download the blob just to discover
every fill is a no-op: each prefetch batch is trimmed to its groups that the
shared group map does not already report ready, and a batch that is entirely
ready is not fetched at all.

**What this buys.** With the claims in place the backend cost of a cold
node is independent of how many instances share the cache: the end-to-end
suite in `tests/e2e/cache/` reads the same cold file from
four processes at once and requires the summed
`nydus_cache_write_total{type="ondemand"}` to stay
within one group of a single
process doing the same read, requires
four concurrent full prefetches to fill at most 1.5× the groups a single
prefetch fills (the per-blob prefetch lock keeps all but one process from
streaming the blob), and checks that a peer killed mid-fetch neither blocks
nor corrupts the survivors. The same suite covers two images that reference
one blob converging on a single set of cache files, which is what keeps a
node running many images cheap.

## Core (virtio-pmem integration)

`nydus_core::NydusCore` is
the library entry point for hypervisors
that mount the nydus image inside the guest as a plain EROFS
filesystem over virtio-pmem, instead of using `nydus fuse` on the host. The
`nydus uffd` service builds its flattened device and on-demand fetch path on
the same core; see [Nydus UFFD Service and Wire Protocol](uffd.md). The
`nydus nbd` service serves the same flattened view through the kernel NBD
driver; see [Nydus NBD Service](nbd.md). The `nydus ublk` service serves it
through `ublk_drv` over `io_uring`; see
[Nydus ublk Block Device Target](ublk.md).

- The bootstrap is the EROFS primary device; each data blob is an external
	device backed by its host cache data file (`{cache_dir}/{hex}.blob.data`),
	which mirrors the padded kernel-visible block address space — a guest read of block
	`N` lands at byte `N * 4096` of the backing file.
- `NydusCore::new(bootstrap, Config, Option<Handle>)` parses the bootstrap and
	an already loaded `nydus_config::Config` (same structure as
	`nydus fuse --config`) lazily; per-blob work (blob meta download/validation,
	sparse cache file creation) happens on first touch through
	`blobs.prepare_all()` or `blobs.fetch`. A registry backend runs its
	requests on the given `tokio::runtime::Handle`, a runtime the caller
	owns; with `None` it builds a default runtime of its own.
- Unless `config.prefetch.scope` is `none`, `new` spawns a background prefetch
	worker before returning — the same two-phase workflow as `nydus fuse`
	(ondemand blob first, then the rest only under `prefetch.scope: all`, or
	under the default `auto` when the image has no ondemand blob).
- The ondemand record holds every chunk the guest reads, hit or miss, in the
	core's own `core.ondemand_recorder()`, and `core.metrics()` exposes the core's
	own `nydus_core::Metrics`, gathered from its registry into a hypervisor's
	stats endpoint, one registry per core so sandboxes never mix;
	a saved trace JSON can be replayed offline via `nydus optimize
	--trace-file`. See [Metrics](#metrics).
- `BlobId` is the public blob digest type. It converts to/from 64-character
	SHA256 hex strings and `[u8; 32]` bytes.
- `blobs.prepare_all()` lists the device table in order as `BlobInfo` entries:
	blob index, `BlobId`, mapped block address and offset, block count, cache
	path and cache size. Calling it prepares the sparse cache data files, so
	`BlobInfo.cache_path` is immediately suitable as a virtio-pmem backing file
	and `BlobInfo.cache_size` is `blocks * 4096`.
- `blobs.fetch(id, offset, len)` guarantees the 4 KiB-aligned range is decoded,
	validated, and resident in the cache data file. It maps the range to chunk
	groups through ChunkGroupIndexTable and reuses the regular cache chain
	(the fetch-size fill), so it is idempotent, concurrency-safe, and shares
	ondemand record and metrics recording with the FUSE path.
- `fs.open(path)` resolves a path once and returns a `Node`; use
	`node.metadata()`, `node.read_dir()`, `node.read()`,
	`node.read_at(...)`, `node.read_link()`, and `node.xattrs()` for
	metadata/data access without FUSE. Holding the node avoids repeated path
	resolution and is the only filesystem API surface.

Complete example:

```rust
use std::path::Path;

use nydus_config::Config;
use nydus_core::NydusCore;

fn wire_nydus_image(bootstrap: &Path, config_path: &Path) -> nydus_error::Result<()> {
	// Load the same YAML schema accepted by `nydus fuse --config`.
	let config = Config::from_file(config_path)?;
	let core = NydusCore::new(bootstrap, config, None)?;

	// Materialize every blob cache file before creating guest pmem devices.
	// The vector is in bootstrap device-table order; `index` is the 1-based
	// EROFS external-device index used by chunk indexes.
	let blobs = core.blobs.prepare_all()?;
	for blob in &blobs {
		println!(
			"blob index={} id={} blocks={} cache={} bytes={}",
			blob.index,
			blob.id,
			blob.blocks,
			blob.cache_path.display(),
			blob.cache_size,
		);

		// Hypervisor wiring point:
		//   - map `bootstrap` as the EROFS primary device;
		//   - map `blob.cache_path` as the virtio-pmem backing file for
		//     external device `blob.index`, sized to `blob.cache_size`.
	}

	// Prepare a range before the guest touches it. The range must be 4 KiB
	// aligned; fetch expands to whole chunk groups (and its fetch-size cell)
	// internally and is safe to call repeatedly or concurrently.
	if let Some(blob) = blobs.first() {
		core.blobs.fetch(&blob.id, 0, 4096 * 16)?;
	}

	// Static filesystem inspection without FUSE. Resolve a path once and
	// reuse the Node for hot loops.
	let file = core.fs.open("path/to/file")?;
	let meta = file.metadata()?;
	println!("ino={} size={} mode={:o}", meta.ino, meta.size, meta.mode);

	let mut buf = vec![0u8; 128 * 1024];
	let n = file.read_at(0, &mut buf)?;
	println!("read {n} bytes");

	let root = core.fs.open("/")?;
	for entry in root.read_dir()? {
		println!("{} {:?} ino={}", entry.name, entry.file_type, entry.ino);
	}

	Ok(())
}
```

The core needs neither FUSE nor the CLI stack: it lives in the
standalone `nydus-core` crate (`nydus-core/`). Depending on `nydus-core`
produces a minimal library surface (no fuser/hyper/tokio-server/clap)
suitable for embedding; enable the registry backend with
`--features nydus-backend/registry` when blobs are served from an
OCI registry. See [Crate Architecture](#crate-architecture) for how the
library crates layer.

## Artifact Pruning And Compaction

Writer pruning is opt-in: `IncrementalWriterOptions::prune_blobs` defaults to
`false`. Set it to `true` to remove unreferenced parent devices during
commit. Pruning changes only the final device table, chunk device IDs and
prefetch references; it does not read parent blob data.

For checkpoints produced by writers without pruning support, use
`nydusify pack --bootstrap image.boot --parent-image <parent> --target <child> --prune-blobs`
(with local upper blobs supplied as usual). Packaging prunes the final
filesystem view itself, without requiring an updated writer library in the
snapshot producer. Pure pruning does not download source blob data.

`nydusify pack --bootstrap image.boot --blob <upper-digest> --parent-image <parent> --target <child> --compact-max-blobs 8`
merges all live data blobs into one when the post-prune data-blob count exceeds
8. The bootstrap layer is excluded from the limit; 0 (the default) disables
compaction. At or below the limit, parent blobs remain metadata-only references.
A nonzero limit also enables pruning before counting live unique data blobs.
Above it, packaging runs `nydus repack` and uploads one new data blob plus
the rewritten bootstrap. Referenced non-local blobs are read on demand through
a temporary loopback range endpoint: Go retains containerd resolver credentials
and TLS policy, while Rust reuses its registry backend to fetch metadata and
live encoded ranges. Local full blobs are served directly. No complete parent
blob download or staging file is required. Parent images and
the original checkpoint artifacts are unchanged. Config, manifest annotations,
and files appended to the bootstrap layer are preserved.
Use `--output-bootstrap <path>` to atomically save the final filesystem view
after a successful push. Packaging retains the final bootstrap file path, not
an in-memory copy throughout upload; the local export streams from that file
into an adjacent temporary file and atomically renames it into place. Existing
file permissions are preserved; new destinations use private permissions.
This artifact-mode option may point to the input `image.boot`; without it,
the input remains unchanged. An upload failure does
not replace the destination. The output is bootstrap metadata, not a copy of
the compacted data blob, whose contents are already in the target registry.
A long-running snapshot writer must adopt this final bootstrap as its next
parent when packaging compacts data: the pre-compaction device map references
blobs that are no longer layers of the child image.
Locally supplied parent blobs are reused even when their OCI descriptors are
external references. The repack builder loads the bootstrap and inode tree
once, reports the live source blob digests, and waits while packaging prepares
data only if compaction is needed. It then reuses that in-memory view to
produce the final bootstrap. There is no intermediate pruned bootstrap or
second metadata parse between pruning and compaction.
The range endpoint, staging metadata and decoded fallback caches are removed
after compact; only output artifacts remain available for upload.
Failed attempts remove their temporary directories without changing inputs.

The combined core operation is
`NydusCore::repack(IncrementalWriterOptions, compact_max_blobs, prepare)`.
The preparation callback receives live blob IDs and the pruning/compaction
decision before any source blob data is read. A zero limit disables
compaction; the writer option still enables prune-only processing.
A no-op produces no bootstrap. To merge all live data blobs into one, use
`nydus repack --compact-max-blobs 1` or pass a limit of one to
`NydusCore::repack`; a single-blob image is already compact and is not
rewritten. Compaction allows
in-place output: the new bootstrap is atomically renamed into place only after
the new blob and bootstrap are complete. Existing readers retain the old inode;
failure before publication leaves the old bootstrap available. It supports
chunk-based files, preserves file metadata and holes, and reuses the writer's
blob metadata and bootstrap renderer.
On failure, both copy and reencoding paths remove artifacts created by that
compact without deleting or overwriting existing data blobs. Sidecars are
atomically regenerated, repairing truncated sidecars left by an interrupted
old publisher. Callers must
serialize publishers sharing an output directory; readers may remain open.

When compression and digest settings are compatible, compaction copies encoded
chunk groups directly without decompression, recompression, or materializing a
decoded source cache. Fully unreferenced groups are dropped. A partially live
group is retained whole, including its unreferenced members; only live file
references are remapped. All data blobs, including the first, participate in
the single output blob. CRC32 and group digests are preserved, not recomputed
or verified against decoded data on this path. Range reads follow the existing
runtime backend's trust model: TLS/authentication and strict range validation,
not a whole-source OCI SHA256 verification (which would require downloading
every source byte). The new output blob's SHA256 is computed while writing.
Remote compact reads forward bounded HTTP byte ranges through containerd's
registry authentication and redirect handling, and reuse HTTP connections.
Packaging stages the already-loaded source blob metadata in its temporary cache.
Compaction and decoded fallback reads reuse those sidecars instead of fetching
source footers and metadata again. Missing sidecars fall back to the backend;
invalid sidecars fail validation rather than silently replacing trusted metadata.
Bootstrap tar/gzip output streams directly into the local content store;
packaging does not retain a complete compressed bootstrap layer in memory.
Adjacent live groups in the same source blob share bounded read windows
(at most 4 MiB), without reading intervening dead groups. Flattened addresses
reuse the reader's binary-search device layout.
The smallest retained group is placed last, allowing one short source tail
without reducing the output index stride. Index size is estimated before
payload I/O: if it would grow by more than 16 MiB relative to the total input
index tables of referenced source blobs, compaction falls back to reencoding
and regrouping. This is an index-amplification limit, not a total metadata
memory limit.

Compression conversion, missing requested group digests, bootstrap-local data,
redirect blobs, or filesystem chunks spanning groups fall back to decoding
and reencoding through the writer. Duplicate source references share output
addresses. Memory includes filesystem metadata, source/output blob metadata,
one destination marker per source group (or a chunk deduplication index on
fallback), and bounded I/O buffers rather than full file data.
Group sizing is preserved on direct copy;
writer grouping options apply only to the reencoding path. Geometry options
are validated before creating output, including on direct copy. Metadata
import skips the path lookup index used by incremental writes.
On the copy path, temporary group metadata and I/O buffers are released before
rendering the output bootstrap.

## Incremental Image Writer

The nydus-core crate exposes an incremental writer for VM snapshots and other
fixed-size file sets. It updates the final filesystem view directly instead of
building an upper filesystem and running a separate merge:

- **NydusCore::writer(options)** reuses an opened parent reader, backend and
  cache, so partial writes can fetch the unchanged bytes of a parent chunk.
- **IncrementalWriter::open_metadata_only(parent_bootstrap, options)** avoids
  opening parent data. Whole-file replacement and complete chunk writes work;
  a partial write that needs unchanged parent bytes is rejected.
- **IncrementalWriter::create(options)** starts without a parent. Files are
  added with **create_file**, which returns a resolved file handle; unwritten
  ranges are logical zeroes.
- **open_file** resolves an existing path once and returns the same handle type
  for repeated **write_at**, **write_at_owned**, **write_file_range** and
  **write_memory_range** calls. Path-based variants provide the same operations
  for infrequent writes.
- **replace_file** replaces a complete file, including its logical size,
  without reading parent data. A missing path creates a regular file with
  default metadata; replacing an existing file requires its chunk size to
  match the writer configuration.
- **commit** materializes all dirty chunks into at most one upper blob, renders
  image.boot, and preserves parent device mappings used by flattened chunk
  addresses.
  It removes parent blobs with no remaining chunk references from the child
  device table and renumbers retained device IDs. This only reads in-memory
  chunk metadata; blob data is neither read nor rewritten. Packaging the child
  bootstrap consequently omits those unused parent layers.
  Device IDs are remapped during serialization without rewriting the in-memory
  chunk table. Reference tracking uses memory proportional to the blob count.
  When no blobs remain, the bootstrap alone is a valid image. NydusCore can
  read its zero-filled files and create a subsequent writer with or without a
  data cache. Packaging requires no blob or parent inputs in this case;
  nonempty bootstrap references still require every referenced blob.

Aligned complete chunks remain source-backed until materialization. Owned
buffers can move into the blob writer, file ranges retain an Arc<File>, and
memory ranges retain the caller-provided address under the unsafe lifetime
contract: the range must remain readable and immutable until commit, unless a
later full-chunk write clears that chunk's overlay first. A partially
overlapping write does not release the range. Partial writes are recorded as
ordered patches and materialize each dirty chunk once; a new patch drops older
patches it fully covers, while partially covered patches remain. The
materialized owned buffer then moves directly into the blob writer without
another full-chunk copy. Partial writes use earlier staged data first,
replacement data second and parent data last.

A successful commit always writes `image.boot` under `options.output_dir`.
When the child has upper data, it also writes a digest-named blob and matching
sidecar:

    <sha256(full blob)>
    <sha256(full blob)>.blob.meta

A completely zero upper chunk becomes an EROFS null chunk and writes no upper
blob payload. A parentless image with only null chunks still emits an empty
blob and sidecar so its bootstrap has a backing device. Non-zero upper chunks
are stored in one incremental data blob.
This blob sets the blob metadata INCREMENTAL flag and intentionally carries no
embedded bootstrap. Like ondemand blobs produced by optimize, it is a data-only
artifact and cannot be opened or mounted as standalone EROFS. ErofsReader
rejects both kinds before attempting to parse an embedded superblock; consumers
must open image.boot with all referenced blobs available.

Writers are independent and may be moved between threads, but each writer has
single-writer ordering semantics. Reads through the parent NydusCore do not
observe staged changes. Open the committed child bootstrap to read the merged
view.

Writer output can be packaged without rebuilding file data:

    nydusify pack --bootstrap ./snapshot/image.boot --blob ./snapshot/<upper-blob-sha256> --parent-image registry.example.com/vm/base:v1 --target registry.example.com/vm/snapshot:v2

The parent and target must use the same registry. nydusify downloads the
parent manifest/config/bootstrap metadata and reuses its data blob descriptors.
For a different target repository, it first tries a registry-side blob mount;
if that is unavailable, it downloads and uploads the parent blob. It then
uploads local upper blobs and writes a new bootstrap layer, config and manifest.

### Deferred Staging Packing

A caller can write decoded data first and pack it later. The staging layout
holds three immutable inputs:

| File | Contents |
| --- | --- |
| `staging.boot` | Provisional bootstrap with a reserved zero-ID slot for the new blob |
| `staging.data` | Decoded bytes arranged at their logical block offsets |
| `staging.meta.json` | Versioned staging metadata and chunk group table |

`IncrementalWriter::commit_staging()` writes all three files without
compressing or hashing payloads or syncing files. The caller is responsible
for crash durability.

`staging.meta.json` records `chunk_size`, `chunk_group_min_size`, `compressor`,
`digester` (`blake3` or `none`), and `chunk_groups`, each with a
`chunk_lengths` array. Logical block offsets and the new device slot
are derived, not stored.

`StagingLayout::open(dir)?.pack(writer, options)` validates and packs a
layout. The CLI writes the encoded blob to stdout by default, or to a file
with `-o` / `--output`:

    nydus pack --staging-dir ./staging [-o blob] [--prune-blobs] \
               [--compact-max-blobs 2] [--config reader.yaml] \
               [--compressor none|zstd|lz4]

Without an override, `nydus pack` uses the compressor recorded in
`staging.meta.json`. It writes `image.boot`, and for a newly encoded blob writes
`<digest>.blob.data`, `<digest>.blob.meta`, and `<digest>.group.map`.
Without compaction the decoded output is a hard link to `staging.data`; with
compaction it is a new decoded file. A layout that only retains parent
blobs can emit no new bytes.

To stream the blob to a registry without retaining a compressed copy:

    nydusify pack --staging-dir ./staging --work-dir ./publish \
        --parent-image registry.example.com/ns/image:v1 \
        --cache-dir /var/lib/nydus/cache --prune-blobs \
        --compact-max-blobs 2 --target registry.example.com/ns/image:v2

`--staging-dir` cannot be combined with `--bootstrap`, `--blob`,
`--blob-dir`, or an explicit `--compressor`. The parent flags are optional.
Prune removes unreferenced blob references without reading payloads. When the
live blob count exceeds the compact limit, the normal reader reads parent data.
Nydusify sets its `storage.dir` to `--cache-dir` if provided, otherwise
to a temporary cache. Shared cache misses fill the same directory.
A local blob backend still needs parent blobs to inspect their footers.

Only nydusify writes `image.manifest.json`, after successful image publication:
the exact standard OCI image manifest bytes pushed to the registry (its SHA256
is the manifest digest). The caller can then import the decoded files matching
its layers. Use an explicit `--work-dir` to retain `<work-dir>/content` for OCI
metadata import; otherwise the temporary work directory is removed as for other
pack modes. Its `oci-layout`, `index.json`, and manifest/config/bootstrap
blobs do not include the streamed data blobs, which are available from the
registry.

Uploads buffer one chunk at a time, negotiate the registry's minimum chunk
length, and use Content-Range. After an interrupted PATCH, the uploader queries
the accepted offset and resends only the unaccepted part still in its buffer.
On an uncertain final PUT, it checks whether the registry already has the blob
before retrying.

Run one pack per layout directory. Retry unpublished failures using
the unchanged input files. A layout with `image.manifest.json` is already
published and will not be packed again. Retries replace output inodes without
truncating files that an existing cache may have hard-linked.

## Merge Design

The current merge pipeline is:

1. Normalize each source into a metadata view.
2. Overlay layer trees in order.
3. Apply OCI whiteout rules.
4. Reassign merged NIDs.
5. Emit an overlaid bootstrap referencing the merged blob set.

Step 1 also records each layer's large chunks by digest, lowest layer first, so
step 5 points a repeated large chunk at the lowest copy (see
[Chunk dedup](#chunk-dedup)).

## OCI Whiteout Rules

The merge implementation will follow OCI whiteout semantics:

- `.wh.<name>` removes an entry from lower layers.
- opaque directory markers hide all lower-layer children of that directory.

These rules belong in the merge metadata layer, not in build and not in mount.

## Compatibility Notes

The nydus v3 format described here is self-consistent and does not preserve
on-disk compatibility with earlier Nydus image formats (RAFS v5/v6): bootstraps
are native EROFS images rather than RAFS metadata. Nydus v2 (RAFS) lives on the
[`master`](https://github.com/dragonflyoss/nydus/tree/master) branch.

A chunk-group build whose input repeats a large chunk stores it once (see
[Chunk dedup](#chunk-dedup)), so its blob and bootstrap differ from the
previous release's. Other inputs, `--digester none` builds and `erofs-*`
layers build as before.

EROFS compatibility is handled by exposing decoded cache data when running
compatibility checks against C erofsfuse. Compressed full blobs are Nydus runtime
artifacts and are not directly consumable as plain EROFS external devices.

z_erofs layers (`nydus build --compressor erofs-lz4|erofs-zstd`) sit in
between: their data region is a plain EROFS device the kernel mounts directly
(5.16+ for the layout, 6.1+ for fragments, 6.10+ for zstd pclusters), and the
full blob around it lets every nydus
frontend serve the same file — the block frontends and fanotify hand the raw
data to the kernel, `nydus fuse` decompresses pclusters in userspace (any
kernel), and `check`, `merge` and `export` read them too.

## Image Conversion (nydusify)

`nydus` operates on local directories, blobs and bootstraps. `nydusify` is the
Go orchestrator that wraps `nydus` to operate on whole OCI images in a registry:
it pulls one or more sources (OCI images and/or local directories), converts
them into a nydus image, pushes the result, and can validate that the converted
image is faithful to its source. It also runs the conversion in reverse,
turning a nydus image back into a plain OCI image.

`nydusify` lives in `nydusify/` as its own Go module
(`github.com/dragonflyoss/nydus/nydusify`) and shells out to the `nydus`
binary for the actual filesystem work (`nydus build`, `nydus merge`,
`nydus check`, `nydus fuse`).

```text
        nydusify convert                         nydusify check
        -----------------                         ---------------
  registry --pull--> content store          registry --pull--> content store
  and/or local directory sources                         |
              |                              manifest / bootstrap / filesystem
   per layer / per dir: nydus build                      rules
              |                                          |
   all blobs: nydus merge                            pass / fail
              |
  registry <--push-- nydus image

        nydusify convert --compressor oci-gzip|oci-zstd|oci-tar
        --------------------------------------------------------
  registry --pull--> content store
              |
   per blob layer: nydus export, then recompress
              |
  registry <--push-- OCI image
```

### Image format

A converted nydus image reuses the nydus on-wire manifest layout so existing
nydus-aware snapshotters and tooling can consume it (see
`pkg/nydus/constants.go`):

- Each OCI data layer becomes one nydus **blob** layer with media type
  `application/vnd.oci.image.layer.nydus.blob.v1`, annotated with
  `containerd.io/snapshot/nydus-blob`. A nydus full blob is uncompressed at the
  layer level, so its diff id equals the blob digest.
- One extra **bootstrap** layer is appended last as a gzip tarball containing
	`image/image.boot` and per-layer `image/<digest>.blob.meta` files, annotated
	with `containerd.io/snapshot/nydus-bootstrap`.
- The ondemand blob appended by `nydusify optimize` is a nydus blob layer that
  additionally carries `containerd.io/snapshot/nydus-blob-optimized`. It holds a
  rearranged copy of data already present in the other blobs and describes no
  filesystem tree of its own, so consumers that walk the layers (such as the
  reverse conversion) can tell it apart without parsing the blob.
- The platform manifest is marked with the
  `nydus.remoteimage.v1` OS feature to flag it as a lazy-loadable remote image.
- Only `RootFS.DiffIDs` and `History` are rewritten in the image config; all
  runtime-relevant config fields (env, cmd, entrypoint, working dir, os,
  architecture) are preserved verbatim.

Putting the chunks together, a converted nydus image looks like:

```text
nydus image (OCI manifest, os.features: ["nydus.remoteimage.v1"])
+--------------------------------------------------------------------+
| config      diff_ids / history rewritten; runtime fields verbatim  |
|--------------------------------------------------------------------|
| layer 0     nydus blob layer   ...nydus.blob.v1   <- OCI layer 0   |
| layer 1     nydus blob layer   ...nydus.blob.v1   <- OCI layer 1   |
|  ...        (one full blob per source OCI layer                    |
|             or per local directory source)                         |
| layer N     bootstrap layer    gzip tar { image.boot, blob metas } |
|             = merged overlaid bootstrap referencing layers 0..N-1  |
+--------------------------------------------------------------------+
           |
           |  each blob layer is one full blob; layer digest =
           |  SHA256(full blob) (uncompressed layer, diff id = digest)
           v
+--------------------+-------------+-----------+--------+
| encoded data       | bootstrap   | blob meta | footer |  full blob
| (dense groups or   | (embedded  | chunk/group| 4 KiB  |
|  native device)    |  EROFS)    | tables, or |        |
|                    |            | absent for |        |
|                    |            | erofs-*    |        |
+--------------------+-------------+-----------+--------+
  SHA256(data region) -> device slot blob id in the bootstrap
```

The merged `image.boot` in the bootstrap layer carries one device slot per
blob layer, so mounting needs only that bootstrap plus on-demand range reads
into the blob layers.

### Subcommand mapping

`nydusify` does not reimplement any filesystem logic; each high-level image
operation is composed from the lower-level `nydus` subcommands plus registry
pull/push:

| `nydusify` | Underlying `nydus` subcommands | Registry |
| --- | --- | --- |
| `convert` | `nydus build` (per OCI layer / per directory source) + `nydus merge` (all blobs) | pull sources, push target |
| `convert --compressor oci-*` | `nydus export` (per blob layer) | pull source, push target |
| `pack` | `nydus pack` (`--staging-dir`) or `nydus repack` (`--bootstrap` + `--blob-dir`) | optional parent metadata, push target |
| `check` | `nydus check` (bootstrap rule) + `nydus fuse` (filesystem rule) | pull source and/or target |

The `--builder` flag selects which `nydus` binary is invoked for all of the
above, so `nydusify` and `nydus` versions can be pinned together.

### convert

`nydusify convert --source <oci-ref|dir> [--source <oci-ref|dir> ...] --target <ref> [OPTIONS]`

Converts an image between OCI and nydus format and pushes it to the target
reference. `--compressor` picks the direction: `none`, `zstd`, `lz4`,
`erofs-none`, `erofs-lz4` and `erofs-zstd` run the OCI to nydus conversion;
the `oci-` prefixed
values run the reverse and select the layer compression of the rebuilt OCI
image. An unknown value is rejected up front rather than silently running the
wrong direction.

#### OCI to nydus

A source is either an OCI image reference (pulled into a local content store) or
a local directory path (built directly with `nydus build`).

With a single image source, the classic whole-image conversion runs (all
platforms by default). With a single directory source, a one-layer nydus image
is built from the directory tree. When `--source` is repeated, the sources are
stacked in order (first is lowest) into **one** nydus image: every directory
contributes one blob layer, every image contributes its layers as blob layers
(existing nydus blob layers are reused as-is and a pre-merged bootstrap is
dropped), and a single `nydus merge` over all blobs produces the one bootstrap
layer covering the whole stack.

Pipeline (single image source):

1. Pull `--source` into a scratch content store
   (`internal/remote`, backed by containerd's local content store).
2. Decompress each OCI layer (gzip/zstd/plain), then stream its tar directly
	into `nydus build --source-type tar /dev/stdin`. PAX metadata and whiteout
	markers are preserved without extracting a rootfs. `--chunk-size` and
	`--compressor` are forwarded; output flows through
	a FIFO into the content store (`internal/pipeline/layer.go`). Input/build
	failures abort conversion; destination failures cancel the subprocess.
3. A post-convert index hook runs `nydus merge` over the per-layer blobs to
   produce the overlaid bootstrap, which is written back as the final bootstrap
   layer (`internal/pipeline/hook.go`).
4. Push the rewritten manifest and all new layers to `--target`
   (`internal/remote`). Each layer blob is already uploaded as soon as it is
   built, alongside the remaining conversions. Such an upload failing is only
   logged, since this push uploads the blob again; a conversion that fails
   stops the uploads still running.

Pipeline (multiple and/or directory sources, `internal/pipeline/multi.go`):

1. Pull each image source; directory sources are used in place.
2. Per source, produce nydus blob layers: `nydus build` on each directory,
   per-layer conversion for OCI image layers, pass-through for layers that are
   already nydus blobs.
3. Stage all blobs (in stacking order) and run a single `nydus merge` to
   produce one bootstrap layer for the whole stack.
4. Assemble the manifest (`[blobs..., bootstrap]`) and config. The runtime
   config (env, cmd, entrypoint, ...) is inherited from the uppermost image
   source when present; otherwise a minimal config is synthesized. Push to
   `--target`.

Existing nydus layers are reused, not transcoded. All merged inputs must have
compatible data layouts; chunk/z mixtures and differing packed-inode
compression algorithms fail explicitly. Rebuild incompatible source layers
with the selected compressor before stacking them.

Go stages and packages `.blob.meta` using footer offsets, without parsing its
chunk/group tables. Use matching `nydus` and `nydusify` builds; the Rust reader
owns format validation. `optimize` likewise preserves source sidecars and adds
the ondemand blob's sidecar rather than converting old experimental formats.

#### nydus to OCI

`nydusify convert --compressor oci-gzip|oci-zstd|oci-tar --source <nydus-ref> --target <oci-ref>`

Rebuilds a plain OCI image from a nydus image. Exactly one image source is
expected; directory sources and stacking do not apply.

Every nydus data layer is a self-contained full blob covering exactly one OCI
layer, so each one is unpacked on its own and the merged bootstrap is simply
dropped (`internal/pipeline/tooci.go`):

1. Pull `--source` and classify its layers by annotation. Layers carrying
   `nydus-bootstrap` or `nydus-blob-optimized` describe no filesystem tree and
   are dropped; the remaining nydus blob layers are the data layers. A manifest
   that is not a nydus image is rejected.
2. For each data layer, materialize the blob (the exporter memory-maps it), run
   `nydus export` and pipe the tar into the configured
   compressor and into the content store, hashing the uncompressed stream on the
   way through to get the diff id. Layers are independent, so they are unpacked
   concurrently up to `GOMAXPROCS`; each concurrent layer stages a full blob
   copy in `--work-dir`.
3. Rebuild the config and manifest: fresh diff ids, the `nydus.remoteimage.v1`
   OS feature cleared, the bootstrap layer removed, and the history entries of
   the removed layers trimmed. Runtime config fields are preserved verbatim.
4. Push to `--target`.

Layer media types follow the compressor: `oci-gzip` produces
`application/vnd.oci.image.layer.v1.tar+gzip`, `oci-zstd` produces
`...tar+zstd`, and `oci-tar` produces the uncompressed `...tar`.

Two properties do not survive the round trip:

- **Layer digests change.** The rebuilt tar is not a byte-for-byte copy of the
  original layer, so its diff id (and therefore the config and manifest digest)
  differs from the image the nydus one was converted from. Content and file
  metadata do round-trip.
- **Files bundled with `--append-in-bootstrap` are lost.** They only ever
  existed in the bootstrap layer, which the reverse conversion drops.

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--source`, `-s` | required except artifact mode | Source OCI image reference or local directory path. Repeatable; multiple sources are stacked in order (lower to upper) into one image. Converting back to OCI takes exactly one image source. Mutually exclusive with artifact mode. |
| `--target`, `-t` | required | Target image reference to push. |
| `--builder` | `nydus` | Path to the `nydus` binary (PATH-resolvable). |
| `--bootstrap` | empty | Existing nydus bootstrap to package in artifact mode. Mutually exclusive with `--source`. |
| `--blob` | empty | Local nydus blob artifact to include in artifact mode. Repeatable. |
| `--blob-dir` | empty | Directory containing local nydus blob artifacts named by full blob SHA256 for artifact mode. |
| `--parent-image` | empty | Existing nydus image whose data blob descriptors, blob meta files and manifest annotations are reused in artifact mode. When parent and target use different repositories on the same registry, parent blobs are mounted into the target repository; registries without cross-repository mount support fall back to downloading and uploading them. Explicit `--manifest-annotation` values override inherited keys. Only one parent image is currently supported. |
| `--manifest-annotation` | empty | OCI manifest annotation in `key=value` form. Repeatable; values may contain `=`, and the last value wins for a repeated key. Supported when converting to nydus. |
| `--work-dir` | temp dir | Scratch directory; a temp dir is created and removed when omitted. |
| `--chunk-size` | `0` (automatic) | Chunk size, 2MiB by default; explicit values are bytes (a power of two, at least 4KiB). The largest file chunk (chunk groups follow the builder's defaults). Not used by `erofs-lz4`/`erofs-zstd` and ignored when converting back to OCI. |
| `--compressor` | `zstd` | `none`, `zstd`, `lz4`: chunk-based layouts served on demand; `erofs-none`, `erofs-lz4`, `erofs-zstd`: native EROFS layers without blob meta; `oci-gzip`, `oci-zstd`, `oci-tar`: reverse OCI conversion. |
| `--platform` | all | Convert only the given platform (e.g. `linux/amd64`). |
| `--append-in-bootstrap` | empty | Local file paths to bundle into the bootstrap layer tar alongside `image.boot`; files inside a directory source are excluded from that source's blob data region. |
| `--source-insecure`, `--target-insecure` | `false` | Skip TLS verification independently for the selected source/target registry. |
| `--source-plain-http`, `--target-plain-http` | `false` | Use plain HTTP independently for the selected source/target registry. |
| `--log-level` | `info` | `trace`, `debug`, `info`, `warn`, `error`. Forwarded to the `nydus build`/`merge` subprocesses. |
| `--dragonfly-scheduler` | empty | Global flag (also `NYDUSIFY_DRAGONFLY_SCHEDULER`), placed before the subcommand. Dragonfly scheduler endpoint, e.g. `http://127.0.0.1:8002`. Registry manifest and blob GETs (manifest, config, bootstrap layer, ...) go through the Dragonfly Go SDK like the Rust backend's on-demand reads: priority Level6 and one retry on the next seed peer after a jittered exponential backoff. A seed peer answer with a definitive status (the `401` auth challenge, a `404`) is settled as is; a `5xx`, `408`, `429`, timeout or connection failure falls back to the origin. A download through Dragonfly has no limit on its total time; a seed peer that sends nothing for five minutes is given up like a silent registry, with a fallback to the origin while the response headers are awaited and a retry that resumes the download afterwards. The `HEAD` that resolves a digest-addressed manifest is answered through Dragonfly too. The generated `nydus fuse` config gets `backend.config.dragonfly.scheduler_endpoint` (check, mount, optimize) so on-demand reads use the Rust SDK. A scheduler that cannot be reached at startup is logged as a warning and does not fail the command: the requests of `nydusify` go to the origin, and the endpoint is still written to the generated config, where the daemon keeps trying it. An endpoint that is not a URL is rejected. Pushes are not affected. |

Notes:

- OCI conversion does not need root: tar metadata is encoded directly, without
	chown, mknod or privileged xattr writes on the host. Directory sources still
	require permission to read their contents and metadata. Filesystem checking
	against an extracted OCI rootfs and a mounted target has separate privileges.
- Multiple sources are merged into one single-platform manifest, so image
  sources are resolved against exactly one platform: `--platform`, or the host
  platform when omitted.
- Converting back to OCI needs no root: it only reads blobs and writes tar
  streams, it never materializes a rootfs.
- Image references are normalized like a container runtime: a bare name such as
  `mariadb` expands to `docker.io/library/mariadb:latest`, and a tagless
  reference defaults to `:latest`.
- Registry requests that fail transiently are tried up to five times, waiting
  longer before each new attempt: a connection failure or a `408`, `429`,
  `500`, `502`, `503` or `504` answer while resolving, pulling or pushing. A
  layer download that is tried again resumes after the bytes already stored.
  The pulls of `check`, `mount` and `optimize` behave the same.
- A registry or token server that sends nothing for five minutes, while the
  response headers or more of a download are awaited, fails the request with a
  timeout, which is retried as above. The time of a whole transfer is not
  limited. Uploads are not watched, since a registry may take minutes to answer
  the commit of a large blob.
- `check`, `mount` and `optimize` hand the registry to a `nydus` process
  through a generated config. That process does not read `HTTP_PROXY`,
  `HTTPS_PROXY` and `NO_PROXY`, so the proxy these name for the registry, the
  one the requests of `nydusify` itself go through, is written to
  `backend.config.http.proxy.addr`. It then carries every registry request of
  the process, the redirects of the registry included. A registry `NO_PROXY`
  excludes, a loopback registry and a proxy that is not `http://` or
  `https://` leave the config without a proxy.
- `SIGINT`, `SIGTERM` and `SIGHUP` end every subcommand in order: the `nydus`
  subprocesses are stopped, a mount is unmounted and a temporary work
  directory is removed. A hangup is left ignored when the command was started
  that way (`nohup`), and `SIGQUIT` keeps the goroutine dump of the Go
  runtime.

Examples:

```bash
# Whole-image conversion; the source registry keeps TLS enabled.
nydusify convert \
  --source docker.io/library/mariadb:latest \
	--target localhost:5000/mariadb-nydus \
	--target-plain-http

# One-layer image from a local directory.
nydusify convert \
  --source ./models/llama \
	--target localhost:5000/llama-nydus \
	--target-plain-http

# Stack a nydus base image and two directories into one image:
# three blob layers plus one merged bootstrap layer.
nydusify convert \
  --source localhost:5000/base-nydus \
  --source ./layer-data \
  --source ./layer-config \
	--target localhost:5000/app-nydus \
	--source-plain-http --target-plain-http

# Package writer output while reusing parent blobs. Cross-repository blobs are
# mounted into the target repository when the registry supports it.
nydusify pack --bootstrap ./snapshot/image.boot --blob ./snapshot/<upper-blob-sha256> \
  --parent-image registry.example.com/vm/base:v1 --target registry.example.com/vm/snapshot:v2

# Package writer output and attach VM rootfs metadata to the OCI manifest.
nydusify pack \
  --bootstrap ./snapshot/image.boot \
  --blob ./snapshot/<blob-sha256> \
  --target registry.example.com/vm/snapshot:v1 \
  --manifest-annotation org.example.snapshot.backend=remote-snapshotter \
  --manifest-annotation org.example.snapshot.digest=xxh3:0123456789abcdef \
  --manifest-annotation org.example.snapshot.size=10737418240 \
  --manifest-annotation org.example.snapshot.encoding=sparse-v1

# Convert a nydus image back to a plain OCI image with gzip layers.
nydusify convert \
  --compressor oci-gzip \
  --source localhost:5000/mariadb-nydus \
	--target localhost:5000/mariadb-oci \
	--source-plain-http --target-plain-http
```

### check

`nydusify check [--source <ref>] [--target <ref>] [OPTIONS]`

Validates the consistency of an OCI and/or nydus image. At least one of
`--source`/`--target` must be provided; the typical use is to pass both the
original OCI image and its converted nydus image to prove the conversion is
faithful.

`check` pulls each provided image into a content store, parses it (detecting OCI
vs nydus from the layer annotations), and runs the following rules in order
(`internal/checker`):

1. **manifest** — validates each manifest's structure (layer count equals diff-id
   count; for nydus images the last layer is the bootstrap and all preceding
   layers are blobs). When both images are present, it asserts their runtime
   configs are equivalent (env/cmd/entrypoint/working dir/os/architecture).
2. **bootstrap** — for each nydus image, materializes its blobs and bootstrap
   and runs `nydus check --bootstrap <b> --blob-dir <d>` to statically validate
   the metadata and verify blob digests.
3. **filesystem** — materializes both images into real root filesystems and
   compares them entry by entry. The OCI side is produced by applying its layers
   (preserving ownership); the nydus side is mounted via `nydus fuse`. The
   comparison covers, for every path:
   - file type (regular, dir, symlink, device, fifo, …),
   - permission bits **and** setuid/setgid/sticky special bits,
   - uid and gid,
   - symlink target,
   - device major/minor (`rdev`) for device nodes,
   - extended attributes (names and values, skipping the `system.*` namespace),
   - content (size + sha256) for regular files.

   Missing, extra or mismatching entries fail the check. An interrupted check
   (`SIGINT`, `SIGTERM`, `SIGHUP`) stops the comparison at the next entry, or
   at the next read of the file being hashed, and then unmounts and removes
   what the rule set up.

The filesystem rule requires **root privileges** (both the FUSE mount and the
OCI layer ownership replay need root) and is skipped automatically when only one
of `--source`/`--target` is given. Running non-root fails fast with a clear
message instead of silently timing out on the mount.

When the rule ends, each `nydus fuse` daemon is told to stop and its scratch
directory is removed. A daemon that died on its own, or that is killed for not
stopping within ten seconds, leaves its mount behind; the rule then unmounts it
through `fusermount3`, `fusermount` or `umount`, whichever works first.

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--source`, `-s` | empty | Source image reference (OCI or nydus). |
| `--target`, `-t` | empty | Target image reference (OCI or nydus). |
| `--builder` | `nydus` | Path to the `nydus` binary. |
| `--work-dir` | temp dir | Scratch directory; created and removed when omitted. |
| `--platform` | host | Check only the given platform; defaults to the host platform. |
| `--source-insecure`, `--target-insecure` | `false` | Skip TLS verification for the respective registry. |
| `--source-plain-http`, `--target-plain-http` | `false` | Use plain HTTP for the respective registry. |
| `--log-level` | `info` | `trace`, `debug`, `info`, `warn`, `error`. Forwarded to the `nydus fuse` subprocess (use `debug` to see per-request backend reads). |

Example:

```bash
sudo nydusify check \
  --source docker.io/library/mariadb:latest \
	--target localhost:5000/mariadb-nydus \
	--target-plain-http
```

A passing run logs `check passed`; any rule failure returns a non-zero exit code
with the failing rule and offending path in the error.

### nydusify optimize

`nydusify optimize --trace-file <path> --source <nydus-ref> --target <nydus-ref> [OPTIONS]`

Publishes an optimized copy of a nydus image from a recorded access pattern:

1. Pull `--source` (must be a nydus image) and extract its bootstrap layer
	(`image.boot` plus the per-layer blob metas, which seed the cache dir).
2. Run `nydus optimize` against the bootstrap with `--trace-file`, using a
	registry-backed storage config so the source chunk groups are range-read
	from the source registry on demand.
3. Assemble the optimized manifest: the original data layers are reused as-is,
	the ondemand blob is appended as a new nydus data layer (annotated with
	`containerd.io/snapshot/nydus-blob-optimized` so it is recognizable without
	parsing it), and the bootstrap layer is rebuilt with the rewritten
	`image.boot` plus all blob metas (including the ondemand one). Config diff
	ids and history are updated.
4. Push the result to `--target`.

`--trace-file` is the JSON saved from a mount's
`GET /trace` endpoint, the same file `nydus optimize --trace-file` takes
(`{"version":1,"patterns":[{"blob_index":1,"chunk_group_index":4},...]}`,
one entry per chunk group read). It can be
saved from the `/trace` endpoint of a `nydusify mount` apiserver, or exported
offline from a pmem/core mount's ondemand record (e.g. a rund sandbox extendedstats
snapshot). Record the pattern from a mount **without** prefetch so it captures
the pure on-demand access pattern, exercise the workload, then save the ondemand record.
Mount the optimized image **with** `--prefetch` to get the phase-0 ondemand
blob warmup. `--type` selects the artifact and is passed through to `nydus
optimize --type`; `ondemand` is the default and only value today. Shared
flags (`--builder`, `--work-dir`, `--platform`, source/target
`--*-insecure` and `--*-plain-http`, `--log-level`) behave as in `nydusify convert`. No root is
required: optimize never extracts OCI layers, it only rewrites metadata and
appends the ondemand layer.

Example:

```bash
sudo nydusify mount -t localhost:5000/app:nydus -m /mnt/app --work-dir /tmp/mnt --target-plain-http &
# ... run the workload against /mnt/app ...
curl --unix-socket /tmp/mnt/apiserver.sock http://localhost/trace > /tmp/trace.json
nydusify optimize \
  --trace-file /tmp/trace.json \
  --source localhost:5000/app:nydus \
	--target localhost:5000/app:nydus-optimized \
	--source-plain-http --target-plain-http
```

## Validation Strategy

Run the non-privileged contracts first from the repository root:

```bash
cargo fmt --all -- --check
cargo test --workspace --features cli
cargo clippy --workspace --all-targets --features cli,fanotify,ublk,nbd -- -D warnings
make test-nydusify
```

`make test-nydusify` builds the current Rust CLI and runs all Go packages with
the race detector. `NYDUS_TEST_BUILDER` enables the real builder test when
invoking Go directly. The test streams gzip OCI content through Pack, checks
blob meta magic and feature words, stages metadata, merges, checks and exports each of
`none`, `zstd`, `lz4`, `erofs-none`, `erofs-lz4` and `erofs-zstd` (the native
layers carrying no blob meta). It verifies contents,
PAX nanosecond timestamps, ownership, whiteouts and device metadata without
mounting or creating host device nodes. Without that environment variable the
real-builder test explicitly skips; unit success alone is not this gate.

The e2e suites (`make e2e-ga`, `make e2e-experimental`; see
`tests/e2e/README.md`) need their documented root and kernel
prerequisites. Run them only in an isolated test
environment. Guest DAX and workload performance require separate measurements.

The current validation surface is:

1. Rust compile checks for CLI, build, metadata, storage and mount wiring.
2. Unit coverage for blob_meta parsing, blob-id/device-slot helpers, local backend
	lookup, cache validation, and build-time compression decisions.
3. Integration tests for build full blob, build standalone bootstrap, direct
	blob mount, bootstrap plus blob-dir mount, cache artifact naming, merge, OCI
	whiteouts, and optional erofs-utils compatibility.
4. Round-trip coverage for the reverse conversion: `nydus export`
	against a freshly built blob at the unit level, and an image-level
	test that pushes a multi-layer OCI image, converts it to nydus and back for
	every `oci-` compressor, and diffs the nydus mount against the rebuilt OCI
	rootfs with `nydusify check`.
5. End-to-end suites (`tests/e2e`): one filesystem conformance set run
	against every mount (FUSE, fileio and the kernel's EROFS; NBD, ublk and
	fanotify as experimental), with fault, cache, soak and compatibility
	suites beside it. The fio-backed cold-start benchmark (`make benchmark`)
	owns performance.
