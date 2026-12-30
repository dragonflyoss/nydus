# Nydus Snapshotter

`nydus-snapshotter` is a containerd proxy snapshotter for Nydus v3 images. It
skips downloading nydus data layers, starts one `nydus fuse` daemon per image,
and gives each container an overlay rootfs on top of the FUSE mount. Plain OCI
layers are downloaded and unpacked by containerd and mounted like containerd's
overlay snapshotter, so one Pod can mix nydus and OCI images.

This is a new implementation for the v3 format. The old
[containerd/nydus-snapshotter](https://github.com/containerd/nydus-snapshotter)
is a reference only; none of its compatibility paths (RAFS v5/v6, fscache,
tarfs, stargz, shared daemons, failover policies) carry over.

## Scope

| In scope | Not in scope |
| --- | --- |
| runc containers, `nydus fuse` mounts | Kata and other microVM runtimes |
| containerd 1.6 and 2.x (local and transfer-service pull) | Transfer-service pull without remote snapshot annotations |
| Nydus v3 images (`nydus-fs-version: "7"`) | Nydus v2 images (rejected until a v2 file system lands) |
| Plain OCI images (overlay) | FUSE failover and hot upgrade (separate work) |
| Registry credentials from Kubernetes secrets and docker config | CRI image-service proxy, registry mirrors |
| `PUT /api/v1/backend/auth/basic` in `nydus` | Repairing a cache after an unclean reboot (a `nydus` concern) |
| Per-image prefetch scope through a pull label | Preheat at pull time (start a daemon during pull) |
| Cache GC by TTL and disk usage thresholds | |

Extension points exist for the parts expected to grow:

- **FileSystem** — one per image format, selected by the bootstrap's
  `nydus-fs-version`. Only `7` (v3) is implemented; other nydus images fail
  `Prepare`. A v2 file system plugs in beside it.
- **Driver** — how a v3 daemon mounts an image. Only `fuse` is implemented;
  `fileio`, `ublk`, `fanotify` and `nbd` slot in behind the same interface.
- **cgroup.Cgroup** — how daemon and preheat processes are launched,
  isolated and resource-limited. Both `systemd` (transient `Type=exec` units
  over D-Bus) and `cgroupfs` (direct cgroup v2 via `CLONE_INTO_CGROUP`, Linux
  5.7+) are implemented.

## Architecture

```
 DaemonSet "nydus-snapshotter" (installer, systemd hosts)
   └─ nydus-snapshotter install: copy binaries + unit files to the host,
      reload/restart over D-Bus, keep the service account token in sync

 nydus-snapshotter (host systemd unit or standalone process)
   ├─ snapshot   overlay-style snapshotter on core/snapshots/storage (metadata.db)
   ├─ fs         v3 file system: per-image daemon, lock, render, start, wait,
   │             watchdog enforcement, credential sync, preheat, metrics gather
   │    └─ Driver: fuse
   ├─ cgroup     Cgroup interface: systemd (D-Bus) | cgroupfs (cgroup2 + CLONE_INTO_CGROUP)
   ├─ sdnotify   per-daemon Unix datagram socket for READY=1 and WATCHDOG=1
   ├─ systemd    D-Bus client for host units and transient daemon units
   ├─ nydusd     nydus daemon API client
   ├─ keychain   kube_secret informer + docker config keyring
   ├─ registry   image reference, certs.d hosts.toml
   ├─ gc         blob cache GC (flock on .gc.lock + mtime)
   └─ metrics    /metrics, /metrics/daemons

 daemon / preheat processes (under cgroup.parent)
   └─ nydusd-<chainID>          nydus fuse --bootstrap … --mountpoint … --log-dir …
   └─ nydusd-preheat-<chainID>  nydus preheat --bootstrap … --state-file … --log-dir …
```

On systemd hosts the snapshotter runs as a host unit ordered
`Before=containerd.service`, like stargz-snapshotter, soci-snapshotter,
overlaybd and the old nydus-snapshotter's DaemonSet
(`ENABLE_SYSTEMD_SERVICE=true`). On hosts without systemd (for example
minimal container OSes or containers with delegated cgroup v2), set
`cgroup.manager: cgroupfs` and run `nydus-snapshotter` directly as a host
daemon. It must not run inside a Pod managed by the same snapshotter: with the
global snapshotter set to `nydus`, its own sandbox and rootfs would be
prepared through its own socket, so a node reboot, a new node or a rolling
update would leave nothing able to start it.

### cgroup layout

```
# cgroup.manager: systemd (default, cgroup.parent: system-nydusd.slice)
/sys/fs/cgroup
├── system.slice
│   ├── containerd.service
│   ├── nydus-snapshotter-v3.service          snapshotter; no memory or CPU limit, OOMScoreAdjust=-999
│   └── system-nydusd.slice                   total for every nydusd: MemoryMax, MemoryHigh, CPUQuotaPerSecUSec
│       ├── nydusd-<chainID>.service          each: MemoryHigh, CPUQuotaPerSecUSec,
│       └── nydusd-<chainID>.service                OOMScoreAdjust=-999, LimitNOFILE
└── kubepods.slice/…                          installer Pod

# cgroup.manager: cgroupfs (cgroup.parent: /nydusd)
/sys/fs/cgroup
└── nydusd                                    total for every nydusd: memory.max, memory.high, cpu.max
    ├── nydusd-<chainID>                      each: memory.high, cpu.max,
    └── nydusd-<chainID>                            OOMScoreAdjust=-999, LimitNOFILE
```

Under `systemd`, daemons are transient `Type=exec` units forked by PID 1 with
no `PartOf=`, `BindsTo=` or `Requires=` on `nydus-snapshotter-v3.service`.
Under `cgroupfs`, daemons are spawned with `CLONE_INTO_CGROUP` directly into
their leaf cgroup under `cgroup.parent` in their own process group
(`Setpgid`), and `nydus-snapshotter` reaps child exit statuses asynchronously.
In both modes, a snapshotter crash, OOM kill, restart or upgrade leaves every
daemon and mount running outside the snapshotter's own cgroup budget.

Under `systemd`, the default parent is `system-nydusd.slice`, named as systemd
names the slice of a service's instances (`system-getty.slice` for `getty@`),
sitting under `system.slice`. Under `cgroupfs`, set `cgroup.parent` to an
absolute cgroup v2 path such as `/nydusd`. Add `cgroup.memory_max` to kubelet's `systemReserved`, or kubelet
evicts Pods for memory they do not use. The snapshotter itself carries no
memory or CPU limit, as `containerd.service` and `kubelet.service` carry none:
a limit that kills it stalls every container start on the node.

### Sizing the budget

By default every daemon together gets four CPUs (`cgroup.cpus: 4`) and
8GiB (`cgroup.memory_max`), is throttled from 6GiB (`cgroup.memory_high`), and
one daemon gets one CPU and is throttled from 1GiB (`cgroup.daemon`). `0`
lifts a limit.

Measured on a 36-CPU host with systemd 255 and 200 images of a few files each,
so the memory figures are a floor, not what a large image under load takes:

| What | Measured |
| --- | --- |
| One daemon start | 15 ms of CPU, 45 ms until ready |
| 200 daemons started at once, default limits | all ready within 1 s, none failed, 2.3 CPU seconds in total |
| 200 containers removed one after another, 30 a second | every daemon stopped within 6 s, as fast as the containers went |
| Idle daemon, default limits | 3 MiB, 12 threads |
| Idle daemon without a CPU quota | 6 MiB, 59 threads: nydus sizes its thread pools by the CPUs it may use |
| Snapshotter while it pulls 200 images and starts and stops 200 containers | 65 MiB at most, 7 CPU seconds |

- **CPU.** `cgroup.cpus` is shared: the chunk decompression and
  verification of every image run inside it. Size it by how many containers
  read data they have not cached at the same time, as after a node restart,
  not by the number of daemons. A quota that runs out slows reads down and
  fails nothing.
- **Memory.** The slice accounts the daemons' own memory and the page cache of
  the blob cache files they write. The page cache is reclaimable:
  `memory_high` reclaims it and slows the daemons down. Memory that cannot be
  reclaimed reaching `memory_max` kills a daemon, which breaks the containers
  on its image, so keep `memory_max` well above the daemons' own memory and
  `memory_high` below it, so throttling always comes first.
- **Node.** Add `memory_max` to kubelet's `systemReserved`: the daemons run
  outside `kubepods.slice`.
- **Watching.** `systemctl status system-nydusd.slice` shows the slice's
  memory and CPU; its `memory.events` counts `high` and `oom_kill`, its
  `cpu.stat` counts `nr_throttled`; `nydus_snapshotter_running_daemons` is the
  number of daemons the budget is shared by.

Per-daemon memory uses `MemoryHigh` only. A `MemoryMax` hit is an OOM kill
(SIGKILL), and FUSE has no crash recovery: every container on that image would
read `ENOTCONN` until recreated. The total slice keeps `MemoryMax` as the node
backstop. Limits come from the snapshotter config and are hot-reloaded with
`SetUnitProperties`; a lower slice `MemoryMax` is applied only once the slice's
`memory.current` is below it, so a reload never triggers an OOM kill. A
snapshotter start applies them to the daemons that outlived it, and limits that
are deferred or fail to apply are retried by every teardown pass.

## Image detection

Layer annotations written by `nydusify` reach `Prepare` as labels through
`snapshots.FilterInheritedLabels` (see [Nydus Design](nydus.md#image-format)).

| At pull, per layer | Handling |
| --- | --- |
| `containerd.io/snapshot/nydus-blob: "true"` | Remote: commit an empty snapshot, return `AlreadyExists`; the blob is never downloaded |
| Anything else (OCI layers, the nydus bootstrap layer) | containerd downloads and unpacks it, exactly as with the overlay snapshotter |

| At container start, along the parent chain | Handling |
| --- | --- |
| No bootstrap and no nydus layer (OCI image) | Overlay over the layers' `fs` dirs, as containerd's overlay snapshotter |
| Bootstrap with `containerd.io/snapshot/nydus-fs-version: "7"` | Start or reuse the image's daemon; the FUSE mount is the lowest lower dir |
| Bootstrap with another version | Error until that format has a file system |
| A nydus layer but no labelled bootstrap | Error (see below) |

Each container resolves its own chain, so one Pod can run a nydus image and an
OCI image side by side.

These labels are honoured only on unpack keys: keys with the `extract-…` prefix
of `snapshots.UnpackKeyFormat` that also carry `containerd.io/snapshot.ref`, as
containerd's unpacker sets both. Container annotations cannot forge a committed
snapshot, and a key a client names like an unpack key keeps its uid/gid
mapping.

CRI adds `containerd.io/snapshot/cri.image-ref` (and the other `cri.*` labels)
via `disable_snapshot_annotations = false` on local pull (`version = 2` and
containerd 2.0), or via the transfer service on 2.1+
(`enable_remote_snapshot_annotations = "true"` and `transfer.v1.local`
`unpack_config`). The bootstrap snapshot keeps
the labels of its `Prepare`: the unpacker commits with the same label options and
`storage.CommitActive` stores them. A pull through containerd's local pull API
(for example a preheat agent) must wrap its image handler with
`snapshotters.AppendInfoHandlerWrapper(ref)`, as CRI does, or its images cannot
run. Labels passed with `snapshots.WithLabels(…)` do not do: the unpacker adds
the layer annotations after them, so the image's own annotations would win.

Paths that pass no labels (`Image.Unpack`, the CRI fallback unpack in
`WithNewSnapshot`, 2.x image volumes) would commit a nydus bootstrap without its
label. A container `Prepare` that finds an ancestor with the `nydus-blob` label
but no labelled bootstrap fails instead of falling back to overlay. A pull
without any labels never gets that far: its data layers are downloaded and
applied as tar layers, which fails on the first `nydus.blob.v1` layer, as
`ctr image pull` on 1.6 does.

## Flows

### Pull

containerd's unpacker calls `Prepare("extract-<n> <chainID>", parent,
labels)` for each layer, with `containerd.io/snapshot.ref = chainID`.

- **nydus-blob**: create the active snapshot, `Commit(chainID, key, labels)`,
  return `errdefs.ErrAlreadyExists`. containerd's metadata layer finds the
  committed snapshot by `Walk` with the `snapshot.ref` and parent filter. If the
  commit loses a race (`storage.CommitActive` returns `AlreadyExists`), remove the
  temporary active snapshot and return `AlreadyExists` too.
- **bootstrap**: a normal unpack. Its parents are empty blob snapshots, so its
  mount is a read-write bind of its own `fs`.
- **OCI layer**: a normal unpack, as in containerd's overlay snapshotter.

A second pull of content already present never reaches the snapshotter: the
unpacker skips any chain ID whose snapshot exists.

### Container start

`Prepare` and `View` without `snapshot.ref`, and every `Mounts` call, resolve
the image the same way. All three must ensure the daemon. `Mounts` is called
again at task start and after a daemon death or reboot, and 2.x image volumes
mount the result of `Prepare` directly
(`internal/cri/server/container_image_mount.go`).

1. Walk the parents to the snapshot labelled `nydus-bootstrap`. None, and no
   unlabelled nydus layer: return overlay mounts.
2. Pick the file system by `nydus-fs-version` and require `cri.image-ref`.
   Either missing: fail with an error naming the setting to change.
3. `FileSystem.Mount` (below), keyed by the bootstrap's `snapshot.ref`.
4. Return the mounts:
   - Active: `overlay` with `lowerdir=<above…>:<nydusd mnt>`, `upperdir`,
     `workdir`, plus `userxattr` and `index=off` detected through `overlayutils`
     as containerd does.
   - View whose only lower is the nydusd mount: a read-only `bind`
     (`ro,rbind`). overlayfs refuses a read-only mount with a single lower and no
     upper.

containerd holds its per-snapshotter metadata read lock across backend
`Prepare` and `View`, and a waiting GC writer blocks new readers. A whole
`Mount`, the wait for another start or teardown of the image included, is
bounded by twice `mount_timeout` and the request context; stopping a daemon
whose start failed runs on a deadline of its own, twice the 10 s stop timeout,
since the request may be done by then.

### Ensuring a daemon

`MountImage(image)` runs under a per-chainID lock (`internal/kmutex`, a copy of
containerd's `internal/kmutex`, which v2 does not export). No global GC lock
is needed because cache GC coordinates directly with running `nydus` processes
through kernel `flock` on `<blob>.gc.lock` and `.blob.meta` modification times.

1. Query the cgroup (`cgroup.Cgroup.State`). `StateActive` with a
   ready mount and healthy API: return the mountpoint. `StateActivating` or
   `StateDeactivating`: poll until settled, then re-check.
2. Clean up: detach (`MNT_DETACH`) a stale FUSE mount on `mnt/` and remove any
   stale API socket.
3. Create `<root_dir>/nydusd/<chainID>/{mnt,log}` and
   `<runtime_dir>/nydusd/<chainID>/`. Link `image/image.boot` into the
   daemon's directory, so a bootstrap removed from one containerd namespace
   cannot pull the file from under a daemon serving another. Seed the cache
   with each `image/<hex>.blob.meta` (`EEXIST` is success; `EXDEV` falls back
   to a streamed copy through a temporary file and `rename`, like
   `nydusify/internal/nydusfs/extract.go`) and refresh their `mtime` to `now`
   so cache GC skips them during the startup window before `nydusd` acquires
   its shared `.gc.lock` leases. Layer content is untrusted: paths resolve
   within the layer (`continuity/fs.RootPath`) and only regular files are
   linked.
4. Render `config.yaml` (`0600`) under `<runtime_dir>/nydusd/<chainID>/` (see
   [Configuration](#configuration)).
5. Bind the snapshotter-owned `sdnotify` Unix datagram socket at
   `<runtime_dir>/nydusd/<chainID>/notify` (`0600`) and launch the process via
   `cgroup.Cgroup.Start`, passing `NOTIFY_SOCKET` and `WATCHDOG_USEC`
   (`30000000`, so `nydusd` sends `WATCHDOG=1` every 15 s). Under `systemd`,
   `StartTransientUnit` uses `Type=exec` (retrying once on `UnitExists` after
   `ResetFailedUnit`). Under `cgroupfs`, the process is spawned directly into
   its cgroup via `CLONE_INTO_CGROUP`.
6. Wait for `READY=1` on the `sdnotify` socket (failing fast if the process
   exits before ready or if `mount_timeout` expires). Check once what ready
   stands for: `mnt/` is a FUSE mount in mountinfo, and `GET /healthy` on the
   API socket answers 200. Then ask the daemon what it is with
   `GET /api/v1/daemon`, as kubelet asks a CRI runtime for its version when it
   connects. The path carries the API version: a daemon answering `404` is of
   another API version, and its start fails with `FailedPrecondition`.
   Nothing compares version numbers, since daemons outlive snapshotter
   upgrades by design. mountinfo lists resolved paths, so the mountpoint's
   parent is resolved first, as containerd's `mount.Lookup` does; the
   mountpoint itself is never stat'ed, which fails or hangs on a dead FUSE
   server.
7. On timeout or failure: stop the daemon via `cgroup.Cgroup.Stop`, unmount
   `mnt/`, remove runtime files and `rootDir` (last), and return the error
   pointing at `<root_dir>/nydusd/<chainID>/log`. Daemons write structured
   logs to `<root_dir>/nydusd/<chainID>/log/nydus.log` (`--log-dir`,
   `--log-max-files 1`, `--console=false`); raw stderr goes to the systemd
   journal (`StandardError=journal`) under `systemd` and inherits the
   snapshotter's stderr under `cgroupfs`, so unbounded per-daemon stderr files
   are never created.

Two Pods on the same image share the daemon. The key is the bootstrap
**chain ID**, not the snapshot ID (which differs per containerd namespace) or a
random ID (which only a database can map back to an image). It is
content-addressed and stable across namespaces, tags and restarts, and every
path and cgroup name is derived from it, so reconcile needs no separate
database. Concurrent starts serialize on the per-chainID lock.

### Remove and teardown

containerd calls backend `Remove` from its garbage collector while holding the
per-snapshotter metadata write lock, and any error other than
`FailedPrecondition` aborts the whole GC pass. So `Remove` only updates the
metastore and never returns a teardown error; `Cleanup` removes orphaned
snapshot directories and wakes the teardown worker.

The worker (on every `Cleanup`, coalesced into one pass while a pass runs, at
start and every minute; each pass bounded by that minute) walks `metadata.db`
once (`listImages`) to collect both the image reference of every committed
Nydus bootstrap (cached in memory for Prometheus metric labels) and the chain
IDs used by any active or view snapshot across all namespaces. It merges the
daemons listed by `cgroup.Cgroup.List` with any persisted directories under
`<root_dir>/nydusd/` so daemons gone after a reboot or crash are still
reconciled. For every unused daemon, it re-checks usage under the per-chainID
lock (as containerd's GC marks before it sweeps), then calls
`cgroup.Cgroup.Stop`, `Driver.Unmount`, and removes `runtimeDir`,
`socketPath`, and `rootDir` (with `rootDir` last so an interrupted teardown is
picked up on the next pass). Eight daemons are handled at a time, as kubelet
kills the containers of a pod together; one that fails to stop is logged and
retried on the next pass without holding up the others. Mount and teardown
hold the same lock, so no interleaving stops a daemon in use.

Backend `Remove` runs on the next metadata GC, so a daemon can outlive its last
container by one GC interval.

### Snapshotter start and stop

1. Open `metadata.db` with a timeout and initialize the configured
   `cgroup.Cgroup` (`systemd` or `cgroupfs`).
2. Configure parent and running daemon cgroup limits, clean up any stale
   preheat processes/runtime dirs and expired (> 24 h) failed preheat log dirs,
   and re-bind `sdnotify` sockets for running daemons that outlived a restart
   (giving each a fresh watchdog grace period).
3. In the background, start the reconciliation worker (which runs an immediate
   pass) and the blob cache GC worker.
4. Listen on `grpc.addr`, a socket the snapshotter binds itself, as
   stargz-snapshotter does: dial the path first and remove it only when nothing
   answers, then listen. Message size limits match containerd's proxy client.
5. Serve the snapshots API, the `NydusSnapshotter` preheat API, and on the same
   socket the
   [gRPC health checking protocol](https://github.com/grpc/grpc/blob/master/doc/health-checking.md)
   with grpc-go's `health` server, as containerd (`plugins/services/healthcheck`)
   and BuildKit do. A `Check` that answers shows the process alive, which never
   depends on the API server; its status is `SERVING` once the secret informer,
   when enabled, is synced, and `NOT_SERVING` before that and while the
   snapshotter stops. Probe it with
   `grpc_health_probe -addr unix:///run/nydus-snapshotter/nydus-snapshotter.sock`,
   which the installer image ships at `/bin/grpc_health_probe` for the Pod's
   exec probes; they reach the socket under `/host`.
   `READY=1` goes to systemd (when started under systemd) once gRPC serves, so
   containerd ordered after the unit starts against a ready snapshotter.
6. Every reconcile pass logs and counts, once, a daemon that exited while it
   still had users (`nydus_snapshotter_daemon_unexpected_exit_total`), wiping
   its tmpfs `runtimeDir` (which removes credentials and marks the exit as
   reported) while keeping its `rootDir` and logs until containers are removed;
   the next `Mounts` starts a fresh daemon. A daemon gone with a reboot, whose
   tmpfs `runtimeDir` is already gone, is not counted as a crash. The pass also
   sets `nydus_snapshotter_running_daemons`.
7. Every reconcile pass checks the latest `WATCHDOG=1` timestamp on each active
   daemon's `sdnotify` socket. A daemon silent past `nydusd.watchdog_timeout` is
   stopped via `cgroup.Cgroup.Stop`, counted immediately as an unexpected exit,
   and excluded from health probing in that pass. The keep-alive runs on its own
   thread in `nydus` and never depends on a FUSE request or the registry, so a
   slow backend cannot trip it.
8. Every reconcile pass probes the remaining active daemons in use, eight at a
   time: the mount is in mountinfo and `GET /healthy` answers. A daemon that
   does not answer is logged on every pass, and
   `nydus_snapshotter_unresponsive_daemons` holds how many do not answer, as
   Prometheus reports `up` per scrape and leaves deduplication to alerting.
   Such a daemon may still serve its containers, so it is never stopped.

On SIGTERM: `STOPPING=1`, then `GracefulStop` with a deadline, then `Stop`;
in-flight handlers finish before `metadata.db` and `cgroup.Cgroup` close.
Notify listeners are closed without unlinking their paths, and running daemons
and mounts are left untouched.

### Credentials

Sources, in order:

1. **kube_secret** (optional): an informer over `kubernetes.io/dockerconfigjson`
   secrets in all namespaces, narrowed by a configured label selector (field
   selector `type=`, a transform keeps only the `managedFields` entries that own the data and drops annotations). The
   snapshotter authenticates with a kubeconfig whose `tokenFile` the installer
   keeps in sync with its projected service account token; client-go re-reads
   rotated tokens. Matching follows kubelet keyring semantics: the longest
   host-and-path prefix wins. Among equal keys, the secret updated most recently
   (its newest `managedFields` time, which survives a restart) wins (ties: `namespace/name` order); the ones it shadows are logged at debug level.
2. **docker config** (always on): the first file that reads and parses in
   kubelet's search order
   (`/var/lib/kubelet/config.json`, `/root/.docker/config.json`, then
   `/.docker/config.json`), or the configured path. Only `auths` is read; `credsStore` and `credHelpers` log a
   warning, because their helper binaries are not on the snapshotter's path.
   `docker.io` maps to the `https://index.docker.io/v1/` key.

Behaviour:

- At daemon start the credential is written into `config.yaml`. Only
  `username:password` is supported; `identitytoken` and `registrytoken` entries
  are skipped (the snapshotter passes credentials on as `auth` and over the
  `basic` route only, and the `auth` docker stores beside a token is a
  placeholder), and only a lookup with no usable candidate is
  an error. An empty entry, as `docker login`
  with a credential store writes, means anonymous access, as containerd's
  `ParseAuth` reads it.
- While an image is pulled, the snapshotter fetches its registry token in the
  background and caches it until 20 s before it expires. Daemons of the same
  repository start with it as `registry_token`; without one a daemon fetches its
  own. The fetch does not use `nydusd.config.backend.config.http.proxy`.
- Until the informer has synced, `Prepare`, `View` and `Mounts` that need a new
  daemon return `errdefs.ErrUnavailable` (fail fast). After the first sync the
  cache survives API-server outages.
- The snapshotter retries a missing or invalid kubeconfig every few seconds
  instead of failing to start: the installer keeps it on tmpfs, so after a
  reboot it appears only once the installer Pod runs again, and that Pod needs
  the snapshotter serving. Meanwhile the health status is `NOT_SERVING` and
  nydus images return `ErrUnavailable`; OCI images are unaffected.
- Once the secrets are synced, and then on every secret change, every running
  daemon listed by `cgroup.Cgroup.List` goes onto a rate-limited workqueue
  keyed by daemon ID, as in sample-controller; the secrets listed at start are
  reported in one pass, not one per secret. Under the per-daemon `daemonLocker`
  (so a starting daemon finishes before its credential is synced), a worker
  reads the daemon's rendered `<runtime_dir>/nydusd/<chainID>/config.yaml` to
  extract its actual backend host and repository, resolves the latest
  credential from the keychain, and calls `PUT /api/v1/backend/auth/basic`
  only when its SHA-256 digest differs from the last one synced.
  `404` means the daemon lacks the route or has no registry backend; `400` or
  a credential that is not UTF-8 `username:password` means it is refused: each
  is logged and counted once, and that credential is not sent
  to the daemon again, since a retry fails the same way. Other failures retry
  with backoff, and the retry is sent whatever was pushed before, because the
  daemon may or may not have taken the credential. A stopped daemon is skipped
  and forgotten so its next start receives the latest credential.
- A secret delete keeps the daemon's last credential.
- The docker config is not watched: a daemon started later reads a changed
  file, a running one gets it with the next secret change or snapshotter
  restart, and never without kube_secret.

Credentials never go into unit properties (`ExecStart`, `Environment`), because
any user can read those through `systemctl show`, and never onto persistent
disk.

### Daemon auth API

Implemented in `nydus` (`nydus/src/api_server.rs`) on the `--apiserver` socket:

```http
PUT /api/v1/backend/auth/basic HTTP/1.1
Content-Type: application/json

{"username": "<username>", "password": "<password>"}
```

The route is named after its HTTP authentication scheme, and the body names
its fields as the Docker Engine API and a Kubernetes secret do. Calling it
keeps any `registry_token` the daemon was given; the snapshotter takes the
user name and the password apart from the base64 `auth` it renders into the
daemon config.

| Answer | When |
| --- | --- |
| `204 No Content` | The registry backend's basic credential is replaced and the bearer tokens fetched with the old one are dropped; the same credential changes nothing |
| `400 Bad Request` | The body is not that JSON object or `username` holds a colon |
| `404 Not Found` | The daemon has no registry backend |
| `405 Method Not Allowed` | The method is not `PUT`; the answer carries `Allow: PUT` (RFC 9110 §15.5.6) |
| `408 Request Timeout` | The body did not arrive within the API's request timeout |
| `500 Internal Server Error` | The backend failed to replace the credential for another reason |

Errors carry `{"message": "…"}`. The route is an idempotent full replacement of
a sub-resource, so it uses `PUT` (RFC 9110 §9.3.4); the credential is never
echoed back.

### Prefetch

The rendered `prefetch.scope` comes from, highest first:

1. Label `containerd.io/snapshot/nydus-prefetch` (`none|ondemand|all|auto`) on
   the bootstrap snapshot. A layer annotation of the image sets it on every pull
   path, CRI included, and it only takes effect on the first pull of the
   content.
2. `nydusd.config.prefetch.scope` in the snapshotter config (default `auto`).

The other `prefetch` keys come from `nydusd.config.prefetch`. An invalid label
value fails `Prepare`.

### Preheat

A preheat downloads every blob of an image to the node before a container
uses it. The client calls the `NydusSnapshotter` gRPC service on the
snapshotter's socket, where containerd calls the snapshots service; the proto
lives in [dragonflyoss/api](https://github.com/dragonflyoss/api)
(`pkg/apis/nydussnapshotter/v1`), with Go, Rust and Python bindings.

| RPC | What it does |
| --- | --- |
| `PreheatImage` | Resolves an image containerd has pulled and starts its preheat. A pending or running preheat of the same image keeps going and no second one is started; once `max_concurrent_images` are active, further requests return `ResourceExhausted`. |
| `StatPreheatImage` | Resolves the image and returns the state of its preheat and of every blob of the image. |

Both name the image and return no ID, as `PreheatImage` and `StatImage` of
Dragonfly's scheduler do. There is no call to cancel or delete: a preheat
runs to its result, and the cache is left to its GC.

```text
client ─ PreheatImage(image, namespace, basic_auth | bearer_token)
   │
   ▼
snapshotter ── containerd: reference ─▶ image ─▶ diff IDs ─▶ chain IDs
   │           snapshots:  chain IDs ─▶ committed bootstrap layer
   │           limit:      at most max_concurrent_images active at once (else ResourceExhausted)
   ▼
cgroup ─────── nydusd-preheat-<chainID>, under cgroup.parent
   │           nydus preheat --bootstrap … --config … --state-file … --log-dir …
   ▼
registry or Dragonfly ─▶ the shared blob cache
```

- **Image.** The request names a reference and a containerd namespace
  (`k8s.io` when empty). The snapshotter asks containerd for the image's
  layers, as `Image.IsUnpacked` does, and takes the bootstrap layer it
  unpacked among them, so any spelling containerd knows the image by works.
  A preheat is kept by the chain ID of that layer: one image has one
  preheat, whatever its references, and `StatPreheatImage` finds it by any of them.
- **Credential.** The request must carry one: a username and a password, or a
  bearer token. It is used by this preheat only. It is rendered into the
  process's `config.yaml` on tmpfs and removed when the process exits; it
  never reaches the keychain, a daemon, a unit property, a log or an API
  answer. A pending or running preheat ignores the credential of a second
  request.
- **Process.** One `nydus preheat` process per image, a transient unit with
  the cgroup limits of one daemon. It shares the cache directory with the
  daemons: a blob one of them is fetching is not fetched twice, and a running
  daemon of the image reads what the preheat downloads. It downloads
  `nydusd.config.prefetch.concurrent_blob_count` blobs at once, each bounded
  by `request_timeout`.
- **States.** `PENDING`, `RUNNING`, then `SUCCEEDED` or `FAILED`. The first
  blob that fails ends the preheat; `description` names the blob and the
  error. A new `PreheatImage` fetches only what is missing. A result shows
  once the process is gone and its config removed.
- **Progress.** `blobs` lists every blob of the image: its `digest`, as the
  registry and the image manifest name it, its `content_length` and
  `finished_content_length` in uncompressed bytes, and `is_finished`. An
  OCI descriptor carries a digest and a size the same way, and Dragonfly's
  `StatImage` lists its layers with `is_finished`; like it, the answer has
  no totals, which a client adds up. The list comes from the `state.json`
  the process rewrites, refer to [Preheat](nydus.md#preheat).
- **Restart & logs.** Preheat state is kept in memory only. On success its
  log directory (`<root_dir>/preheat/<chainID>/log`) is removed immediately; on
  failure the logs are kept for operators until the next preheat of the image
  replaces them. When the snapshotter starts, it stops any preheat
  processes a previous run left behind, removes their tmpfs runtime directories,
  and prunes failed preheat log directories older than 24 hours. A client can
  call `PreheatImage` again to fetch only the blobs not yet in the cache.
- **Cache GC.** No rule is added: a running `nydus preheat` holds shared
  `.gc.lock` leases on the image's blobs and updates their `mtime`, so GC
  protects them automatically and ages them from their download like any other.

Errors: `InvalidArgument` (no credential or a bad reference),
`NotFound` (containerd has no such image, or the image has no preheat: it
was never preheated or its result expired),
`FailedPrecondition` (not a nydus image this snapshotter unpacked),
`ResourceExhausted` (`max_concurrent_images` preheats are already active) and
`Unavailable` (containerd cannot be reached).

### Cache GC

The scheme follows Dragonfly's dfdaemon GC (`dragonfly-client/src/gc`) and
Nix's per-path `flock` store GC. The unit is one blob: `<hex>.blob.data`,
`.blob.meta`, `.group.map`, `.prefetch.lock`, and `.gc.lock`.

- A ticker (`gc.interval`) runs three selection passes over `<cache_dir>`:
  - **Orphan**: blobs not referenced by any committed bootstrap snapshot.
  - **TTL**: blobs whose latest cache file `mtime` is older than `blob_ttl`.
  - **Disk usage**: when usage reaches `disk_high_threshold_percent`, evict
    the least recently used blobs (ordered by `mtime`) until usage would drop to
    `disk_low_threshold_percent`. With `disk_threshold` set, usage is the
    cache's own bytes against it, a logical quota as dragonfly-client's
    `content_linux.rs` computes. Without it, usage is `statfs` of the cache
    filesystem, so container upper dirs filling the disk can evict every unused
    blob each round; set `disk_threshold` to bound the cache by its own size.
- **In-use protection (`flock`) and recency (`mtime`)**:
  - `nydus fuse` and `nydus preheat` eagerly acquire a blocking shared
    `flock(LOCK_SH)` on `<hex>.gc.lock` for every cached non-raw blob on
    startup and update its `mtime` (`futimens`) on acquire and exit. The kernel
    releases the lock automatically on process exit or `SIGKILL`.
  - Before starting a daemon or preheat, the snapshotter links and touches
    (`<hex>.blob.meta`) to `now`, covering the short window before `nydus`
    acquires `LOCK_SH`.
  - During scan, GC probes `<hex>.gc.lock` without creating missing lock files
    and skips any blob whose lock is held or whose `mtime` is younger than
    10 minutes (`minEvictAge`).
  - Before unlinking a candidate blob, GC acquires a non-blocking exclusive
    `flock(LOCK_EX | LOCK_NB)` on `<hex>.gc.lock` (creating it if absent and
    verifying `(dev, ino)`), re-checks `<hex>.blob.meta` `mtime` against
    `minEvictAge`, and unlinks all cache files with `<hex>.gc.lock` last.
  - Blobs whose files are all hard links held elsewhere free 0 bytes and are
    skipped by the disk-usage pass. Blobs of committed but idle images may be
    evicted; a daemon refetches data and `.blob.meta` on demand.
- Every round also sweeps stale `.blob-meta-*.tmp` and `.group-map-*.tmp` files
  older than `minEvictAge`. A bootstrap layer whose image dir cannot be read is
  skipped, never failing the round.

## Daemon process

Under `cgroup.manager: systemd`, each daemon runs as a transient unit:

```
Unit                      nydusd-<chainID>.service   (79 chars; no escaping needed)
Slice                     <cgroup.parent>            # default: system-nydusd.slice
Type                      exec                       # readiness via snapshotter sdnotify socket
Restart                   no
CollectMode               inactive-or-failed
KillSignal                SIGTERM                    # nydus unmounts on SIGTERM
TimeoutStopUSec           10s                        # then SIGKILL
Before                    containerd.service kubelet.service
OOMScoreAdjust            -999
LimitNOFILE               1048576
MemoryHigh                <cgroup.daemon.memory_high>
CPUQuotaPerSecUSec        <cgroup.daemon.cpus>
StandardOutput            null
StandardError             journal
Environment               NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/<chainID>/notify
                          WATCHDOG_USEC=<nydusd.watchdog_timeout in usec>
ExecStart                 /opt/nydus-snapshotter/versions/<ver>/nydus fuse
                            --bootstrap     /var/lib/nydus-snapshotter/nydusd/<chainID>/image.boot
                            --config        /run/nydus-snapshotter/nydusd/<chainID>/config.yaml
                            --mountpoint    /var/lib/nydus-snapshotter/nydusd/<chainID>/mnt
                            --apiserver     unix:///run/nydus-snapshotter/nydusd/<chainID>.sock
                            --log-level     <nydusd.log.level>
                            --log-dir       /var/lib/nydus-snapshotter/nydusd/<chainID>/log
                            --log-max-files 1
                            --console=false
                            --fsname        nydus-<chainID[:12]>
```

Under `cgroup.manager: cgroupfs`, `cgroupfsManager` spawns the exact same
command, environment, `OOMScoreAdjust`, `LimitNOFILE`, stderr append file, and
`memory.high` / `cpu.max` limits directly into `/sys/fs/cgroup/<parent>/nydusd-<chainID>`
via Linux `CLONE_INTO_CGROUP` (requiring cgroup v2 and kernel >= 5.7). A stop
sends SIGTERM and, 10 s later, SIGKILL, as `TimeoutStopUSec` does under systemd.

D-Bus (`systemd` mode): connect with `dbus.NewWithContext`, which falls back to
`/run/systemd/private` as root, and reconnect on `dbus.ErrClosed` as runc's
systemd cgroup driver does. `CPUQuota` is not a D-Bus property;
`CPUQuotaPerSecUSec` is (1 CPU = 1 000 000), rounded to 10 ms like runc.

`ExecStart` is set without systemd's ignore-failure flag, the `-` prefix: a
daemon that exits with an error or is killed fails its unit. The bool of
go-systemd's `PropExecStart` is that flag, despite its name `uncleanIsFailure`,
so it is passed as `false`.

## Configuration

`/etc/nydus-snapshotter/config.yaml`, decoded with `gopkg.in/yaml.v3` as the Dragonfly
components and the nydus daemon config are: strict (`KnownFields`) at start,
while a reload that fails logs a warning and keeps the running config. Keys are
snake_case, as in nydus-config. Durations use `time.Duration` (`10s`);
sizes use `alecthomas/units` (`1GiB`). `Validate()` runs after defaults are
applied. The `cgroup` and `nydusd.config` sections are reloaded by polling the
file, as Dragonfly does (`cmd/dependency`), which survives ConfigMap symlink
swaps. A change of `nydusd.config` applies to newly started daemons, except
its `runtime_dir` and `storage.dir`; those and every other change log a
warning and need a restart.

The file below states the built-in defaults, which a missing key falls back
to, as containerd's `config default` prints its own; a test keeps the shipped
`config.yaml` equal to them. That includes the cgroup limits: a
daemon without a CPU quota sizes its thread pools by the CPUs of the node, so
running unlimited takes an explicit `0`. The file itself must exist and load:
every command ends with the error on a missing or invalid `config.yaml`, at
the default path too.

```yaml
# Persistent data: snapshots, the blob cache and daemon directories.
root_dir: /var/lib/nydus-snapshotter
# Transient data on tmpfs: daemon API sockets and rendered configs, which
# carry credentials.
runtime_dir: /run/nydus-snapshotter
# How often the snapshotter and the installer poll the config file for changes.
watch_interval: 10s

grpc:
  # Unix socket containerd connects to, which also answers gRPC health checks.
  addr: /run/nydus-snapshotter/nydus-snapshotter.sock

log:
  # One of trace, debug, info, warn or error.
  level: info

metrics:
  # Address of /metrics, empty to disable.
  addr: 127.0.0.1:4010

containerd:
  # Socket of containerd. A preheat asks it for the layers of an image, and the
  # installer whether it loaded the snapshotter.
  addr: /run/containerd/containerd.sock

registry:
  # containerd certs.d directory of <host>/hosts.toml.
  config_path: /etc/nydus-snapshotter/certs.d

keychain:
  docker_config:
    # Docker config.json with registry credentials, empty for kubelet's search order.
    path: ''
  kube_secret:
    # Read credentials from kubernetes.io/dockerconfigjson secrets.
    enable: false
    kubeconfig: /run/nydus-snapshotter/kubernetes/kubeconfig
    label_selector: ''

cgroup:
  # Cgroup manager for daemons and preheats: systemd or cgroupfs.
  manager: systemd
  # Parent cgroup holding the total budget below: a systemd slice name
  # (e.g. system-nydusd.slice) with systemd, or an absolute cgroup v2 path
  # (e.g. /nydusd) with cgroupfs.
  parent: system-nydusd.slice
  # Total of every daemon.
  memory_max: 8GiB
  memory_high: 6GiB
  cpus: 4
  daemon:
    memory_high: 1GiB
    cpus: 1

gc:
  interval: 15m
  policy:
    # An unused blob's cache is evicted this long after a daemon last used it.
    blob_ttl: 720h
    # Capacity the disk thresholds apply to, 0 for the whole filesystem.
    disk_threshold: '0'
    disk_high_threshold_percent: 80
    disk_low_threshold_percent: 60

# A preheat downloads every blob of an image containerd has pulled, started
# over the gRPC socket by PreheatImage.
preheat:
  # Maximum images preheated at once; further requests return ResourceExhausted. Each one downloads
  # nydusd.config.prefetch.concurrent_blob_count blobs at once.
  max_concurrent_images: 1

# Read only by the installer, nydus-snapshotter install, once when it starts;
# the snapshotter ignores it.
installer:
  # Where the Pod mounts its service account token and CA.
  service_account_path: /var/run/secrets/kubernetes.io/serviceaccount
  # How often the token is copied to the host and the node label is checked.
  sync_interval: 1m
  registries:
    # Install the certs.d of the ConfigMap to registry.config_path on the
    # host. Without it the host keeps its own.
    enable: false
  node_label:
    # Label the node NODE_NAME names d7y.io/nydus-snapshotter=true while the
    # snapshotter serves and containerd has loaded it.
    enable: false

nydusd:
  # How a daemon mounts an image: fuse (the default), fileio or fanotify. The
  # last two mount an in-kernel EROFS and need a supporting kernel (fileio:
  # Linux 6.12 with CONFIG_EROFS_FS_BACKED_BY_FILE, fanotify: Linux 6.15).
  driver: fuse
  # EROFS mount options the fileio and fanotify drivers pass to the kernel:
  # a comma-separated list of inode_share, domain_id=<id>, directio and
  # nodirectio. inode_share needs domain_id and shares page cache between
  # the images mounted into one domain, so it belongs to the administrator
  # alone; nothing takes it from an image. Other options are rejected when
  # the snapshotter loads its configuration.
  # erofs_mount_options: inode_share,domain_id=example
  binary: /opt/nydus-snapshotter/bin/current/nydus
  log:
    # Log level of a daemon, one of trace, debug, info, warn or error. A daemon
    # writes rolling logs under <root_dir>/nydusd/<chainID>/log/.
    level: info
  mount_timeout: 10s
  # Snapshotter stops a daemon that sent no WATCHDOG=1 keep-alive for this long.
  watchdog_timeout: 3m
  # Config of each daemon, named and laid out as nydus-config. The backend type
  # is always registry; addr, repository and auth come from the image, and
  # http.tls from certs.d.
  config:
    # Runtime directory the daemons share: Dragonfly seed peers and FUSE hot
    # upgrade state.
    runtime_dir: /run/nydus
    backend:
      config:
        # Requests to the origin registry.
        http:
          # A whole request, its body included.
          request_timeout: 1m
          # The longest wait for the connection, the response and each part of
          # its body.
          request_read_timeout: 5s
          max_retries: 3
          proxy:
            # HTTP forward proxy of every registry request, with its scheme,
            # empty to connect to the origin. Not used with dragonfly.
            addr: ''
        # Requests through Dragonfly seed peers, set when scheduler_endpoint is
        # not empty.
        dragonfly:
          scheduler_endpoint: ''
          request_timeout: 1m
          request_read_timeout: 5s
          max_retries: 1
        # The client an on-demand read falls back to when Dragonfly or the
        # proxy cannot serve it.
        fallback:
          request_timeout: 1m
          request_read_timeout: 5s
          max_retries: 0
          # Origin requests per second, at least 1.
          rate_limit: 1
    storage:
      # Blob cache directory the daemons share, empty for <root_dir>/cache.
      dir: ''
      # Skip the crc32c check of decoded chunk groups.
      skip_verify_checksums: false
      # Compressed bytes one on-demand read covers, 0 for the missed chunk
      # group alone.
      fetch_size: 2097152
    prefetch:
      # Blobs prefetched at once.
      concurrent_blob_count: 4
      # Concurrent backend read requests per blob during prefetch.
      concurrent_request_count: 4
      # Prefetching one whole blob.
      request_timeout: 1h
      # A failed prefetch read is sent once more after this long to twice it.
      retry_interval: 6h
      # Prefetch delay after the mount, 0s for no delay.
      delay: 10s
      # One of none, ondemand, all or auto.
      scope: auto
```

The `installer` section holds every setting of `nydus-snapshotter install`,
which has no flag of its own: what is the same on every node belongs in the
config file the nodes share, and only what differs per node, the node name,
comes from the environment, as kubelet splits `KubeletConfiguration` from its
flags. The installer reads the section once, when it starts, so a change
takes a rollout of the DaemonSet. The snapshotter ignores it, also on a
reload.

`registry.config_path` is a containerd certs.d directory, read with
containerd's lookup and its
[hosts.toml](https://github.com/containerd/containerd/blob/main/docs/hosts.md)
format, so it can share the files containerd uses. A daemon reads from one
registry, the `server`: `[host]` mirrors are ignored, a `server` of
`https://docker.io` means `registry-1.docker.io`, and a `_default/hosts.toml`
that names a `server` is skipped as a whole, because its TLS settings describe
that server and not the registry the daemon reaches. A host directory without
`hosts.toml` sets nothing for the daemon: containerd then trusts the
Docker-style `*.crt` files in it, but the daemon does not, so name them in `ca`
of a `hosts.toml`.

### Daemon config

A daemon's config is a [nydus-config](nydus.md#storage-config) file the
snapshotter writes when it starts the daemon:
`/run/nydus-snapshotter/nydusd/<chainID>/config.yaml` (tmpfs). There is
no template file. What all daemons share is set in `nydusd.config` of
`config.yaml` with nydus-config's own key names and layout, beside the
settings the snapshotter runs a daemon with, as a containerd runtime entry
holds `runtime_type`, `runtime_path` and the runtime's own `options`; the rest
is filled per image:

```text
config.yaml      nydusd.config ─────────────────────┐
image reference  backend.config.{addr,repository} ──┤
keyring          backend.config.auth ───────────────┼─▶ <chainID>/config.yaml
certs.d          backend.config.http.tls ───────────┤
prefetch label   prefetch.scope ────────────────────┘
```

| Field | Source |
| --- | --- |
| `backend.config.addr` | Image reference host (`docker.io` → `https://registry-1.docker.io`); `server` from `hosts.toml`, parsed as containerd does (no scheme means `https`, a `/v2` API root is stripped because nydus appends it); `override_path` is rejected |
| `backend.config.repository` | Image reference path (`library/` for docker.io official images) |
| `backend.config.auth` | Keyring |
| `backend.config.http.tls` | `hosts.toml`: `skip_verify`, `ca_certs` list of CA file paths; `client` certificates are rejected (unsupported by nydus); `[host]` mirrors are ignored |
| `backend.config.http` | `nydusd.config.backend.config.http`, key for key; `proxy` when its `addr` is set |
| `backend.config.dragonfly` | `nydusd.config.backend.config.dragonfly`, key for key, when `scheduler_endpoint` is set (requires a `nydus` built with the `dragonfly` feature, as release builds are) |
| `backend.config.fallback` | `nydusd.config.backend.config.fallback`, key for key |
| `backend.type` | Always `registry` |
| `runtime_dir` | `nydusd.config.runtime_dir` |
| `storage` | `nydusd.config.storage`, key for key; `dir` is `<root_dir>/cache` when empty |
| `prefetch` | `nydusd.config.prefetch`, key for key; for `scope` see [Prefetch](#prefetch) |

## Paths

Every directory carries the program's name, `nydus-snapshotter`, under `/etc`,
`/run`, `/var/lib` and `/opt`, as containerd, stargz-snapshotter
and soci-snapshotter name theirs and as systemd's `ConfigurationDirectory=`,
`RuntimeDirectory=` and `StateDirectory=` lay a service out.
No path carries a format version: versions live in the data, the stores'
`v1` buckets. None of them is a path of the v2
snapshotter (`/etc/nydus`, `/run/containerd-nydus`, `/var/lib/containerd-nydus`).

```text
/etc/nydus-snapshotter/
├── config.yaml                                    snapshotter config
└── certs.d/<host>/hosts.toml                      registry TLS and scheme (default registry.config_path)

/opt/nydus-snapshotter/
└── versions/<version>/nydus                       daemon binaries, linked from nydusd.binary

/run/nydus-snapshotter/                            runtime_dir (tmpfs)
├── nydus-snapshotter.sock                         gRPC socket (Snapshots, NydusSnapshotter, Health)
├── restart-required                               restart marker written by installer
├── kubernetes/{kubeconfig,token,ca.crt}           API access for kube_secret
├── nydusd/
│   ├── <chainID>.sock                             daemon API socket
│   └── <chainID>/
│       ├── config.yaml                            rendered daemon config (0600, holds credential)
│       └── notify                                 sdnotify Unix datagram socket (READY=1, WATCHDOG=1)
└── preheat/
    └── <chainID>/{config.yaml,state.json}         rendered preheat config (0600) and progress, removed on exit

/var/lib/nydus-snapshotter/                        root_dir (persistent)
├── metadata.db                                    snapshot metastore (bbolt)
├── snapshots/<id>/
│   ├── work/                                      overlayfs work dir
│   └── fs/                                        overlayfs upper dir; for a bootstrap layer:
│       └── image/                                 BootstrapLayer.snapshotImageDir
│           ├── image.boot                         EROFS bootstrap ─▶ linked to nydusd/<chainID>/image.boot
│           └── <blob>.blob.meta                   blob meta       ─▶ linked to cache/<blob>.blob.meta
├── nydusd/<chainID>/                              presence records the daemon; removed last on stop
│   ├── image.boot                                 linked bootstrap
│   ├── mnt/                                       FUSE mountpoint
│   └── log/nydus.log                              size-rotated daemon log (10 MiB, 1 backup)
├── preheat/<chainID>/
│   └── log/nydus.log                              preheat log (removed on success, kept on failure until the next preheat)
└── cache/                                         shared blob cache (default nydusd.config.storage.dir)
    ├── <blob>.blob.meta                           seeded from bootstrap layer or fetched on demand
    ├── <blob>.blob.data                           blob data fetched on demand or by preheat
    ├── <blob>.group.map                           chunk group map
    ├── <blob>.prefetch.lock                       prefetch lock
    └── <blob>.gc.lock                             shared flock held by running nydus processes
```

| Path | Contents | Writer → reader |
| --- | --- | --- |
| `/usr/local/bin/nydus-snapshotter` | Snapshotter binary | Installer → systemd |
| `/etc/systemd/system/nydus-snapshotter-v3.service` | Snapshotter unit | Installer → systemd |
| `/etc/nydus-snapshotter/config.yaml` | Snapshotter config | Installer (from ConfigMap) → snapshotter |
| `<registry.config_path>/<host>/hosts.toml`, by default under `/etc/nydus-snapshotter/certs.d` | Registry TLS and scheme | Installer → snapshotter |
| `/run/nydus-snapshotter/kubernetes/{kubeconfig,token,ca.crt}` | API access for kube_secret | Installer → snapshotter |
| `/run/nydus-snapshotter/nydus-snapshotter.sock` | gRPC socket | snapshotter → containerd |
| `/run/nydus-snapshotter/nydusd/<chainID>.sock` | Daemon API | nydusd → snapshotter |
| `/run/nydus-snapshotter/nydusd/<chainID>/config.yaml` | Rendered daemon config (0600, holds credential) | snapshotter → nydusd |
| `/run/nydus-snapshotter/nydusd/<chainID>/notify` | sdnotify Unix datagram socket (`READY=1`, `WATCHDOG=1`) | nydusd → snapshotter |
| `/run/nydus-snapshotter/preheat/<chainID>/config.yaml` | Rendered preheat config (0600, holds credential), removed on exit | snapshotter → nydus preheat |
| `/run/nydus-snapshotter/preheat/<chainID>/state.json` | Preheat progress and result, removed on exit | nydus preheat → snapshotter |
| `/var/lib/nydus-snapshotter/metadata.db` | Snapshot metastore (bbolt) | snapshotter |
| `/var/lib/nydus-snapshotter/snapshots/<id>/{fs,work}` | Overlay upper and work dirs; bootstrap `fs/image/` | snapshotter, containerd |
| `/var/lib/nydus-snapshotter/nydusd/<chainID>/{image.boot,mnt/,log/}` | Linked bootstrap, FUSE mountpoint, daemon logs | snapshotter, nydusd |
| `/var/lib/nydus-snapshotter/preheat/<chainID>/log/` | Preheat logs (removed on success, kept on failure until the next preheat) | nydus preheat → operator |
| `/var/lib/nydus-snapshotter/cache/` | Shared blob cache and `.gc.lock` leases | nydusd, nydus preheat, snapshotter GC |
| `/opt/nydus-snapshotter/versions/<version>/nydus`, linked from `nydusd.binary` | Daemon binaries; keeps current, previous, and any in-use (`ETXTBSY`) versions | Installer → snapshotter |
| `/run/nydus-snapshotter/restart-required` | Marks the service due a restart, until it restarts | Installer |

`<chainID>` is the hex digest of the bootstrap layer's chain ID, and `<id>` is
the snapshot ID in `metadata.db`.

The cache sits under the same mount as the snapshots, so linking `.blob.meta`
and `image.boot` does not hit `EXDEV`.

### State without a separate database

There is no `nydusd.db`; every piece of runtime state comes directly from its
authoritative source:

| State | Source of truth |
| --- | --- |
| Snapshot metadata & image refs | `metadata.db` (`WalkInfo`) |
| Process running / stopped state | `cgroup.Cgroup` (`systemd` D-Bus or `cgroup.procs`) |
| Persisted daemon record (for cleanup after crash/reboot) | Existence of `<root_dir>/nydusd/<chainID>/` (removed last on stop) |
| Unexpected-exit idempotency & reboot detection | Existence of `<runtime_dir>/nydusd/<chainID>/` on tmpfs |
| Daemon backend host & repo for credential sync | `<runtime_dir>/nydusd/<chainID>/config.yaml` |
| Blob in-use protection against cache GC | Kernel `flock(LOCK_SH)` on `<cache_dir>/<blob>.gc.lock` |
| Blob LRU / TTL recency | File `mtime` (updated by `nydus` on lock acquire/exit and by snapshotter on meta link) |

## Deployment

- **Host unit**, installed by the DaemonSet (or baked into the node image):
  - `nydus-snapshotter-v3.service` (`Before=containerd.service`,
    `OOMScoreAdjust=-999`, default `KillMode=control-group`). The service
    binds its gRPC socket itself, as stargz-snapshotter and
    containerd do. Its name carries the major version so it runs beside a
    v2 snapshotter, whose deploy script (`misc/snapshotter/snapshotter.sh`)
    installs, stops and removes `nydus-snapshotter.service` by name: a v3
    unit of that name would replace a running v2 and be removed with it.
    containerd names a shim generation the same way
    (`containerd-shim-runc-v2`), and a Go module path ends in its major
    version.
- **Helm chart `nydus-snapshotter`** in
  [dragonflyoss/helm-charts](https://github.com/dragonflyoss/helm-charts/tree/main/charts/nydus-snapshotter),
  the only Kubernetes deployment. Its DaemonSet runs with
  `system-node-critical`, `hostNetwork` with `dnsPolicy: Default`,
  `privileged`, `tolerations: [{operator: Exists}]`, with the host root at
  `/host` and `/run/dbus` and `/run/systemd` mounted at their own paths. It
  needs no host PID namespace: D-Bus authorizes root by uid.
  - Runs `nydus-snapshotter install` with no argument. The installer reads
    the config it installs at the path the snapshotter defaults to,
    `/etc/nydus-snapshotter/config.yaml` (`--config` names another), where
    the DaemonSet mounts the ConfigMap, as the charts of
    node-feature-discovery and Dragonfly's dfinit mount a ConfigMap at their
    binary's default config path. The image carries the default config there.
    With `installer.registries.enable` it also installs the `certs.d`
    the same mount puts beside the config; without it, the default, the host
    keeps its own. The paths of its Pod are fixed, as Istio's CNI installer
    fixes its own: the host root at `/host`, and every file of the image at
    the path it is installed to on the host (`/usr/local/bin`,
    `/etc/systemd/system`, `/etc/nydus-snapshotter`); only `nydus` goes from
    `/usr/local/bin` to its version directory. What the snapshotter finds by
    its config, the installer puts where the config says: `nydus` behind
    `nydusd.binary`, the kubeconfig at `keychain.kube_secret.kubeconfig`, and it
    checks the snapshotter at `grpc.addr`, and certs.d goes to
    `registry.config_path`.
    Its own settings are the `installer` section of that file. A file that
    cannot be loaded ends the installer with the error before it writes
    anything to the host, the service account token included.
  - The installer checks that the host's systemd answers before it writes
    anything to the host, as kubeadm runs its preflight checks first;
    validates `config.yaml` and every
    `hosts.toml` by the rules a daemon start applies,
    copies binaries, the unit and config from its image and
    ConfigMap to the host, then `EnableUnitFiles` over D-Bus. A file is
    compared by digest and copied as a stream to `<file>.tmp` beside it, synced
    and renamed, as the Calico and Cilium CNI installers do, so no binary is
    held in memory and a copy that died is overwritten by the next. Only a
    change the snapshotter reads at start restarts it: its binary, its unit
    file or a non-hot-reloaded config key; otherwise the service is started, which a running
    unit ignores, as a package's `postinst` does. A start or restart is given
    five minutes, over the 90s systemd allows a stop and a start each by
    default. A new `nydus` lands in its own version directory,
    `/opt/nydus-snapshotter/versions/<version>/`, and `nydusd.binary` is
    linked to it, as Teleport's updater links the binaries of a version into
    a path; a daemon start resolves the link. A restart that is due is recorded
    on tmpfs before any file is written, so a run that dies midway is
    finished by the next. Host
    paths resolve within `/host`, so an absolute symlink on the host is
    followed there (`continuity/fs.RootPath`).
  - Stays running to keep `/run/nydus-snapshotter/kubernetes/token` in sync with its
    service account token (mounted only with kube_secret or the node label enabled), and
    to copy ConfigMap changes to the host without a restart: the snapshotter
    reloads `cgroup` and `nydusd.config` itself and reads `certs.d` per daemon
    start. A change to other keys is left to the next installer Pod, whose
    install lays out what they point to and restarts the service.
  - With `installer.node_label.enable`, labels the node the environment
    variable `NODE_NAME` names, the Pod's `spec.nodeName`,
    `d7y.io/nydus-snapshotter=true` for Pods and RuntimeClasses to select, see
    [Node label](#node-label). A post-delete hook Job then runs
    `nydus-snapshotter uninstall`, which removes the label from every node,
    with a ServiceAccount of its own.
  - Has no `preStop` hook that removes the snapshotter from the host:
    deleting the Pod must never do that, and `nydus-snapshotter uninstall`
    does not either, it only removes what the installers left in the
    cluster. Removing the snapshotter from a host is an explicit operation.
  - A dedicated ServiceAccount; with kube_secret enabled, a ClusterRole with
    `list` and `watch` on `secrets` (no `get`); with the node label, `get`
    and `patch` on `nodes`, and `list` and `patch` on `nodes` for the
    ServiceAccount of the post-delete hook, which exists only while the hook
    runs.
  - A node whose containerd already uses `nydus` as its snapshotter needs the
    unit baked into its image: the installer Pod's own sandbox goes through the
    snapshotter.
- **`version = 2` config** (containerd 1.6+, or 2.x reading v2; `config-v2.toml`):

  ```toml
  [proxy_plugins.nydus]
    type = "snapshot"
    address = "/run/nydus-snapshotter/nydus-snapshotter.sock"
    [proxy_plugins.nydus.exports]
      root = "/var/lib/nydus-snapshotter"

  [plugins."io.containerd.grpc.v1.cri".containerd]
    snapshotter = "nydus"
    disable_snapshot_annotations = false
  ```

- **`version = 3` or `4` config** (containerd 2.x; `config-v3.toml`, `config-v4.toml`):

  ```toml
  [proxy_plugins.nydus]
    type = "snapshot"
    address = "/run/nydus-snapshotter/nydus-snapshotter.sock"
    [proxy_plugins.nydus.exports]
      root = "/var/lib/nydus-snapshotter"
      enable_remote_snapshot_annotations = "true"

  [plugins."io.containerd.cri.v1.images"]
    snapshotter = "nydus"

  [[plugins."io.containerd.transfer.v1.local".unpack_config]]
    platform = "linux"
    snapshotter = "nydus"
  ```

  On containerd 2.0, also set `disable_snapshot_annotations = false` under
  `io.containerd.cri.v1.images`. `exports.root` lets CRI `ImageFsInfo` and
  kubelet imagefs eviction find the snapshotter's filesystem (containerd 1.6.32+
  and all 2.x).
- **Tested containerd versions**: 1.6.39 (`v2`), 2.2.10 (`v3`), and 2.4.4 (`v4`)
  in `.github/workflows/e2e-snapshotter.yml`.

### Node label

A Pod that needs Nydus images must land on a node where they work. With
`installer.node_label.enable` the installer keeps the label
`d7y.io/nydus-snapshotter=true` on its node, the one the environment variable
`NODE_NAME` names, while both conditions below hold. A Pod or a RuntimeClass
selects it, as a RuntimeClass of kata-deploy selects
`katacontainers.io/kata-runtime`:

```text
snapshotter SERVING ──┐
                      ├─▶ both ─▶ d7y.io/nydus-snapshotter=true
containerd loaded it ─┘   else ─▶ label removed
installer stops ────────────────▶ label kept
helm uninstall ─────────────────▶ label removed by a hook
```

```yaml
nodeSelector:
  d7y.io/nydus-snapshotter: "true"
```

- **The snapshotter serves**: its gRPC health check answers `SERVING`
  through the host socket, so with kube_secret the secrets are listed. The
  socket is the `grpc.addr` of the config the installer loaded when it
  started, the one it installs.
- **containerd has loaded it**: the installer never edits containerd's config,
  so a node is only usable once its containerd was restarted with the proxy
  plugin. containerd reads its config only when it starts, and the file a
  node uses may come from `imports` or from a distribution's own path, so the
  installer does not read or watch a config file. It asks the running
  containerd (`containerd.addr`) for its loaded
  snapshotter plugins over the introspection API, as `ctr plugins ls`, nerdctl
  and BuildKit do, and looks for the proxy plugin whose exported `address` is
  the snapshotter's socket, compared as host paths, whatever its name.
  Whether CRI uses it by default
  or through a runtime handler is the node's choice and is not checked.
- **The node is reconciled**: both are checked after the install and on every
  `installer.sync_interval`. The installer then reads the node and patches it
  only when its label differs, so a label removed or changed by hand is put
  right within one interval.
- **A node that is right costs one cached read**: the read asks for resource
  version 0, which the API server answers from its watch cache without
  reaching etcd. At 5000 nodes that is about 83 reads a second, next to the
  500 Lease renewals a second their kubelets write, and API Priority and
  Fairness keeps the requests of a ServiceAccount apart from the kubelets'.
- **The label follows each check**: it is set on a check that passes and
  removed on one that fails, and the next sync puts it right again. A Pod
  scheduled by its `nodeSelector` keeps running when the label goes away,
  but the DaemonSet controller deletes the Pods of a DaemonSet that selects
  the label from a node that lost it, so a check that fails while the
  snapshotter or containerd restarts costs those Pods a restart. An
  installer that stops keeps the label: a rollout hands the node to the
  next installer Pod, which takes the label over.
- **`helm uninstall` removes it with a hook**: the installers keep the label
  when they stop, and helm deletes their ClusterRole before that anyway. The
  chart therefore runs `nydus-snapshotter uninstall` in a post-delete hook Job,
  as node-feature-discovery prunes its labels, which removes the label from
  every node that carries it:

  ```text
  installer stops ─▶ label kept, the next installer Pod takes it over
  helm uninstall ──▶ post-delete hook ─▶ nydus-snapshotter uninstall ─▶ label removed
  ```

  It lists the labeled nodes in pages and patches them at kubelet's default
  request rate, 50 a second, so 5000 nodes take under two minutes of the five
  helm gives a hook.
- **A label nobody keeps is removed by hand**: the `installer` section is
  read when the installer starts, so switching the label takes a rollout.
  With the label disabled the next installer Pod leaves the node alone, and
  no hook runs then; the same holds for a node the DaemonSet no longer
  covers, and for a DaemonSet deleted without helm. Remove the label with
  `kubectl label nodes --all d7y.io/nydus-snapshotter-`, or by running
  `nydus-snapshotter uninstall`.

## Known risks and limitations

- **The first pull decides the source repository.** Identical content in two
  repositories shares one chain ID. A later pull of the same content never reaches
  the snapshotter, and a container's `Prepare` carries no image reference, so the
  daemon reads from the repository of the first pull. If that repository later
  loses the image or its credentials, uncached reads fail. Recovery: remove the
  image from the node and pull again. v2 behaves the same.
- **A daemon crash is permanent for its containers.** There is no FUSE failover
  yet. A new container on the image gets a fresh daemon; existing ones must be
  recreated.
- **Plugin name.** containerd keys snapshot metadata by snapshotter name.
  Pointing an existing `nydus` plugin at this socket orphans v2 snapshots, so
  nodes are drained or reimaged, never reconfigured in place. v2 images fail on
  this snapshotter until the v2 file system lands.
- **User-namespace Pods** (`hostUsers: false` on 2.x): without the `remap-ids`
  capability, containerd chowns the whole rootfs, which reads and copies up the
  entire image.
- **Node patch.** With `installer.node_label.enable` the ServiceAccount can
  `get` and `patch` every node, as kata-deploy's and virt-handler's can: RBAC
  cannot narrow `nodes` to the Pod's own. Leave it disabled where that is not
  wanted. `helm uninstall --no-hooks` skips the hook that removes the label.
- **Cluster-wide secret read.** RBAC cannot narrow `secrets` by type or label, so
  a node holding the token can list every secret, and a tenant able to create a
  secret carrying the selected label can shadow another's credential. The role
  grants `list` and `watch` only and should be audited.
- **systemd 240+ (`systemd` mode) or Linux 5.7+ with cgroup v2 (`cgroupfs` mode).**
  Under `systemd`, transient units use `Type=exec` and `CollectMode`. Under
  `cgroupfs`, `cgroupfs.New` checks for kernel >= 5.7 (`CLONE_INTO_CGROUP`) and
  unified cgroup v2 at startup.
- **nydus of the same release.** The snapshotter waits for `READY=1` on its
  `sdnotify` socket and requires `--log-dir`, `--log-max-files`, `--console=false`,
  and `.gc.lock` support from `nydus`. The image and installer ship both
  binaries together.
- **Unix socket path length.** `<runtime_dir>/nydusd/<64-hex>/notify` is 101
  bytes with the default `runtime_dir` (`/run/nydus-snapshotter`), within
  Linux's 107-byte `sun_path` limit; keep custom `runtime_dir` paths short
  (<= 28 bytes).
- **A watchdog kill breaks the image's containers**, as any daemon exit does
  until FUSE crash recovery exists. The keep-alive only proves the process
  still schedules, so it fires on a stuck process, not on a slow registry.
  Changing `cgroup.manager`, `cgroup.parent`, or `nydusd.watchdog_timeout` is
  restart-only (`NeedsRestart` returns true); changing `cgroup.manager` or
  `cgroup.parent` also requires draining the node first because running daemons
  stay under the previous manager and parent.
- **One snapshotter per host.** Daemon unit names derive from chain IDs only, so
  two snapshotters with different slices on one host would share the unit of an
  image both run.
- **localhost registries on a port other than 443** are reached over plain
  HTTP, while containerd tries HTTPS first; a TLS registry there needs an
  explicit `hosts.toml` `server`.
- **Shared blob cache trusts blob metas.** Every daemon uses one cache, and a
  bootstrap layer seeds its own `<blob>.blob.meta` into it; an existing meta is
  kept. An image author can ship a crafted meta for another image's blob ID and
  serve matching data from a registry they control, which the victim's daemon
  then reads from the cache. Closing this needs the bootstrap to pin each blob
  meta's digest and nydus to check it on load, which is not planned. Admit
  images only from trusted registries.
- **Any namespace can shadow a registry credential.** kube_secret watches
  `dockerconfigjson` secrets of every namespace, the newest secret wins among
  equal keys and secrets rank above the node's docker config, and a change is
  pushed into running daemons. Anyone able to create a secret, with the
  selected label when one is set, can replace the credential daemons use for a
  registry. Grant secret creation accordingly, or keep kube_secret off.
- **Any image can claim a chain ID.** A remote layer's content is never checked
  against its diff ID, as with every remote snapshotter, so an image claiming
  another image's layer chain IDs as nydus layers makes that image fail on the
  node until the claiming image and its snapshots are removed.
- **Dragonfly peers see the registry credential.** With
  `nydusd.config.backend.config.dragonfly` set, requests carry the
  `Authorization` header through the seed peers; use a trusted, TLS-protected
  Dragonfly cluster.
- **A preheat needs a credential.** `PreheatImage` rejects a request without
  one, so an image of a registry that takes no credential cannot be
  preheated. A preheat cannot be cancelled over the API and waits without
  a bound for a blob a daemon is prefetching; stopping its unit,
  `nydusd-preheat-<chainID>.service`, ends it as failed.
- **Changing `root_dir` or `runtime_dir`** while daemons run loses track of
  them, as changing containerd's own root does; change them on a drained node.
- **Toolchain support windows.** The module builds with Go 1.25 against
  containerd v2.2 and client-go v0.34 to match the repository; Go 1.25 left
  upstream support in 2026-08 and containerd 2.2 on 2026-11-06.

## Code layout

```
nydus-snapshotter/                  module github.com/dragonflyoss/nydus/nydus-snapshotter, go 1.25
├── cmd/nydus-snapshotter/
│   ├── main.go                     cmd.Execute()
│   └── cmd/{root.go,install.go,uninstall.go}  serve; install (DaemonSet entrypoint); uninstall (post-delete hook)
├── internal/
│   ├── atomicfile/                 atomic write-sync-rename helper
│   ├── cgroup/                     Cgroup interface (cgroup.go)
│   │   ├── cgroupfs/               direct cgroup v2 Cgroup (CLONE_INTO_CGROUP)
│   │   └── systemd/                transient systemd unit Cgroup (systemd.go)
│   ├── config/                     config.go (Config, New, Parse, Load, Reload, Watch, Validate), nydus.go (NydusConfig, NewNydusConfig, LoadNydusConfig, Save), constant.go; testdata/
│   ├── snapshot/                   snapshots.Snapshotter on core/snapshots/storage: snapshot.go, mount.go, label.go, blob.go, image.go, reconcile.go
│   ├── fs/                         FileSystem (fs.go), daemon.go, daemon_id.go, limit.go, credential_syncer.go, preheat.go, bootstrap.go, metrics_gatherer.go, driver/
│   ├── preheat/                    NydusSnapshotter gRPC server (preheat.go), image resolver over containerd (resolver.go)
│   ├── sdnotify/                   per-daemon Unix datagram socket for READY=1 and WATCHDOG=1
│   ├── systemd/                    systemd D-Bus client (systemd.go, unit.go, dbus.go)
│   ├── nydusd/                     nydus daemon API client
│   ├── keychain/                   Keychain (keychain.go), keyring, kube_secret and docker config providers
│   ├── registry/                   image reference, host.go (hosts.toml), token_cache.go
│   ├── gc/                         blob cache GC (.gc.lock flock + mtime)
│   ├── installer/                  host install: installer.go, file.go, kubeconfig.go, version.go, label.go
│   ├── uninstaller/                the post-delete hook: removes the node label from every node
│   ├── server/                     wiring, gRPC serving, workers
│   ├── version/                    -ldflags build information
│   ├── metrics/                    Prometheus collectors, /metrics server
│   ├── kmutex/                     keyed mutex, from containerd internal/kmutex
│   └── kube/                       API server client of a Pod and node label patches, for installer and uninstaller
├── deploy/                         systemd unit, default config, containerd snippets
├── Dockerfile                      installer image: nydus-snapshotter and nydus
├── .golangci.yml
└── README.md
```

Placement follows [Organizing a Go module](https://go.dev/doc/modules/layout):
`cmd/` and `internal/` only; nothing is meant to be imported. The
`cmd/<bin>/cmd/root.go` split, `Config` defaults and validation, testify table
tests and mockgen mocks follow Dragonfly; the commands are written as
dragonflyoss/perf-tests writes its own (`cmd/dfbench/cmd`): a package-level
command per file, its flags registered in `init` and its work in a `run`
function. golangci-lint v2 runs Dragonfly's linters plus containerd's. Logging
(`containerd/log`) and errors (`containerd/errdefs`, `%w`) follow containerd.
Behaviour lives in methods: a package-level function is a constructor
(`New`, `newX`, `ParseX`, `xFromY`), and a string with rules of its own gets a
small named type to hang them on (`registryKey.matches`, `cacheFile.blobID`,
`dbusError.is`). Shared internal packages live directly under `internal/` by
responsibility (`internal/kmutex`, `internal/kube`).
It is released with the repository's `v*` tags: the release tarball carries a
static `nydus-snapshotter` next to `nydus` and `nydusify`, the version is
injected with `-ldflags` like `nydusify`, and
`ghcr.io/dragonflyoss/nydus-snapshotter` is a multi-arch image holding the
`nydus` binary of the same tag, built natively per architecture and carrying a
build provenance attestation.

Metrics use the `nydus_snapshotter_` prefix, `_duration_milliseconds` histograms
and `_total` counters (matching `nydus` daemon metrics and Dragonfly), with no
per-image labels:

| Metric | Type | Labels |
| --- | --- | --- |
| `nydus_snapshotter_version` | gauge | `git_version`, `git_commit`, `platform`, `build_time` |
| `nydus_snapshotter_snapshot_operation_duration_milliseconds` | histogram | `operation`: `stat`, `update`, `usage`, `mounts`, `prepare`, `view`, `commit`, `remove`, `walk`, `cleanup` |
| `nydus_snapshotter_snapshot_operation_total` | counter | `operation`: `stat`, `update`, `usage`, `mounts`, `prepare`, `view`, `commit`, `remove`, `walk`, `cleanup` |
| `nydus_snapshotter_snapshot_operation_failure_total` | counter | `operation`: `stat`, `update`, `usage`, `mounts`, `prepare`, `view`, `commit`, `remove`, `walk`, `cleanup` |
| `nydus_snapshotter_bootstrap_pull_duration_milliseconds` | histogram | |
| `nydus_snapshotter_bootstrap_pull_total` | counter | |
| `nydus_snapshotter_bootstrap_pull_failure_total` | counter | |
| `nydus_snapshotter_fetch_token_duration_milliseconds` | histogram | |
| `nydus_snapshotter_fetch_token_total` | counter | |
| `nydus_snapshotter_fetch_token_failure_total` | counter | |
| `nydus_snapshotter_daemon_start_duration_milliseconds` | histogram | |
| `nydus_snapshotter_daemon_start_total` | counter | |
| `nydus_snapshotter_daemon_start_failure_total` | counter | |
| `nydus_snapshotter_daemon_unexpected_exit_total` | counter | |
| `nydus_snapshotter_running_daemons` | gauge | |
| `nydus_snapshotter_unresponsive_daemons` | gauge | |
| `nydus_snapshotter_daemon_credential_sync_total` | counter | |
| `nydus_snapshotter_daemon_credential_sync_failure_total` | counter | |
| `nydus_snapshotter_preheat_request_duration_milliseconds` | histogram | `operation`: `preheat_image`, `stat_preheat_image` |
| `nydus_snapshotter_preheat_request_total` | counter | `operation`: `preheat_image`, `stat_preheat_image` |
| `nydus_snapshotter_preheat_request_failure_total` | counter | `operation`: `preheat_image`, `stat_preheat_image` |
| `nydus_snapshotter_preheat_duration_milliseconds` | histogram | |
| `nydus_snapshotter_preheat_total` | counter | |
| `nydus_snapshotter_preheat_failure_total` | counter | |
| `nydus_snapshotter_running_preheats` | gauge | |
| `nydus_snapshotter_cache_bytes` | gauge | |
| `nydus_snapshotter_cache_gc_duration_milliseconds` | histogram | |
| `nydus_snapshotter_cache_gc_total` | counter | |
| `nydus_snapshotter_cache_gc_failure_total` | counter | |
| `nydus_snapshotter_cache_evicted_bytes_total` | counter | `reason`: `orphan`, `ttl`, `disk_usage` |

Every operation or start attempted counts in its `_total` counter, so failures
are a share of it, and duration histograms observe successes alone. `Prepare`
returning `ErrAlreadyExists` for a remote Nydus data layer is part of
containerd's skip protocol and counts as a success; bootstrap pull duration
measures the wall-clock span between `Prepare` and `Commit` of an unpack
bootstrap key (covering containerd's download and extraction), and removing
that active snapshot before `Commit` counts as a pull failure. Fetch token
metrics cover the request to the token server alone, like the daemon's
`nydus_backend_fetch_token_*`; a cached token or a registry without a bearer
challenge counts no fetch.

`/metrics` also serves node-aggregated daemon metrics (`nydus_backend_*`,
`nydus_cache_*`, `nydus_storage_*`, `nydus_fs_*`, refer to
[Metrics](nydus.md#metrics)) without `chain_id` or `image` labels, keeping
cardinality constant regardless of how many images run on the node. Counters
and histograms are delta-tracked per active daemon and accumulated
monotonically so daemon exits, restarts, or single-scrape timeouts never cause
counter resets in `rate()` or `histogram_quantile()`; gauges such as
`nydus_cache_bytes` are summed live across responding daemons (matching
`sum(nydus_cache_bytes) by (status)`).

`/metrics/daemons` serves the unaggregated per-daemon metrics labelled with
`chain_id` and `image`, without repeating snapshotter or Go runtime metrics
(following kubelet's `/metrics/<domain>` split). Both endpoints share a
`singleflight`-coalesced parallel scrape of active daemon Unix sockets (8 at a
time, 2s per daemon, 8s total). A daemon that does not answer is left out, and
a family two nydus versions define differently keeps the first definition read,
so one daemon never costs the scrape.

## Testing

- **Unit**: table-driven tests with testify, one `x_test.go` beside each
  `x.go`; systemd and the daemon API faked behind interfaces. Statement
  coverage is 94% from unit tests alone; what is left is failures that need
  a fault no test can make (a `fsync` or `close` that fails, systemd gone
  mid-call). Failure
  branches are reached with real faults, not mocks of the standard library:
  a file in place of a directory, a symlink loop under the host root, a
  directory under a file's name, a tmpfs that is full or has no free inode,
  a mount point that cannot be removed, a closed D-Bus connection and a
  canceled context. As root, tests also drive the host's systemd over D-Bus
  (units, slices, the version check, a connection outliving its dial context)
  and mount FUSE without a server and tmpfs.
- **Conformance**: containerd's `core/snapshots/testsuite` for overlay behaviour.
- **Targeted**: concurrent `Mount`s of one chain ID start one unit; a teardown
  pass racing a starting `Mount` keeps the daemon; a daemon that never gets ready
  and a `Mount` waiting on another start are bounded; a stale mount is detached
  before start and a symlinked root still matches mountinfo; references count
  across namespaces; teardown forgets daemons gone with a reboot and counts an
  exit once; cache GC skips running daemons, recent files and busy rounds, keeps
  to `disk_threshold` and caps eviction by cache bytes; `EXDEV` falls back to a
  streamed copy; layer paths stay in the layer; socket path length; unlabelled
  nydus layers and nydus labels on non-`extract-` keys, a commit included, are
  ignored or rejected; credentials stay out of unit properties and are pushed
  only on change; installer restarts follow what changed.
- **e2e**: `tests/e2e/snapshotter/` on the existing Go e2e framework, against
  containerd 1.6 and 2.x through the client unpacker: nydus and OCI images side
  by side, a shared daemon, a killed daemon, a snapshotter restart, a foreign
  slice, a private registry, the prefetch label, an unlabelled pull, many
  daemons started at once, daemon metrics served by the snapshotter, the
  gRPC health check, and a changed `cgroup.daemon.memory_high` reaching a
  running daemon without a restart, a `hosts.toml` that sends a registry
  host to another server, and a container in a user namespace that owns its
  root file system. Four cases go beyond the client: a pod pulled and run over CRI with the shipped
  containerd snippet, as containerd's own integration tests drive it; one
  daemon shared by two containerd namespaces, kept
  when the first removes its image; and a registry credential rotated through
  a Kubernetes secret, read with an account that may only list and watch
  secrets and pushed into the running daemon; and the installer on a Kind
  node image booted as a systemd host, where it installs and starts the
  shipped unit, changes nothing on a rerun, survives a reboot, switches the
  nydus version and restarts the service on an upgrade, and keeps the
  kubeconfig and the service account token in sync. A preheat runs against a
  private registry the snapshotter has no credential for: a wrong password
  fails without echoing it, the right one downloads every blob, and the
  container then starts and reads its files with no request to the registry. A failed case dumps the snapshotter log, daemon log files, and under systemd the slice's journal. Do not assert an immediate daemon stop after container
  removal, because backend `Remove` waits for containerd GC.

## References

- containerd: `core/snapshots/{snapshotter.go,storage}`, `contrib/snapshotservice`,
  `plugins/snapshots/overlay`, `core/metadata/snapshot.go` (remote snapshot
  adoption, GC lock), `core/unpack/unpacker.go`,
  `docs/snapshotters/remote-snapshotter.md`, `RELEASES.md`.
- stargz-snapshotter: `snapshot/snapshot.go` (FileSystem port, async removal),
  `cmd/containerd-stargz-grpc/main.go`, systemd unit.
- soci-snapshotter: systemd unit, CRI config handling.
- accelerated-container-image (overlaybd): host unit, restore on start.
- containerd/cgroups/v3 (`cgroup2` unified hierarchy management) and runc /
  opencontainers cgroups (`cgroups/systemd`, `CLONE_INTO_CGROUP`).
- Nix (`src/libstore/gc.cc`): per-path `flock(LOCK_SH/LOCK_EX)` GC leases.
- CRI-O / podman (`pkg/cgroups`, `sdnotify`): per-process `NOTIFY_SOCKET`
  readiness and watchdog monitoring.
- kubernetes: sample-controller (informer and workqueue), kubelet
  `credentialprovider` keyring and config search order.
- Node label: kata-deploy (`katacontainers.io/kata-runtime` set after the
  install and selected by its RuntimeClasses, `nodes: get, patch`), KubeVirt
  `pkg/virt-handler/heartbeat` (the node's own agent patches
  `kubevirt.io/schedulable`), node-feature-discovery
  (a post-delete hook Job runs `nfd-master -prune`, with a ServiceAccount
  and a ClusterRole that are hooks too); nerdctl `pkg/infoutil`, `ctr plugins`
  and BuildKit's containerd worker (asking the running containerd for its
  plugins through the introspection API); client-go `tools/pager`; kubelet's
  `kubeAPIQPS` and `kubeAPIBurst` defaults; the DaemonSet controller, which
  deletes its Pods from a node that no longer matches the `nodeSelector`.
- Installer config: kubelet `cmd/kubelet/app/options` (`KubeletFlags` keeps
  only what nodes cannot share, the rest is `KubeletConfiguration`, which
  holds `containerRuntimeEndpoint`), Cilium (agent and operator read one
  ConfigMap through `--config-dir`), node-feature-discovery, kube-proxy and
  Dragonfly's dfinit (a ConfigMap mounted at the binary's `--config` path),
  node-problem-detector (`NODE_NAME` from the Downward API).
- Preheat: CRI `PullImage` and dfdaemon (one node-level socket, the
  request names the image); Dragonfly's Scheduler `PreheatImage` and
  `StatImage` (the two calls, both by image and without an ID, the first
  answering `Empty` once the preheat is started); containerd `client/image.go`
  `IsUnpacked` (reference to chain ID) and `images.Dispatch` (the first
  failure cancels the rest); kubelet `serializeImagePulls` and containerd
  `max_concurrent_downloads` (the limit and its name); client-go
  `BearerToken`, Prometheus `BasicAuth` and Envoy `CallCredentials` (the
  credential `oneof`); containerd's `Descriptor` and content `Info`
  (`digest`, `size`) and Dragonfly's `Layer` (`is_finished`) for the blob
  list; runc `state.json` under `/run` and the Kubernetes
  termination message (exit code plus a file); AIP-216 (state names) and
  AIP-151 (records expire); Kubernetes mount-utils (`systemd-run --scope`
  for work that outlives the daemon).
- gRPC health checking protocol (`grpc.health.v1`) with grpc-go's `health`
  server, as containerd `plugins/services/healthcheck` and BuildKit
  `cmd/buildkitd` register it.
- go-containerregistry `pkg/authn/kubernetes` (keyring from secrets).
- Dragonfly: Go layout and config reload (`cmd/dependency`), dfdaemon GC
  (`dragonfly-client/src/gc`).
- Calico `cni-plugin/pkg/install` and Cilium `plugins/cilium-cni/install-plugin.sh`:
  a DaemonSet installing a host binary (compare, copy beside, rename) and its
  kubeconfig; debhelper `postinst-systemd-restart` (start or restart a unit).
- containerd/nydus-snapshotter: DaemonSet installer (`misc/snapshotter`) and
  fixed issues #288, #631, #673, #688, #771, #791, #796.
