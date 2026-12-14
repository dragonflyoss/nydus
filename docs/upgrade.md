# FUSE hot upgrade

FUSE supports hot upgrade without replacing the kernel mount. The control plane
launches and monitors daemons; Nydus selects the startup path and coordinates
ownership.

## Usage

| Launch | HTTP API | Hot upgrade |
| --- | --- | --- |
| Without `--apiserver` | No | No |
| With `--apiserver` | Metrics, trace, control | Yes |

```sh
# Mount with hot-upgrade control enabled.
nydus fuse --bootstrap boot.img --blob-dir blobs/ --mountpoint /mnt/img \
  --apiserver unix:///run/nydus/image.sock
```

Start a successor with the same mountpoint, image, effective UID, and API path.
No `--upgrade` or `--takeover` flag is needed.

The supplied mountpoint path must not contain `..` components. Symlink targets
may contain `..`. Symlink aliases are resolved to an absolute path before deriving
ownership and session identity, so different symlinks to the same mountpoint share
the startup and lifetime locks. Fresh mounts require an existing directory. The
control plane must keep the resolved mountpoint and its parent directories stable
during startup. The API socket must use an absolute path outside the resolved
mountpoint, with no `..` or symlink components. A missing socket file or parent
directory is allowed.

### Automatic startup

Nydus acquires the startup lock and inspects mount state before probing a
configured API for direct handoff. If direct handoff is unavailable, it rechecks
mount state and acquires lifetime ownership before considering a fresh mount:

| State | Action |
| --- | --- |
| A matching live predecessor completes handoff | Adopt its session |
| Mount absent, lifetime lock free | Mount fresh |
| Live owner without a usable control endpoint, abandoned mount, identity mismatch, or non-FUSE mount | Reject startup |

Explicit protocol rejection and authentication failures are errors, not evidence
that a predecessor is absent. Missing control endpoints and timeouts do not
permit bypassing a held ownership lock.

Mount inspection reads `/proc/self/mountinfo` rather than accessing the mounted
path, which may block when the previous daemon has crashed.
Mountpoint resolution still requires traversable parent directories and may block
if an ancestor filesystem is unresponsive.

### Mount-scoped ownership state

Every launch uses the same coordination paths under the config's
`runtime_dir` (`/run/nydus` by default, or without `--config`), whether or not
an API is configured, so the old and the new daemon must share it:

```text
<runtime_dir>/fuse/<effective_uid>/<mount_hash>.lock
<runtime_dir>/fuse/<effective_uid>/<mount_hash>.owner
mount_hash = lowercase hex SHA256(resolved absolute mountpoint UTF-8 bytes)
```

Missing parent directories are created at startup. The UID directory and state
files are created with modes `0700` and `0600`, respectively, subject to umask.
An existing UID directory must belong to the effective UID, must not be a symlink,
and must have no group or other access. The owner record must be a regular file.

| File | Purpose |
| --- | --- |
| `.lock` | Serializes discovery through API publication; concurrent starters may fail and retry |
| `.owner` | Holds the lifetime `flock` and records `version`, `mountpoint`, `image_digest`, and `mount_dev` |

The image digest is computed only when `--apiserver` is configured; otherwise the
owner record stores `image_digest: null`. Both locks remain in use without an API.
Live handoff requires a present, matching image digest in both identities and the
owner record; transfer metadata always carries a SHA-256 digest.

Workers and teardown retain the owner guard independently of API availability.
Handoff releases it only after workers are parked and read/unmount rights are
released. Acquiring the lock alone does not authorize adoption: live handoff and
a record matching the mount and image are also required.

Owner-lock acquisition waits up to five seconds, except after the point of no return
in a handoff, where it waits until acquired or cancelled. Never unlink or recreate either file
to bypass a live owner. Handoff reads and validates the existing record before
HANDOFF_BEGIN, without the lifetime lock and without rewriting it; this is safe
because the startup lock excludes fresh startup, the only writer. A missing or
mismatched record fails startup while the predecessor keeps serving.

## Hot upgrade

```text
successor                         predecessor
    |------ HTTP Upgrade / INFO ------>|
    |------ HANDOFF_BEGIN ------------>|
    |                           pause at request boundaries
    |<----- metadata + connection FD --|
    | adopt with workers parked        |
    |------ READY -------------------->|
    |                           release; remove API socket
    |<----- COMMITTED -----------------|
    | acquire owner lock               | exit
    | resume; publish API              |
```

Dispatched requests finish before parking; new requests queue on the existing
connection. Open file handles and directory cookies remain usable.

Local adoption failure before READY half-closes the control connection's write
side and waits for ABORT, allowing the predecessor to resume without waiting for
successor exit. If ABORT cannot be delivered and successor exit cannot be
confirmed, the predecessor releases the session rather than risk concurrent readers.

| Interrupted handoff | Successor action |
| --- | --- |
| Connection, HTTP upgrade, or INFO interrupted | Recheck lifetime ownership and mount state; reject an existing mount without handoff |
| HANDOFF_BEGIN attempted, no complete transfer | Stand down |
| Complete transfer received | Prepare the successor using that transfer |
| READY write incomplete, predecessor exit confirmed | Continue the prepared handoff after acquiring ownership |
| READY sent, ABORT received | Stand down without unmounting |
| READY sent, COMMITTED received | Acquire the owner lock, then activate the adopted session |
| READY sent, verdict missing or ambiguous | Stay parked, terminate the predecessor through pidfd, and confirm exit before activation |

A complete transfer is sent only after the predecessor parks its workers at
request boundaries. The successor may finish that already-prepared handoff after
confirmed predecessor exit. Direct handoff requires pidfd process control.

Discovery has a five-second budget. Handoff preparation, transfer, and READY have
a separate 30-second budget; verdict and exit waits are five seconds each.
An ambiguous verdict and the owner wait after it have no overall deadline, but
can be cancelled. A timeout never
grants read or unmount rights, and released ownership cannot be reclaimed.

### Config changes

| Key | Before | Now |
| --- | --- | --- |
| `prefetch.concurrent_blob_count` | Default `10`; caps the blobs prefetched at once and the requests of a priority blob | Default `4`; caps the blobs prefetched at once only |
| `prefetch.concurrent_request_count` | None | Default `4`; caps the concurrent backend requests of each blob |

Prefetch now sends up to `concurrent_blob_count` × `concurrent_request_count`
backend requests at once. A config that keeps `concurrent_blob_count: 10` sends
40, not 10: set it to `4` or remove it.

## Session transfer

```text
SessionTransferMetadata {
    version = 1      // JSON format version, also used by the .owner record
    mountpoint
    image_digest     // SHA-256 hex
    fuse_session_state {
        proto_major, proto_minor
        negotiated_init_flags, kernel_init_flags
    }
}
fd[0] = live read-write FUSE connection
```

Before adoption, both transfer metadata and the ownership record are checked for
`"version": 1`. This is distinct from the daemon software version in INFO and the
kernel FUSE protocol version; no version negotiation is performed.
Each transfer carries exactly one connection descriptor. Nydus
validates the mountpoint, image digest, negotiated INIT state and FUSE connection
before adoption.

## Optional unified API endpoint

With `--apiserver`, FUSE publishes one `0600` Unix socket for `/healthy`, `/metrics`, `/trace`,
`/api/v1/daemon`, `/api/v1/backend/auth/basic`, and control. No API listener is created without the
option. Control starts with:

```http
GET /fuse/handoff HTTP/1.1
Host: localhost
Connection: Upgrade
Upgrade: nydus-fuse-control/1

HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: nydus-fuse-control/1
```

After `101`, the connection carries framed JSON and descriptors. HTTP read-ahead
is preserved. Both peers authenticate the same effective UID through `SO_PEERCRED`;
declared PIDs must match the authenticated PID. INFO is required on the same
connection before HANDOFF_BEGIN:

```text
request:  {"type":"info"}
response: {"type":"info","info":{"pid":1234,"version":"...",
          "mountpoint":"...","image_digest":"..."},"session_id":null}
```

Control frames have a four-byte little-endian length and a 1-byte to 4-MiB JSON
payload. The FUSE connection descriptor travels in one `SCM_RIGHTS` record with
byte tag `F`; rejected descriptors are closed. TCP, HTTP/2, and proxies are
unsupported.

One control conversation is admitted at a time; another waits up to five seconds
before receiving HTTP `503`. Metrics and trace remain concurrent. Publication
only replaces an existing socket after a refused connection; a timeout is not
proof that a socket is stale.

The predecessor removes its socket before COMMITTED, and later teardown does
not unlink the successor's socket. No listener descriptor is transferred, so
HTTP clients must tolerate a brief reconnect.

## Readiness and shutdown

Workers are active before a configured API is published. Publication failure is
handled according to the startup path:

| Path | API publication failure |
| --- | --- |
| Fresh | Stop workers and unmount |
| Hot upgrade | Warn and continue serving without API or further direct upgrades |

The control plane must observe readiness and health.
INFO verifies daemon identity and control
responsiveness, not filesystem I/O health. Readiness is reported through
[service notification](#service-notification) when the service manager provides
a notification socket, with or without an API. Without that socket and without
an API there is no explicit readiness signal. Process existence alone is
insufficient.

The first termination signal requests cancellation at a safe startup boundary
or normal teardown while serving. A bounded protocol operation may finish before
cancellation is observed. A second signal forces immediate exit, including during
startup. Cancellation never authorizes ownership or worker activation.

### Service notification

When the service manager or supervisor sets `NOTIFY_SOCKET` (for example
`nydus-snapshotter` or a systemd `Type=notify` unit), `nydus fuse` reports its
state with the
[sd_notify(3)](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html)
datagram protocol. The socket is an absolute path or an `@`-prefixed abstract
name. Without `NOTIFY_SOCKET` nothing is sent and no thread is started. A
notification that cannot be sent is logged at `warn` and never fails the daemon.
A keep-alive thread that cannot be started fails the start, before the mount
exists: the service manager enforces the watchdog either way.

| State | Sent |
| --- | --- |
| `READY=1` | Once, when this process serves the mount: workers are active and API publication was attempted |
| `WATCHDOG=1` | Before the mount starts, then at half of `WATCHDOG_USEC` until teardown finishes; only when `WATCHDOG_USEC` is set and `WATCHDOG_PID` is unset or names this process, as in sd_watchdog_enabled(3) |
| `STOPPING=1` | Once, when teardown begins: after a termination signal, after the session was released in a handoff, or after the FUSE connection ended |

On the fresh path a failed API publication fails startup, so `READY=1` implies
a published API socket. After a hot upgrade `READY=1` is sent even when
publication failed, because the successor already serves the mount. A startup
that fails or is cancelled exits without sending `READY=1` or `STOPPING=1`.

Predecessor and successor are separate processes, each reporting to the socket
it was started with. The successor sends `READY=1` after it acquired the owner
lock and resumed the workers. The predecessor keeps sending `WATCHDOG=1` while
its workers are parked for the handoff, sends `STOPPING=1` after it released
the session, and exits without unmounting.

The keep-alive comes from a dedicated thread that touches neither FUSE
requests, the cache, nor the backend. It proves that the process exists and
that its threads are scheduled; a stopped or frozen process misses it. It does
not prove that requests make progress: a worker blocked in a read or an
unreachable registry does not stop it. A missed keep-alive makes the service
manager kill the daemon, which abandons the mount, so slow I/O is kept out of
it on purpose. Filesystem I/O health has to be observed separately.

### Cleanup

Changing API paths does not bypass lifetime ownership.

Normal shutdown unmounts only the recorded device while the daemon owns it.
A daemon that released its session never unmounts. After a crash, confirm the
old readers have exited and clean up the abandoned mount before starting fresh.
Preserve the lock-file inodes.

Socket and coordination paths must remain under the control plane's management.

## Frontend integration

The handoff and ownership logic lives in the frontend-independent
`continuity` module; `fuse::upgrade` adds FUSE identity, mount inspection,
resource validation and worker control. The adapter contracts and the design
rules are documented in `nydus/src/continuity/mod.rs`.

## Verification

Real-FUSE E2E covers upgrade, rollback, lifetime-owner exclusion and
operation without an API. Run it in a root/FUSE-capable environment:

```sh
make e2e-continuity
```

To exercise hot upgrade from a different predecessor binary that implements the
same control protocol:

```sh
NYDUS_E2E_FUSE_PREDECESSOR=/absolute/path/to/nydus-before make e2e-continuity
```
