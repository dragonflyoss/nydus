# Hot upgrade and observability

`nydus fuse` can hand off a live FUSE mount to a new binary without unmounting or interrupting open file handles. The same Unix socket exposes health, Prometheus metrics, and access tracing.

## Enable the API socket

Pass `--apiserver` when starting `nydus fuse`:

```bash
nydus fuse \
  --bootstrap ./image.boot \
  --blob-dir ./blobs \
  --mountpoint /mnt/nydus \
  --apiserver unix:///run/nydus/image.sock
```

Rules for the socket path:
- Must be an absolute path outside `--mountpoint`.
- Must not contain `..` or symlink components.
- Without `--apiserver`, no HTTP listener is created and hot upgrade is disabled.

## Perform a live FUSE upgrade

No `--upgrade` or `--takeover` flag is needed.

1. Start the new `nydus` binary with the exact same `--mountpoint`, image (`--bootstrap` / `--blob`), effective UID, `--apiserver`, and `runtime_dir` (default `/run/nydus`):

   ```bash
   /path/to/new/nydus fuse \
     --bootstrap ./image.boot \
     --blob-dir ./blobs \
     --mountpoint /mnt/nydus \
     --apiserver unix:///run/nydus/image.sock
   ```

2. The successor connects to the existing socket, verifies image digest and UID, parks the predecessor at request boundaries, adopts the live FUSE file descriptor, and takes over the socket. The predecessor exits without unmounting.

3. Check that the new process owns the mount and responds to `/healthy`:

   ```bash
   curl --unix-socket /run/nydus/image.sock http://localhost/healthy
   ```

If adoption fails before commit, the predecessor resumes serving automatically.

## Query metrics and traces

All endpoints are served over the `--apiserver` Unix socket (`0600`):

```bash
# Liveness check
curl --unix-socket /run/nydus/image.sock http://localhost/healthy

# Prometheus metrics (also supported on `nydus fileio` and `nydus ublk`)
curl --unix-socket /run/nydus/image.sock http://localhost/metrics

# Recorded chunk-group access order (input for `nydus optimize --trace-file`)
curl --unix-socket /run/nydus/image.sock http://localhost/trace > /tmp/trace.json
```

When running under `nydus-snapshotter`, scrape Prometheus metrics from the snapshotter's configured `metrics.addr` (default `127.0.0.1:4010`): `/metrics` for the snapshotter itself and `/metrics/daemons` for aggregated daemon metrics.

## Operational notes

- Ownership locks live under `<runtime_dir>/fuse/<uid>/` (`.lock` and `.owner`). Never delete or replace these files to force a startup.
- Under systemd (`Type=notify`) or `nydus-snapshotter`, `nydus fuse` sends `READY=1`, `WATCHDOG=1` (when `WATCHDOG_USEC` is set), and `STOPPING=1` over `NOTIFY_SOCKET`.
- After a daemon crash, confirm old readers have exited and unmount the abandoned mountpoint before starting a fresh daemon.

For the full handoff protocol, timeout budgets, and metrics list, see [docs/design/upgrade.md](../design/upgrade.md) and [docs/design/nydus.md](../design/nydus.md#metrics).
