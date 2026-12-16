# Observability

`nydus fuse`, `nydus fileio`, and `nydus ublk` can expose health checks, Prometheus metrics, access tracing, and daemon metadata over a Unix domain socket (`0600`).

## Enable the API socket

Pass `--apiserver` when starting `nydus fuse`:

```bash
nydus fuse \
  --bootstrap ./image.boot \
  --blob-dir ./blobs \
  --mountpoint /mnt/nydus \
  --apiserver unix:///run/nydus/image.sock
```

Without `--apiserver`, no HTTP listener is created.

## Query metrics and traces

All endpoints are served over the `--apiserver` Unix socket (`0600`):

```bash
# Liveness check
curl --unix-socket /run/nydus/image.sock http://localhost/healthy

# Prometheus metrics (also supported on `nydus fileio` and `nydus ublk`)
curl --unix-socket /run/nydus/image.sock http://localhost/metrics

# Recorded chunk-group access order (input for `nydus optimize --trace-file`)
curl --unix-socket /run/nydus/image.sock http://localhost/trace > /tmp/trace.json

# Daemon build metadata and PID
curl --unix-socket /run/nydus/image.sock http://localhost/api/v1/daemon
```

When running under `nydus-snapshotter`, scrape Prometheus metrics from the snapshotter's configured `metrics.addr` (default `127.0.0.1:4010`): `/metrics` for the snapshotter itself and `/metrics/daemons` for aggregated daemon metrics.

## Service notification

Under systemd (`Type=notify`) or `nydus-snapshotter`, `nydus fuse` sends `READY=1`, `WATCHDOG=1` (when `WATCHDOG_USEC` is set), and `STOPPING=1` over `NOTIFY_SOCKET`.

For the full endpoint and metrics list, see [docs/design/nydus.md](../design/nydus.md#metrics).
