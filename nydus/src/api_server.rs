//! HTTP/1.1 API server over a Unix domain socket (mode `0600`).
//!
//! ```text
//! unix:///run/nydus-snapshotter/nydusd/a1b2c3....sock (0600)
//!   ├─ GET /healthy                 ──▶ 200 OK
//!   ├─ GET /metrics                 ──▶ 200 Prometheus text
//!   ├─ GET /trace                   ──▶ 200 ondemand access JSON
//!   ├─ GET /api/v1/daemon           ──▶ 200 {"version","git_commit","pid"}
//!   ├─ PUT /api/v1/backend/auth/basic ──▶ 204 (hot-rotate registry credentials)
//!   └─ GET <upgrade.path> (Upgrade) ──▶ 101 raw Unix stream handoff (same UID)
//! ```

use std::convert::Infallible;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{
    HeaderMap, ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING, UPGRADE,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use nydus_backend::Backend;
use nydus_config::GIT_COMMIT_SHORT_HASH;
use nydus_core::{Metrics, OndemandRecorder};
use prometheus::{Encoder, TextEncoder};
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Builder;
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

use crate::error::{Context, Error, Result};
use crate::parse_unix_address;

/// The HTTP/1.1 `Upgrade` route and protocol name (e.g. path
/// `"/fuse/control"`, name `"nydus-fuse-control/1"`).
#[derive(Clone, Copy, Debug)]
pub struct UpgradeProtocol {
    /// The HTTP path that accepts upgrades.
    pub path: &'static str,

    /// The `Upgrade` header protocol name.
    pub name: &'static str,
}

/// Implements the upgrade protocol.
impl UpgradeProtocol {
    /// Reports whether `headers` carry `Connection: Upgrade` and an `Upgrade`
    /// protocol matching `name`.
    fn matches_headers(&self, headers: &HeaderMap) -> bool {
        let has_connection = headers.get_all(CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
            })
        });
        let has_protocol = headers
            .get_all(UPGRADE)
            .iter()
            .any(|value| value.as_bytes().eq_ignore_ascii_case(self.name.as_bytes()));

        has_connection && has_protocol
    }
}

/// The action taken by [`ApiServer`] after an upgraded connection finishes.
#[cfg_attr(not(feature = "continuity"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UpgradeAction {
    /// Keep accepting new API connections.
    Continue,

    /// Stop accepting new API connections.
    Shutdown,
}

/// A registered HTTP/1.1 `Upgrade` protocol and its raw-stream handler.
#[derive(Clone)]
pub(crate) struct UpgradeHandler {
    /// The HTTP path and protocol name selecting this handler.
    protocol: UpgradeProtocol,

    /// The blocking handler invoked with the upgraded Unix stream and any
    /// read-ahead bytes.
    handler: Arc<dyn Fn(StdUnixStream, Vec<u8>) -> Result<UpgradeAction> + Send + Sync>,
}

/// Implements the upgrade handler.
impl UpgradeHandler {
    /// Creates a new upgrade handler for `protocol`.
    #[cfg_attr(not(feature = "continuity"), allow(dead_code))]
    pub(crate) fn new<F>(protocol: UpgradeProtocol, handler: F) -> Self
    where
        F: Fn(StdUnixStream, Vec<u8>) -> Result<UpgradeAction> + Send + Sync + 'static,
    {
        Self {
            protocol,
            handler: Arc::new(handler),
        }
    }

    /// Completes the HTTP upgrade and runs the handler on a blocking thread.
    ///
    /// ```text
    /// OnUpgrade (5s timeout) ──▶ TokioIo<UnixStream> ──▶ blocking StdUnixStream ──▶ handler
    /// ```
    async fn serve(self, on_upgrade: hyper::upgrade::OnUpgrade) -> Result<UpgradeAction> {
        let upgraded = tokio::time::timeout(Duration::from_secs(5), on_upgrade)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP upgrade timed out"))?
            .map_err(|err| Error::Protocol(format!("HTTP upgrade failed: {err}")))?;
        let parts = upgraded
            .downcast::<TokioIo<UnixStream>>()
            .map_err(|_| Error::Protocol("HTTP upgrade did not return a Unix stream".into()))?;
        let stream = parts.io.into_inner().into_std()?;
        stream.set_nonblocking(false)?;
        let handler = self.handler;

        tokio::task::spawn_blocking(move || handler(stream, parts.read_buf.to_vec()))
            .await
            .map_err(|err| Error::Runtime(format!("upgrade task failed: {err}")))?
    }
}

/// The request body for `PUT /api/v1/backend/auth/basic`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBackendBasicAuthRequest {
    /// The registry username.
    username: String,

    /// The registry password.
    password: String,
}

/// The response body for `GET /api/v1/daemon`.
///
/// Fields under `/api/v1` are only ever added so older clients ignore unknown
/// fields.
#[derive(Debug, Serialize)]
struct GetDaemonResponse {
    /// The package version of the build.
    version: &'static str,

    /// The short git commit hash of the build.
    git_commit: &'static str,

    /// The process ID of the daemon.
    pid: u32,
}

/// The JSON error response body for `/api/v1/*` routes.
#[derive(Serialize)]
struct ErrorResponse {
    /// The human-readable error message.
    message: String,
}

/// The HTTP API server over a Unix domain socket.
///
/// ```text
/// new / from_listener ──▶ serve (background thread + single-thread tokio runtime)
///                            ├─ accept loop ──▶ HTTP/1.1 connections
///                            └─ shutdown / drop ──▶ stop loop ──▶ join thread ──▶ unlink socket
/// ```
pub struct ApiServer {
    /// The bound Unix socket waiting to be served by [`Self::serve`].
    listener: Option<StdUnixListener>,

    /// The optional HTTP/1.1 upgrade handler.
    upgrade: Option<UpgradeHandler>,

    /// The metrics registry encoded by `GET /metrics`.
    metrics: Arc<Metrics>,

    /// The ondemand access recorder encoded by `GET /trace`.
    ondemand: Arc<OndemandRecorder>,

    /// The registry backend whose credentials `PUT /api/v1/backend/auth/basic`
    /// replaces.
    backend: Option<Arc<dyn Backend>>,

    /// The watch sender signaling the accept loop to shut down.
    shutdown_tx: Option<watch::Sender<bool>>,

    /// The background thread running the API server runtime.
    handle: Option<JoinHandle<()>>,

    /// The Unix socket path owned and unlinked on shutdown when created by
    /// [`Self::new`].
    socket_path: Option<PathBuf>,
}

/// Implements the API server.
impl ApiServer {
    /// Creates a new API server bound to `address` (`0600` permissions) without
    /// control upgrades. Call [`Self::serve`] to start accepting connections.
    pub fn new(
        address: &str,
        metrics: Arc<Metrics>,
        ondemand: Arc<OndemandRecorder>,
        backend: Option<Arc<dyn Backend>>,
    ) -> Result<Self> {
        let path = parse_unix_address(address)?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create api directory {}", parent.display()))?;
        }
        if let Err(err) = std::fs::remove_file(&path) {
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err).with_context(|| {
                    format!("failed to remove stale api socket {}", path.display())
                });
            }
        }

        let listener = StdUnixListener::bind(&path)
            .with_context(|| format!("failed to bind api socket {}", path.display()))?;
        if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            drop(listener);
            if let Err(remove_err) = std::fs::remove_file(&path) {
                if remove_err.kind() != io::ErrorKind::NotFound {
                    warn!(
                        "failed to remove api socket {}: {}",
                        path.display(),
                        remove_err
                    );
                }
            }

            return Err(err).with_context(|| {
                format!("failed to set permissions on api socket {}", path.display())
            });
        }

        let mut server = Self::from_listener(listener, None, metrics, ondemand, backend);
        server.socket_path = Some(path);

        Ok(server)
    }

    /// Creates a new API server from an already-bound `listener` with an
    /// optional `upgrade` handler. The caller retains ownership of the socket
    /// path. Call [`Self::serve`] to start accepting connections.
    pub(crate) fn from_listener(
        listener: StdUnixListener,
        upgrade: Option<UpgradeHandler>,
        metrics: Arc<Metrics>,
        ondemand: Arc<OndemandRecorder>,
        backend: Option<Arc<dyn Backend>>,
    ) -> Self {
        Self {
            listener: Some(listener),
            upgrade,
            metrics,
            ondemand,
            backend,
            shutdown_tx: None,
            handle: None,
            socket_path: None,
        }
    }

    /// Starts accepting HTTP/1.1 connections on a dedicated background thread
    /// until [`Self::shutdown`] or drop.
    pub fn serve(&mut self) -> Result<()> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| Error::Runtime("apiserver is already serving".into()))?;
        listener.set_nonblocking(true)?;

        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed to build apiserver runtime")?;
        let listener = {
            let _guard = runtime.enter();
            UnixListener::from_std(listener)?
        };

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let server_shutdown_tx = shutdown_tx.clone();
        let upgrade = self.upgrade.clone();
        let metrics = Arc::clone(&self.metrics);
        let ondemand = Arc::clone(&self.ondemand);
        let backend = self.backend.clone();

        let handle = std::thread::Builder::new()
            .name("nydus_apiserver".to_string())
            .spawn(move || {
                let admission = Arc::new(Semaphore::new(1));
                let server_backend = backend.clone();
                runtime.block_on(async move {
                    let accept = async {
                        loop {
                            match listener.accept().await {
                                Ok((stream, _)) => {
                                    let upgrade = upgrade.clone();
                                    let metrics = Arc::clone(&metrics);
                                    let ondemand = Arc::clone(&ondemand);
                                    let backend = server_backend.clone();
                                    let admission = Arc::clone(&admission);
                                    let shutdown_tx = server_shutdown_tx.clone();

                                    tokio::spawn(async move {
                                        let service = service_fn(move |request| {
                                            Self::handle_request(
                                                request,
                                                upgrade.clone(),
                                                Arc::clone(&metrics),
                                                Arc::clone(&ondemand),
                                                backend.clone(),
                                                Arc::clone(&admission),
                                                shutdown_tx.clone(),
                                            )
                                        });
                                        if let Err(err) = http1::Builder::new()
                                            .timer(TokioTimer::new())
                                            .header_read_timeout(Duration::from_secs(5))
                                            .serve_connection(TokioIo::new(stream), service)
                                            .with_upgrades()
                                            .await
                                        {
                                            warn!("apiserver connection error: {err}");
                                        }
                                    });
                                }
                                Err(err) => {
                                    error!("apiserver accept error: {err}");
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                            }
                        }
                    };

                    tokio::select! {
                        _ = shutdown_rx.wait_for(|stopped| *stopped) => {}
                        _ = accept => {}
                    }
                });
                // Drop the runtime before the backend: a registry backend owns
                // its own tokio runtime and panics if dropped inside this one.
                drop(runtime);
                drop(backend);
            })
            .context("failed to spawn apiserver thread")?;

        if let Some(path) = &self.socket_path {
            info!("apiserver listening on unix://{}", path.display());
        }
        self.shutdown_tx = Some(shutdown_tx);
        self.handle = Some(handle);

        Ok(())
    }

    /// Shuts down the server and unlinks the socket path owned by [`Self::new`].
    pub fn shutdown(self) {
        drop(self);
    }

    /// Routes an incoming HTTP request to its handler.
    async fn handle_request(
        request: Request<Incoming>,
        upgrade: Option<UpgradeHandler>,
        metrics: Arc<Metrics>,
        ondemand: Arc<OndemandRecorder>,
        backend: Option<Arc<dyn Backend>>,
        admission: Arc<Semaphore>,
        shutdown_tx: watch::Sender<bool>,
    ) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
        let method = request.method();
        let path = request.uri().path();

        if let Some(upgrade) =
            upgrade.filter(|upgrade| method == Method::GET && path == upgrade.protocol.path)
        {
            return Ok(Self::upgrade(request, upgrade, admission, shutdown_tx).await);
        }

        let response = match (method, path) {
            (&Method::GET, "/healthy") => Response::new(Full::new(Bytes::new())),
            (&Method::GET, "/metrics") => Self::get_metrics(metrics).await,
            (&Method::GET, "/trace") => Response::builder()
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(ondemand.encode_json())))
                .unwrap(),
            (&Method::GET, "/api/v1/daemon") => Self::get_daemon(),
            (_, "/api/v1/daemon") => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(ALLOW, "GET")
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"message":"method not allowed"}"#,
                )))
                .unwrap(),
            (&Method::PUT, "/api/v1/backend/auth/basic") => {
                Self::update_backend_basic_auth(backend, request.into_body()).await
            }
            (_, "/api/v1/backend/auth/basic") => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(ALLOW, "PUT")
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"message":"method not allowed"}"#,
                )))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found\n")))
                .unwrap(),
        };

        Ok(response)
    }

    /// Handles `GET /metrics` by encoding the Prometheus registry on a
    /// blocking thread.
    ///
    /// ```text
    /// GET /metrics
    ///   ├─ spawn_blocking ──▶ registry().gather() ──▶ TextEncoder::encode
    ///   │                       └─ encode / join error ──▶ log + empty body
    ///   └─ 200 OK (text/plain; version=0.0.4)
    /// ```
    async fn get_metrics(metrics: Arc<Metrics>) -> Response<Full<Bytes>> {
        let body = tokio::task::spawn_blocking(move || {
            let mut body = Vec::new();
            if let Err(err) = TextEncoder::new().encode(&metrics.registry().gather(), &mut body) {
                error!("failed to encode metrics: {err}");
            }
            body
        })
        .await
        .unwrap_or_else(|err| {
            error!("metrics gather task failed: {err}");
            Vec::new()
        });

        Response::builder()
            .header(CONTENT_TYPE, "text/plain; version=0.0.4")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    /// Handles `GET /api/v1/daemon`, returning the build metadata and PID.
    ///
    /// ```text
    /// GET /api/v1/daemon
    ///   ├─ serialize GetDaemonResponse { version, git_commit, pid }
    ///   └─ 200 OK (application/json)
    /// ```
    fn get_daemon() -> Response<Full<Bytes>> {
        let body = serde_json::to_vec(&GetDaemonResponse {
            version: env!("CARGO_PKG_VERSION"),
            git_commit: GIT_COMMIT_SHORT_HASH,
            pid: std::process::id(),
        })
        .unwrap_or_default();

        Response::builder()
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    /// Handles `PUT /api/v1/backend/auth/basic`, replacing the registry
    /// backend's basic credentials. Error messages are fixed so credentials
    /// are never echoed.
    ///
    /// ```text
    /// PUT /api/v1/backend/auth/basic
    ///   ├─ read body (5s timeout) ──▶ timeout / read error ──▶ 408 / 400
    ///   ├─ parse JSON body        ──▶ malformed            ──▶ 400
    ///   ├─ lookup backend         ──▶ absent / unsupported ──▶ 404
    ///   ├─ set_basic_auth         ──▶ invalid username     ──▶ 400
    ///   │                         ──▶ other error          ──▶ 500
    ///   └─ ok                                              ──▶ 204 No Content
    /// ```
    async fn update_backend_basic_auth<B>(
        backend: Option<Arc<dyn Backend>>,
        body: B,
    ) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
        B::Error: std::fmt::Display,
    {
        let result: std::result::Result<(), (StatusCode, String)> = async {
            let body = tokio::time::timeout(Duration::from_secs(5), body.collect())
                .await
                .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "body read timed out".into()))?
                .map_err(|err| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("failed to read body: {err}"),
                    )
                })?
                .to_bytes();

            let request: UpdateBackendBasicAuthRequest =
                serde_json::from_slice(&body).map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        r#"body must be {"username": "<username>", "password": "<password>"}"#
                            .into(),
                    )
                })?;

            let backend = backend
                .as_ref()
                .ok_or_else(|| (StatusCode::NOT_FOUND, "no registry backend".into()))?;

            backend
                .set_basic_auth(&request.username, &request.password)
                .map_err(|err| match err.kind() {
                    io::ErrorKind::Unsupported => {
                        (StatusCode::NOT_FOUND, "no registry backend".into())
                    }
                    io::ErrorKind::InvalidInput => {
                        (StatusCode::BAD_REQUEST, "username holds a colon".into())
                    }
                    kind => {
                        error!("failed to replace the registry backend credentials: {kind}");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "failed to replace the credentials".into(),
                        )
                    }
                })?;

            Ok(())
        }
        .await;

        match result {
            Ok(()) => {
                info!("replaced the registry backend credentials");
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
            Err((status, message)) => Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&ErrorResponse { message }).unwrap_or_default(),
                )))
                .unwrap(),
        }
    }

    /// Validates and upgrades an HTTP/1.1 `Upgrade` connection to a raw Unix
    /// stream, allowing at most one active upgraded connection at a time.
    ///
    /// ```text
    /// GET <upgrade.path>
    ///   ├─ check HTTP/1.1 + Upgrade headers ──▶ mismatch ──▶ 426 Upgrade Required
    ///   ├─ check empty body                 ──▶ has body ──▶ 400 Bad Request
    ///   ├─ acquire permit (5s timeout)      ──▶ busy     ──▶ 503 Service Unavailable
    ///   └─ 101 Switching Protocols ──▶ UpgradeHandler::serve
    ///                                    ├─ Continue ──▶ keep accepting
    ///                                    └─ Shutdown ──▶ stop server
    /// ```
    async fn upgrade(
        mut request: Request<Incoming>,
        upgrade: UpgradeHandler,
        admission: Arc<Semaphore>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Response<Full<Bytes>> {
        if request.version() != Version::HTTP_11
            || !upgrade.protocol.matches_headers(request.headers())
        {
            return Response::builder()
                .status(StatusCode::UPGRADE_REQUIRED)
                .header(UPGRADE, upgrade.protocol.name)
                .body(Full::new(Bytes::from_static(b"control upgrade required\n")))
                .unwrap();
        }
        if request.headers().contains_key(TRANSFER_ENCODING)
            || request
                .headers()
                .get(CONTENT_LENGTH)
                .is_some_and(|length| length.as_bytes() != b"0")
        {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(
                    b"control request has a body\n",
                )))
                .unwrap();
        }

        let permit =
            match tokio::time::timeout(Duration::from_secs(5), admission.acquire_owned()).await {
                Ok(Ok(permit)) if !*shutdown_tx.borrow() => permit,
                _ => {
                    return Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(Full::new(Bytes::from_static(b"control is busy\n")))
                        .unwrap();
                }
            };

        let on_upgrade = hyper::upgrade::on(&mut request);
        let protocol = upgrade.protocol;
        tokio::spawn(async move {
            let _permit = permit;
            match upgrade.serve(on_upgrade).await {
                Ok(UpgradeAction::Shutdown) => {
                    shutdown_tx.send_replace(true);
                }
                Ok(UpgradeAction::Continue) => {}
                Err(err) => warn!("control connection failed: {}", err.report()),
            }
        });

        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, protocol.name)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }
}

/// Implements shutting down the API server on drop.
impl Drop for ApiServer {
    fn drop(&mut self) {
        if let Some(shutdown_tx) = self.shutdown_tx.take() {
            shutdown_tx.send_replace(true);
        }
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                error!("apiserver thread panicked");
            }
        }
        if let Some(path) = self.socket_path.take() {
            if let Err(err) = std::fs::remove_file(&path) {
                if err.kind() != io::ErrorKind::NotFound {
                    warn!("failed to remove api socket {}: {}", path.display(), err);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn test_upgrade_protocol_matches_headers() {
        let expected = UpgradeProtocol {
            path: "/control",
            name: "nydus-fuse-control/1",
        };
        for (protocol, accepted) in [
            ("nydus-fuse-control/1", true),
            ("Nydus-Fuse-Control/1", true),
            ("NYDUS-FUSE-CONTROL/1", true),
            ("nydus-fuse-control/2", false),
            ("other-control/1", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONNECTION, "Upgrade".parse().unwrap());
            headers.insert(UPGRADE, protocol.parse().unwrap());
            assert_eq!(expected.matches_headers(&headers), accepted, "{protocol}");
        }
    }

    #[test]
    fn test_serves_metrics_and_trace() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("run").join("api.sock");
        let metrics = Arc::new(Metrics::new());
        let ondemand = Arc::new(OndemandRecorder::default());
        metrics.storage.collect_prefetch_task_finished_metrics();
        ondemand.record_chunk_group_access(1, 4);

        let mut server = ApiServer::new(
            &format!("unix://{}", socket_path.display()),
            metrics,
            ondemand,
            None,
        )
        .unwrap();
        server.serve().unwrap();

        for (path, status, body) in [
            ("/healthy", " 200 ", ""),
            ("/metrics", " 200 ", "nydus_storage_prefetch_task_total 1"),
            (
                "/trace",
                " 200 ",
                r#"{"blob_index":1,"chunk_group_index":4}"#,
            ),
            ("/other", " 404 ", "not found"),
        ] {
            let mut stream = StdUnixStream::connect(&socket_path).unwrap();
            write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.contains(status), "{path}: {response}");
            assert!(response.contains(body), "{path}: {response}");
        }

        server.shutdown();
        assert!(!socket_path.exists());
    }

    #[test]
    fn test_new_replaces_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("api.sock");
        std::fs::write(&socket_path, b"stale").unwrap();

        let mut server = ApiServer::new(
            &format!("unix://{}", socket_path.display()),
            Arc::new(Metrics::new()),
            Arc::new(OndemandRecorder::default()),
            None,
        )
        .unwrap();
        server.serve().unwrap();

        let mut stream = StdUnixStream::connect(&socket_path).unwrap();
        write!(stream, "GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.contains(" 200 "), "{response}");

        server.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn test_update_backend_basic_auth() {
        struct MockBackend(io::ErrorKind, Arc<Metrics>);

        impl Backend for MockBackend {
            fn metrics(&self) -> &Arc<Metrics> {
                &self.1
            }

            fn get_blob_metadata(
                &self,
                _blob_id: &[u8; 32],
            ) -> io::Result<nydus_format::blob::BlobMetadata> {
                Err(io::ErrorKind::Unsupported.into())
            }

            fn get(
                &self,
                _blob_id: &[u8; 32],
                _offset: u64,
                _len: usize,
            ) -> io::Result<Box<dyn io::BufRead + Send>> {
                Err(io::ErrorKind::Unsupported.into())
            }

            fn set_basic_auth(&self, _username: &str, password: &str) -> io::Result<()> {
                Err(io::Error::new(self.0, password.to_string()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let config: nydus_config::Config = serde_yaml::from_str(
            "backend:\n  type: registry\n  config:\n    addr: http://127.0.0.1:5000\n    repository: a/b\n",
        )
        .unwrap();
        let registry: Arc<dyn Backend> = <dyn Backend>::new(
            &config,
            Arc::new(Metrics::new()),
            Some(tokio::runtime::Handle::current()),
        )
        .unwrap();
        let local: Arc<dyn Backend> = Arc::new(nydus_backend::Local::new(
            dir.path().to_path_buf(),
            Arc::new(Metrics::new()),
        ));
        let invalid_input: Arc<dyn Backend> = Arc::new(MockBackend(
            io::ErrorKind::InvalidInput,
            Arc::new(Metrics::new()),
        ));
        let internal_error: Arc<dyn Backend> =
            Arc::new(MockBackend(io::ErrorKind::Other, Arc::new(Metrics::new())));

        let valid_body = r#"{"username":"bob","password":"hunter2"}"#;
        let test_cases = [
            (
                Some(Arc::clone(&registry)),
                valid_body,
                StatusCode::NO_CONTENT,
            ),
            (
                Some(Arc::clone(&registry)),
                r#"{"username":"bob","password":""}"#,
                StatusCode::NO_CONTENT,
            ),
            (
                Some(Arc::clone(&registry)),
                r#"{"username":"bo:b","password":"hunter2"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(Arc::clone(&registry)),
                r#"{"username":"bob"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(Arc::clone(&registry)),
                r#"{"username":"bob","password":"hunter2","token":"s3cr3t"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(Arc::clone(&registry)),
                r#"{"auth":"Ym9iOmh1bnRlcjI="}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(Arc::clone(&registry)),
                r#""Ym9iOmh1bnRlcjI=""#,
                StatusCode::BAD_REQUEST,
            ),
            (Some(invalid_input), valid_body, StatusCode::BAD_REQUEST),
            (
                Some(internal_error),
                valid_body,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Some(local), valid_body, StatusCode::NOT_FOUND),
            (None, valid_body, StatusCode::NOT_FOUND),
        ];

        for (backend, body, status) in test_cases {
            let reply =
                ApiServer::update_backend_basic_auth(backend, Full::new(Bytes::from(body))).await;
            assert_eq!(reply.status(), status, "{body:.64}");

            let reply = reply.into_body().collect().await.unwrap().to_bytes();
            let reply = String::from_utf8_lossy(&reply);
            assert!(
                ["Ym9i", "hunter2", "s3cr3t"]
                    .iter()
                    .all(|secret| !reply.contains(secret)),
                "{body:.64}"
            );
            if status != StatusCode::NO_CONTENT {
                let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
                assert!(reply["message"].is_string(), "{body:.64}");
            }
        }
    }

    #[test]
    fn test_get_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("api.sock");
        let mut server = ApiServer::new(
            &format!("unix://{}", socket_path.display()),
            Arc::new(Metrics::new()),
            Arc::new(OndemandRecorder::default()),
            None,
        )
        .unwrap();
        server.serve().unwrap();

        let mut stream = StdUnixStream::connect(&socket_path).unwrap();
        write!(
            stream,
            "GET /api/v1/daemon HTTP/1.0\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();

        assert!(response.contains(" 200 "), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("\r\ncontent-type: application/json\r\n"),
            "{response}"
        );
        assert!(
            response.contains(&format!(
                r#"{{"version":"{}","git_commit":"{}","pid":{}}}"#,
                env!("CARGO_PKG_VERSION"),
                GIT_COMMIT_SHORT_HASH,
                std::process::id()
            )),
            "{response}"
        );
        server.shutdown();
    }

    #[test]
    fn test_get_daemon_method_not_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("api.sock");
        let mut server = ApiServer::new(
            &format!("unix://{}", socket_path.display()),
            Arc::new(Metrics::new()),
            Arc::new(OndemandRecorder::default()),
            None,
        )
        .unwrap();
        server.serve().unwrap();

        for (method, status) in [
            ("GET", " 200 "),
            ("PUT", " 405 "),
            ("POST", " 405 "),
            ("DELETE", " 405 "),
        ] {
            let mut stream = StdUnixStream::connect(&socket_path).unwrap();
            write!(
                stream,
                "{method} /api/v1/daemon HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.contains(status), "{method}: {response}");
            assert_eq!(
                response.to_ascii_lowercase().contains("\r\nallow: get\r\n"),
                status == " 405 ",
                "{method}: {response}"
            );
        }

        server.shutdown();
    }

    #[test]
    fn test_update_backend_basic_auth_method_not_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("api.sock");
        let config: nydus_config::Config = serde_yaml::from_str(
            "backend:\n  type: registry\n  config:\n    addr: http://127.0.0.1:5000\n    repository: a/b\n",
        )
        .unwrap();
        let registry: Arc<dyn Backend> =
            <dyn Backend>::new(&config, Arc::new(Metrics::new()), None).unwrap();
        let mut server = ApiServer::new(
            &format!("unix://{}", socket_path.display()),
            Arc::new(Metrics::new()),
            Arc::new(OndemandRecorder::default()),
            Some(registry),
        )
        .unwrap();
        server.serve().unwrap();

        let body = r#"{"username":"bob","password":"hunter2"}"#;
        for (method, status) in [
            ("PUT", " 204 "),
            ("GET", " 405 "),
            ("POST", " 405 "),
            ("DELETE", " 405 "),
        ] {
            let mut stream = StdUnixStream::connect(&socket_path).unwrap();
            write!(
                stream,
                "{method} /api/v1/backend/auth/basic HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(
                response.contains(status),
                "{method} /api/v1/backend/auth/basic: {response}"
            );
            let allowed = status == " 405 ";
            assert_eq!(
                response.to_ascii_lowercase().contains("\r\nallow: put\r\n"),
                allowed,
                "{method} /api/v1/backend/auth/basic: {response}"
            );
            assert_eq!(
                response.contains(r#"{"message":"method not allowed"}"#),
                allowed,
                "{method} /api/v1/backend/auth/basic: {response}"
            );
        }

        server.shutdown();
    }
}
