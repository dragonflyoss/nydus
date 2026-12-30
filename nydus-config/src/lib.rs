//! YAML storage configuration for nydus: the typed schema, loading and
//! validation.
//!
//! The schema sections mirror the crates that consume them — [`BackendConfig`]
//! for `nydus-backend`, [`StorageConfig`] and [`PrefetchConfig`] for
//! `nydus-storage` — so the data plane consumes these structs directly as
//! constructor settings while the control plane loads and validates the file.
//!
//! It also owns the package identity — the name and the git commit constants
//! baked in by its build script — the CLI version flag parser built on them,
//! and the binary's default directories.

mod redacted;

use nydus_error::{Context, Error, Result};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use validator::{Validate, ValidationError, ValidationErrors};

pub use redacted::RedactedString;

/// The name of the package.
pub const NAME: &str = "nydus";

/// The short git commit hash of the package.
pub const GIT_COMMIT_SHORT_HASH: &str = {
    match option_env!("GIT_COMMIT_SHORT_HASH") {
        Some(hash) => hash,
        None => "unknown",
    }
};

/// The git commit date of the package.
pub const GIT_COMMIT_DATE: &str = {
    match option_env!("GIT_COMMIT_DATE") {
        Some(hash) => hash,
        None => "unknown",
    }
};

/// Returns the default log directory for nydus.
pub fn default_log_dir() -> PathBuf {
    PathBuf::from("/var/log/nydus/")
}

/// Returns the default runtime directory for nydus.
#[inline]
pub fn default_runtime_dir() -> PathBuf {
    PathBuf::from("/run/nydus/")
}

/// Returns the default timeout of a request to the origin registry, its body
/// included.
#[inline]
fn default_registry_http_request_timeout() -> Duration {
    Duration::from_secs(60)
}

/// Returns the default read timeout of a request to the origin registry. Kept
/// short because a read holds the chunk group's fetch claim for its whole duration,
/// and the readers waiting behind that claim are FUSE worker threads.
#[inline]
fn default_registry_http_request_read_timeout() -> Duration {
    Duration::from_secs(5)
}

/// Returns the default maximum number of retry attempts of the registry
/// backend per request.
#[inline]
fn default_registry_http_max_retries() -> u32 {
    3
}

/// Returns the default number of concurrently prefetched blobs.
#[inline]
pub fn default_prefetch_concurrent_blob_count() -> usize {
    4
}

/// Returns the default number of concurrent backend read requests per blob
/// during prefetch.
#[inline]
pub fn default_prefetch_concurrent_request_count() -> usize {
    4
}

/// Returns the default timeout of prefetching one blob. Generous, because a
/// blob prefetch downloads every chunk group of the blob in the background; the
/// bound only exists to unwedge a stalled blob.
#[inline]
pub fn default_prefetch_request_timeout() -> Duration {
    Duration::from_secs(60 * 60)
}

/// Returns the default interval before a failed prefetch read is sent once
/// more, six hours, the retry landing 6 to 12 hours later.
#[inline]
pub fn default_prefetch_retry_interval() -> Duration {
    Duration::from_secs(6 * 60 * 60)
}

/// Returns the default delay of the prefetch after the mount.
#[inline]
pub fn default_prefetch_delay() -> Duration {
    Duration::from_secs(10)
}

/// Returns the default timeout of each attempt of a request through the
/// Dragonfly seed peers, its body included.
#[inline]
fn default_registry_dragonfly_request_timeout() -> Duration {
    Duration::from_secs(60)
}

/// Returns the default read timeout of each attempt of a request through the
/// Dragonfly seed peers.
#[inline]
fn default_registry_dragonfly_request_read_timeout() -> Duration {
    Duration::from_secs(5)
}

/// Returns the default maximum number of retries of an on-demand blob `GET`
/// through Dragonfly on a transient failure.
#[inline]
fn default_registry_dragonfly_max_retries() -> u32 {
    1
}

/// Returns the default timeout of a request the fallback sends to the origin
/// registry, its body included.
#[inline]
fn default_registry_fallback_request_timeout() -> Duration {
    Duration::from_secs(60)
}

/// Returns the default read timeout of a request the fallback sends to the
/// origin registry.
#[inline]
fn default_registry_fallback_request_read_timeout() -> Duration {
    Duration::from_secs(5)
}

/// Returns the default maximum number of retry attempts of the fallback per
/// request, none.
#[inline]
fn default_registry_fallback_max_retries() -> u32 {
    0
}

/// Returns the default rate limit of the origin requests on-demand reads fall
/// back to when the proxy or the Dragonfly seed peers cannot serve them, one
/// request per second per process.
#[inline]
fn default_registry_fallback_rate_limit() -> u64 {
    1
}

/// Returns the default for skipping the crc32c check of decoded chunk
/// groups: every group is checked.
#[inline]
fn default_storage_skip_verify_checksums() -> bool {
    false
}

/// Returns the default for reading and writing the cache data file with
/// `O_DIRECT`: off, the cache data file is read and written buffered.
#[inline]
fn default_storage_cache_direct_io() -> bool {
    false
}

/// Returns the default compressed bytes one on-demand backend read covers,
/// 2 MiB.
#[inline]
fn default_storage_fetch_size() -> u64 {
    2 * 1024 * 1024
}

/// The local backend configuration, serving blobs from a directory.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    /// The directory holding the blob files.
    pub dir: PathBuf,
}

/// The backend configuration: which blob backend serves reads. The `type`
/// tag selects the implementation and the `config` map holds its settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "type",
    content = "config",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum BackendConfig {
    /// Serve blobs from a local directory.
    Local(LocalConfig),

    /// Serve blobs from an OCI image registry. Parsed unconditionally so a
    /// build without the `registry` feature rejects the configuration
    /// loudly at backend construction instead of silently ignoring it. Boxed
    /// as it dwarfs the local variant.
    Registry(Box<RegistryConfig>),
}

/// Implements the validation of the backend configuration.
impl Validate for BackendConfig {
    /// Validates the configuration of the selected backend.
    fn validate(&self) -> std::result::Result<(), ValidationErrors> {
        match self {
            BackendConfig::Local(local) => local.validate(),
            BackendConfig::Registry(registry) => registry.validate(),
        }
    }
}

/// What triggered a backend read. Retry, throttling and Dragonfly priority
/// key off it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReadKind {
    /// A user-triggered read blocking a FUSE request.
    #[default]
    Ondemand,

    /// A background prefetch read after mount.
    Prefetch,
}

/// Implements the display of a read kind as its `ondemand` or `prefetch`
/// label, the value metrics and logs carry.
impl fmt::Display for ReadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReadKind::Ondemand => "ondemand",
            ReadKind::Prefetch => "prefetch",
        })
    }
}

/// The registry backend configuration, serving blobs from an OCI image
/// registry.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    /// The registry address, an `http` or `https` origin carrying no path,
    /// query or fragment, e.g. `https://registry-1.docker.io` or
    /// `http://127.0.0.1:5000`. The scheme selects between TLS and plain HTTP.
    pub addr: Url,

    /// The image repository (no tag or digest), e.g. `library/ubuntu`.
    pub repository: String,

    /// The optional basic credentials, base64 of `username:password` as the
    /// `auth` of a docker config.json. They answer a registry challenge,
    /// directly or by fetching a bearer token the daemon renews on its own.
    #[serde(default)]
    pub auth: Option<RedactedString>,

    /// The optional bearer token, as the `registrytoken` of a docker
    /// config.json, sent before any challenge. The daemon cannot renew it:
    /// after a `401` it is dropped and `auth`, when set, answers.
    #[serde(default)]
    pub registry_token: Option<RedactedString>,

    /// The HTTP client configuration of requests to the origin registry:
    /// timeouts, retries, and TLS trust. The on-demand reads that fall back
    /// to the origin use the timeouts and retries of `fallback` instead, and
    /// share its TLS trust.
    #[serde(default)]
    #[validate(nested)]
    pub http: HttpConfig,

    /// The optional Dragonfly configuration. When set, blob `GET`s are routed
    /// through the Dragonfly client SDK for P2P distribution instead of
    /// hitting the origin registry directly, and `http.proxy` is not used.
    /// Parsed unconditionally so a build without the `dragonfly` feature
    /// rejects the block loudly when the configuration is loaded instead of
    /// silently ignoring it.
    #[serde(default)]
    #[validate(nested)]
    pub dragonfly: Option<DragonflyConfig>,

    /// The fallback configuration: the origin requests an on-demand read
    /// falls back to when `dragonfly` or `http.proxy` cannot serve it.
    #[serde(default)]
    #[validate(nested)]
    pub fallback: FallbackConfig,
}

/// The HTTP client configuration for the registry backend.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// The timeout of a request to the origin registry, from connecting to the
    /// end of its body, e.g. `30s` or `1m`, greater than zero. It counts the
    /// time the cache takes to decode and write the body as it arrives.
    #[serde(
        default = "default_registry_http_request_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "Self::validate_request_timeout"))]
    pub request_timeout: Duration,

    /// The read timeout of a request to the origin registry: the longest wait
    /// for the connection, the response and each part of its body, e.g. `5s`,
    /// greater than zero. The time the cache takes between two parts does not
    /// count.
    #[serde(
        default = "default_registry_http_request_read_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "Self::validate_request_timeout"))]
    pub request_read_timeout: Duration,

    /// The maximum number of retry attempts per request, applied by the HTTP
    /// client's retry middleware. A prefetch read still failing after them is
    /// sent once more after `prefetch.retry_interval`.
    #[serde(default = "default_registry_http_max_retries")]
    pub max_retries: u32,

    /// The optional proxy configuration. When set, and `dragonfly` is not,
    /// every registry request is routed through the proxy, and an on-demand
    /// read or a token fetch the proxy cannot serve falls back to the origin
    /// (see `fallback`). When unset, ambient proxy environment variables are
    /// ignored and connections go directly to the origin.
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,

    /// The TLS configuration for connections to the registry.
    #[serde(default)]
    pub tls: TlsConfig,
}

/// The proxy configuration for the registry backend's HTTP client.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// The HTTP forward-proxy address including the scheme, e.g.
    /// `http://127.0.0.1:65001`. Requests keep their original upstream URL,
    /// so a proxy like a Dragonfly `dfdaemon` knows what to back-source.
    pub addr: String,
}

/// Implement HttpConfig.
impl HttpConfig {
    /// Validates the request timeout is greater than zero.
    fn validate_request_timeout(
        request_timeout: &Duration,
    ) -> std::result::Result<(), ValidationError> {
        if request_timeout.is_zero() {
            return Err(ValidationError::new("zero_duration")
                .with_message("must be greater than 0s".into()));
        }

        Ok(())
    }
}

/// Implement Default for HttpConfig.
impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            request_timeout: default_registry_http_request_timeout(),
            request_read_timeout: default_registry_http_request_read_timeout(),
            max_retries: default_registry_http_max_retries(),
            proxy: None,
            tls: TlsConfig::default(),
        }
    }
}

/// The TLS configuration for connections to the registry.
#[derive(Debug, Clone, Default, Validate, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Skip TLS certificate verification (also tolerates self-signed
    /// certificates). Ignored for an `http` address.
    #[serde(default)]
    pub skip_verify: bool,

    /// The PEM CA certificate paths trusted besides the built-in roots; each
    /// file may bundle several certificates.
    #[serde(default)]
    pub ca_certs: Vec<PathBuf>,
}

/// Implement TlsConfig.
impl TlsConfig {
    /// Load the CA certificates in DER format from [`Self::ca_certs`]; each PEM
    /// file may bundle multiple certificates. Returns an empty vector when no
    /// paths are configured.
    pub fn load_ca_certs_der(&self) -> Result<Vec<CertificateDer<'static>>> {
        let mut all_certs = Vec::new();
        for path in &self.ca_certs {
            let certs = CertificateDer::pem_file_iter(path)
                .map_err(|err| {
                    Error::InvalidConfig(format!(
                        "failed to read CA cert {}: {err}",
                        path.display()
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| {
                    Error::InvalidConfig(format!("invalid CA cert {}: {err}", path.display()))
                })?;

            if certs.is_empty() {
                return Err(Error::InvalidConfig(format!(
                    "CA cert {} contains no certificates",
                    path.display()
                )));
            }

            all_certs.extend(certs);
        }

        Ok(all_certs)
    }
}

/// The Dragonfly configuration for the registry backend, routing blob `GET`s
/// through the Dragonfly client SDK.
///
/// A seed peer answers with the error type header saying which layer failed,
/// and the status code decides what nydus does next:
///
/// ```text
/// nydus ──GET──▶ seed peer ──▶ dfdaemon ──miss──▶ origin registry
///                    │             │                    │
///                proxy error   dfdaemon error      backend error
/// ```
///
/// | Layer    | Status                                | Meaning                                         |
/// |----------|---------------------------------------|-------------------------------------------------|
/// | proxy    | `400` / `401` / `403`                 | bad request, bad proxy credentials, blocklisted |
/// | proxy    | `429`                                 | the seed peer is rate limited                   |
/// | dfdaemon | `400` / `422`                         | invalid request, or the origin sent no length   |
/// | dfdaemon | `507`                                 | the seed peer has no room for the blob          |
/// | dfdaemon | `500`                                 | scheduling, peer download or streaming failed   |
/// | backend  | the origin's own status               | the origin refused or failed the request        |
///
/// Whatever the layer, the status alone drives the outcome. A definitive answer
/// is settled at once for both read kinds, a transient one splits by read kind:
///
/// ```text
///                        ┌─ 2xx / 3xx ─────────────────▶ served
///                        │
/// seed peer answer ──────┼─ 401 ───────────────────────▶ auth handshake, resent
///                        │
///                        ├─ 400 / 403 / 404 / 422 ─────▶ read fails
///                        │
///                        └─ 429 / 5xx / 408 / timeout ─┬─ on-demand ─▶ retry, then origin
///                                                      │
///                                                      └─ prefetch ──▶ retried once, hours later
/// ```
///
/// | Answer                        | On-demand                                      | Prefetch                              |
/// |-------------------------------|------------------------------------------------|---------------------------------------|
/// | `2xx` / `3xx`                 | served, a `3xx` followed through Dragonfly     | same                                  |
/// | `401`                         | registry auth handshake, then resent once      | same                                  |
/// | `400` / `403` / `404` / `422` | read fails, no retry, no origin                | same                                  |
/// | `429` / `5xx` / `408`         | retried on the next seed peer, then the origin | retried once hours later, no origin   |
///
/// On-demand reads retry `max_retries` times and fall back to the origin
/// (see `fallback`). A timeout or connection failure counts as a transient
/// answer.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DragonflyConfig {
    /// The Dragonfly scheduler service address with the scheme, e.g.
    /// `http://dragonfly-scheduler.dragonfly-system.svc:8002`.
    #[validate(custom(function = "Self::validate_scheduler_endpoint"))]
    pub scheduler_endpoint: Url,

    /// The timeout of each attempt of a request through the seed peers, from
    /// connecting to the end of its body, e.g. `30s` or `1m`, greater than
    /// zero. It counts the time the cache takes to decode and write the body
    /// as it arrives.
    #[serde(
        default = "default_registry_dragonfly_request_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "HttpConfig::validate_request_timeout"))]
    pub request_timeout: Duration,

    /// The read timeout of each attempt of a request through the seed peers:
    /// the longest wait for the connection, the response and each part of its
    /// body, e.g. `5s`, greater than zero. The time the cache takes between
    /// two parts does not count. An on-demand read waits that long for a seed
    /// peer before going to the origin.
    #[serde(
        default = "default_registry_dragonfly_request_read_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "HttpConfig::validate_request_timeout"))]
    pub request_read_timeout: Duration,

    /// The maximum number of retries of an on-demand blob `GET` through
    /// Dragonfly on a transient failure (timeout, connection, dfdaemon, `5xx`,
    /// `408` or `429`), each sent to the next seed peer after an exponential
    /// backoff, at most 3. Any other answer returns at once. A prefetch read
    /// is instead sent once more after a random delay of hours.
    #[serde(default = "default_registry_dragonfly_max_retries")]
    #[validate(range(max = 3))]
    pub max_retries: u32,
}

/// Implement DragonflyConfig.
impl DragonflyConfig {
    /// Validates the build has the `dragonfly` feature the scheduler endpoint
    /// needs.
    fn validate_scheduler_endpoint(_: &Url) -> std::result::Result<(), ValidationError> {
        if cfg!(feature = "dragonfly") {
            return Ok(());
        }

        Err(ValidationError::new("feature_disabled")
            .with_message("requires a build with the `dragonfly` feature".into()))
    }
}

/// The fallback configuration for the registry backend: the HTTP client an
/// on-demand read falls back to when `dragonfly` or `http.proxy` cannot serve
/// it. It is a client of its own, with its own timeouts and retries: it
/// connects to the origin directly, never through `http.proxy`, and trusts
/// what `http.tls` trusts.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FallbackConfig {
    /// The timeout of a request to the origin registry, from connecting to
    /// the end of its body, e.g. `30s` or `1m`, greater than zero. It counts
    /// the time the cache takes to decode and write the body as it arrives.
    #[serde(
        default = "default_registry_fallback_request_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "HttpConfig::validate_request_timeout"))]
    pub request_timeout: Duration,

    /// The read timeout of a request to the origin registry: the longest wait
    /// for the connection, the response and each part of its body, e.g. `5s`,
    /// greater than zero. The time the cache takes between two parts does not
    /// count.
    #[serde(
        default = "default_registry_fallback_request_read_timeout",
        with = "humantime_serde"
    )]
    #[validate(custom(function = "HttpConfig::validate_request_timeout"))]
    pub request_read_timeout: Duration,

    /// The maximum number of retry attempts per request, applied by the HTTP
    /// client's retry middleware, `0` by default: a request the origin fails
    /// is not sent again.
    #[serde(default = "default_registry_fallback_max_retries")]
    pub max_retries: u32,

    /// The rate limit of the origin requests, in requests per second, `1` by
    /// default and at least `1`. Every attempt, retries included, waits for
    /// a slot, so the origin never sees more than this many a second from
    /// one process however many reads fall back.
    #[serde(default = "default_registry_fallback_rate_limit")]
    #[validate(range(min = 1))]
    pub rate_limit: u64,
}

/// Implement Default for FallbackConfig.
impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            request_timeout: default_registry_fallback_request_timeout(),
            request_read_timeout: default_registry_fallback_request_read_timeout(),
            max_retries: default_registry_fallback_max_retries(),
            rate_limit: default_registry_fallback_rate_limit(),
        }
    }
}

/// The storage configuration: where downloaded blob data is kept.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// The directory storing each blob's decoded chunk cache file. When
    /// unset (or the whole `storage` section is omitted), blob data is not
    /// written to disk: reads fetch from the backend directly, reusing only
    /// a small in-memory cache of recently decoded chunk groups and the
    /// kernel page cache. Modes that hand the cache
    /// file to the kernel (fanotify, NBD, ublk, userfaultfd, virtio-pmem)
    /// require a directory.
    #[serde(default)]
    pub dir: Option<PathBuf>,

    /// Skip checking decoded chunk groups against their crc32c before they
    /// are served, `false` by default: every group is checked. Set to `true`
    /// when the transport is trusted end to end.
    #[serde(default = "default_storage_skip_verify_checksums")]
    pub skip_verify_checksums: bool,

    /// Read and write the cache data file with `O_DIRECT`, `false` by
    /// default. When enabled, the raw cache bytes are not held a second time
    /// in the page cache; filesystems without `O_DIRECT` support (e.g. tmpfs)
    /// fall back to buffered I/O.
    #[serde(default = "default_storage_cache_direct_io")]
    pub cache_direct_io: bool,

    /// Compressed bytes one on-demand backend read covers: the chunk groups
    /// whose compressed ranges overlap the fetch-size-aligned cell holding the
    /// missed group, trimmed at groups already cached or being fetched.
    /// Larger sizes make fewer, larger requests (better over high latency),
    /// smaller sizes transfer fewer unused bytes (better over limited
    /// bandwidth). Zero fetches the missed group alone. Default 2 MiB.
    #[serde(default = "default_storage_fetch_size")]
    pub fetch_size: u64,
}

/// Implement Default for StorageConfig.
impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            dir: None,
            skip_verify_checksums: default_storage_skip_verify_checksums(),
            cache_direct_io: default_storage_cache_direct_io(),
            fetch_size: default_storage_fetch_size(),
        }
    }
}

/// The prefetch configuration, controlling background blob prefetch.
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrefetchConfig {
    /// The number of concurrently prefetched blobs.
    #[serde(default = "default_prefetch_concurrent_blob_count")]
    #[validate(range(min = 1))]
    pub concurrent_blob_count: usize,

    /// The number of concurrent backend read requests per blob during
    /// prefetch.
    #[serde(default = "default_prefetch_concurrent_request_count")]
    #[validate(range(min = 1))]
    pub concurrent_request_count: usize,

    /// The timeout of prefetching one whole blob, e.g. `1h`, greater than
    /// zero, while `http.request_timeout` bounds each chunk group request
    /// within it.
    #[serde(default = "default_prefetch_request_timeout", with = "humantime_serde")]
    #[validate(custom(function = "Self::validate_request_timeout"))]
    pub request_timeout: Duration,

    /// The interval before a prefetch read answered with `429`, `5xx` or
    /// `408` is sent once more, drawn at random between `retry_interval` and
    /// twice `retry_interval`: `6h` by default, so 6 to 12 hours.
    #[serde(default = "default_prefetch_retry_interval", with = "humantime_serde")]
    pub retry_interval: Duration,

    /// The delay of the prefetch after the mount, so it does not slow down the
    /// containers starting on the host: `10s` by default, `0s` for no delay.
    /// The "ondemand" blob and on-demand reads are never delayed.
    #[serde(default = "default_prefetch_delay", with = "humantime_serde")]
    pub delay: Duration,

    /// The scope of blob prefetch: nothing, only the "ondemand" blob, all
    /// blobs, or `auto` (the default): the "ondemand" blob when the image has
    /// one, otherwise all blobs.
    #[serde(default)]
    pub scope: PrefetchScope,
}

/// The scope of blob prefetch: which blobs it pulls.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PrefetchScope {
    /// Disable prefetch: nothing is pulled ahead of demand, not even an
    /// "ondemand" blob.
    None,

    /// Pull only the "ondemand" blob (produced by `nydus optimize`), which
    /// holds the recorded working set in access order, without pulling the
    /// whole image. On an image without an ondemand blob nothing is
    /// prefetched.
    Ondemand,

    /// Pull all blobs: the priority blobs first, in declared order (an
    /// optimized image lists its ondemand blob first), then every remaining
    /// blob — the entire image ends up in the local cache.
    All,

    /// Decide per image once the blob metadata is available: [`Ondemand`]
    /// when a priority blob is an ondemand blob, otherwise [`All`], so an
    /// optimized image streams only its recorded working set while an
    /// unoptimized one streams every blob like a classic nydusd mount.
    ///
    /// [`Ondemand`]: PrefetchScope::Ondemand
    /// [`All`]: PrefetchScope::All
    #[default]
    Auto,
}

/// Implement PrefetchConfig.
impl PrefetchConfig {
    /// Validates the request timeout is greater than zero.
    fn validate_request_timeout(
        request_timeout: &Duration,
    ) -> std::result::Result<(), ValidationError> {
        if request_timeout.is_zero() {
            return Err(ValidationError::new("zero_duration")
                .with_message("must be greater than 0s".into()));
        }

        Ok(())
    }
}

/// Implement Default for PrefetchConfig.
impl Default for PrefetchConfig {
    fn default() -> Self {
        Self {
            concurrent_blob_count: default_prefetch_concurrent_blob_count(),
            concurrent_request_count: default_prefetch_concurrent_request_count(),
            request_timeout: default_prefetch_request_timeout(),
            retry_interval: default_prefetch_retry_interval(),
            delay: default_prefetch_delay(),
            scope: PrefetchScope::default(),
        }
    }
}

/// The configuration for nydus, typically loaded from a YAML file passed to
/// `nydus fuse --config` or constructed by an embedding application before
/// creating a `NydusCore` (in the `nydus-core` crate).
///
/// ```yaml
/// backend:
///   type: local
///   config:
///     dir: /path/to/blobs
/// storage:
///   dir: /path/to/cache
/// prefetch:
///   scope: auto
/// ```
#[derive(Debug, Clone, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The absolute runtime directory shared by the processes on a host,
    /// `/run/nydus` by default.
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: PathBuf,

    /// The backend configuration: where blob data is fetched from.
    #[validate(nested)]
    pub backend: BackendConfig,

    /// The storage configuration: where downloaded blob data is kept. When
    /// omitted, reads run diskless straight from the backend.
    #[serde(default)]
    #[validate(nested)]
    pub storage: StorageConfig,

    /// The prefetch configuration for background blob prefetch.
    #[serde(default)]
    #[validate(nested)]
    pub prefetch: PrefetchConfig,
}

/// Implement the config operation of nydus.
impl Config {
    /// Loads the configuration from file.
    pub fn load(path: &Path) -> Result<Config> {
        // Load configuration from file.
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let config: Config =
            serde_yaml::from_str(&content).context("failed to parse nydus config")?;

        // Validate configuration.
        config
            .validate()
            .map_err(|err| Error::InvalidConfig(err.to_string()))?;
        Ok(config)
    }
}

/// A custom value parser for the version flag.
#[derive(Debug, Clone)]
pub struct VersionValueParser;

/// Implement the TypedValueParser trait for VersionValueParser.
impl clap::builder::TypedValueParser for VersionValueParser {
    type Value = bool;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> std::result::Result<Self::Value, clap::Error> {
        if value == std::ffi::OsStr::new("true") {
            println!(
                "{} {} ({}, {})",
                cmd.get_name(),
                cmd.get_version().unwrap_or("unknown"),
                GIT_COMMIT_SHORT_HASH,
                GIT_COMMIT_DATE,
            );

            std::process::exit(0);
        }

        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::*;
    use clap::builder::TypedValueParser;
    use std::ffi::OsStr;
    use std::io::Write;

    #[test]
    fn registry_debug_redacts_credentials() {
        let config: RegistryConfig = serde_yaml::from_str(
            "addr: https://registry.example\nrepository: library/ubuntu\nauth: basic-secret\nregistry_token: provided-secret\n",
        )
        .unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("basic-secret"));
        assert!(!debug.contains("provided-secret"));
        assert!(debug.contains("auth: Some([REDACTED])"));
        assert!(debug.contains("registry_token: Some([REDACTED])"));
        assert_eq!(format!("{:?}", config.auth), "Some([REDACTED])");
        assert_eq!(format!("{:?}", config.registry_token), "Some([REDACTED])");
        assert!(debug.contains("registry.example"));
        assert!(debug.contains("library/ubuntu"));
        assert_eq!(
            config.auth.as_ref().map(RedactedString::expose),
            Some("basic-secret")
        );
        assert_eq!(
            config.registry_token.as_ref().map(RedactedString::expose),
            Some("provided-secret")
        );
    }

    #[cfg(feature = "dragonfly")]
    #[test]
    fn load_config_file_correctly() {
        let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/config.yaml"));
        let config = Config::load(path).unwrap();

        let BackendConfig::Registry(registry) = &config.backend else {
            panic!("expected a registry backend, got {:?}", config.backend);
        };
        assert_eq!(registry.addr.as_str(), "http://127.0.0.1:5000/");
        assert_eq!(registry.repository, "library/nydus-demo");
        assert_eq!(
            registry.auth.as_ref().map(RedactedString::expose),
            Some("dGVzdHVzZXI6dGVzdHBhc3N3b3Jk")
        );
        assert_eq!(
            registry.registry_token.as_ref().map(RedactedString::expose),
            Some("bearer-token")
        );
        assert_eq!(registry.http.request_timeout, Duration::from_secs(30));
        assert_eq!(registry.http.request_read_timeout, Duration::from_secs(3));
        assert_eq!(registry.http.max_retries, 5);
        assert_eq!(
            registry.http.proxy.as_ref().unwrap().addr,
            "http://127.0.0.1:65001"
        );
        assert!(registry.http.tls.skip_verify);
        assert_eq!(
            registry.http.tls.ca_certs,
            vec![PathBuf::from("/etc/nydus/certs/registry-ca.pem")]
        );
        let dragonfly = registry.dragonfly.as_ref().unwrap();
        assert_eq!(
            dragonfly.scheduler_endpoint.as_str(),
            "http://127.0.0.1:8002/"
        );
        assert_eq!(dragonfly.request_timeout, Duration::from_secs(10));
        assert_eq!(dragonfly.request_read_timeout, Duration::from_secs(2));
        assert_eq!(dragonfly.max_retries, 2);
        assert_eq!(registry.fallback.request_timeout, Duration::from_secs(20));
        assert_eq!(
            registry.fallback.request_read_timeout,
            Duration::from_secs(4)
        );
        assert_eq!(registry.fallback.max_retries, 1);
        assert_eq!(registry.fallback.rate_limit, 2);

        assert_eq!(
            config.storage.dir.as_deref(),
            Some(Path::new("/var/lib/nydus/cache"))
        );
        assert!(config.storage.skip_verify_checksums);

        assert_eq!(config.prefetch.concurrent_blob_count, 4);
        assert_eq!(config.prefetch.concurrent_request_count, 6);
        assert_eq!(config.prefetch.request_timeout, Duration::from_secs(120));
        assert_eq!(config.prefetch.delay, Duration::from_secs(3));
        assert_eq!(config.prefetch.scope, PrefetchScope::All);

        assert_eq!(config.runtime_dir, Path::new("/var/run/nydus"));
    }

    #[test]
    fn deserialize_local_backend_correctly() {
        let yaml = r#"
type: local
config:
  dir: /blobs
"#;

        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        let BackendConfig::Local(local) = &backend else {
            panic!("expected a local backend, got {backend:?}");
        };
        assert_eq!(local.dir, Path::new("/blobs"));
    }

    #[test]
    fn deserialize_registry_backend_correctly() {
        let yaml = r#"
type: registry
config:
  addr: http://127.0.0.1:5000
  repository: library/ubuntu
  auth: YWxpY2U6c2VjcmV0
  registry_token: bearer-token
  http:
    request_timeout: 30s
    request_read_timeout: 3s
    max_retries: 5
    tls:
      skip_verify: true
      ca_certs:
        - /etc/nydus/certs/registry-ca.pem
        - /etc/nydus/certs/extra-ca.pem
  dragonfly:
    scheduler_endpoint: http://127.0.0.1:8002
"#;

        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        let BackendConfig::Registry(registry) = &backend else {
            panic!("expected a registry backend, got {backend:?}");
        };
        assert_eq!(registry.addr.as_str(), "http://127.0.0.1:5000/");
        assert_eq!(registry.repository, "library/ubuntu");
        assert_eq!(
            registry.auth.as_ref().map(RedactedString::expose),
            Some("YWxpY2U6c2VjcmV0")
        );
        assert_eq!(
            registry.registry_token.as_ref().map(RedactedString::expose),
            Some("bearer-token")
        );
        assert_eq!(registry.http.request_timeout, Duration::from_secs(30));
        assert_eq!(registry.http.request_read_timeout, Duration::from_secs(3));
        assert_eq!(registry.http.max_retries, 5);
        assert!(registry.http.tls.skip_verify);
        assert_eq!(
            registry.http.tls.ca_certs,
            vec![
                PathBuf::from("/etc/nydus/certs/registry-ca.pem"),
                PathBuf::from("/etc/nydus/certs/extra-ca.pem"),
            ]
        );
        assert_eq!(
            registry
                .dragonfly
                .as_ref()
                .unwrap()
                .scheduler_endpoint
                .as_str(),
            "http://127.0.0.1:8002/"
        );
    }

    #[test]
    fn scheduler_endpoint_normalizes_the_spellings_of_one_scheduler() {
        let test_cases = vec![
            ("http://scheduler:8002", "http://scheduler:8002/"),
            ("http://scheduler:8002/", "http://scheduler:8002/"),
            ("HTTP://Scheduler:8002", "http://scheduler:8002/"),
            ("http://scheduler:80", "http://scheduler/"),
        ];

        for (scheduler_endpoint, expected) in test_cases {
            let dragonfly: DragonflyConfig =
                serde_yaml::from_str(&format!("scheduler_endpoint: {scheduler_endpoint}\n"))
                    .unwrap();
            assert_eq!(dragonfly.scheduler_endpoint.as_str(), expected);
        }
    }

    #[test]
    fn dragonfly_knobs_default_and_deserialize() {
        let defaults: DragonflyConfig =
            serde_yaml::from_str("scheduler_endpoint: http://127.0.0.1:8002\n").unwrap();
        assert_eq!(
            defaults.request_timeout,
            default_registry_dragonfly_request_timeout()
        );
        assert_eq!(
            defaults.request_read_timeout,
            default_registry_dragonfly_request_read_timeout()
        );
        assert_eq!(
            defaults.max_retries,
            default_registry_dragonfly_max_retries()
        );

        let yaml = r#"
scheduler_endpoint: http://127.0.0.1:8002
request_timeout: 5s
request_read_timeout: 3s
max_retries: 0
"#;
        let dragonfly: DragonflyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(dragonfly.request_timeout, Duration::from_secs(5));
        assert_eq!(dragonfly.request_read_timeout, Duration::from_secs(3));
        assert_eq!(dragonfly.max_retries, 0);
    }

    #[test]
    fn registry_backend_defaults() {
        let yaml = r#"
type: registry
config:
  addr: https://registry-1.docker.io
  repository: library/ubuntu
"#;

        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        let BackendConfig::Registry(registry) = &backend else {
            panic!("expected a registry backend, got {backend:?}");
        };
        assert_eq!(
            registry.http.request_timeout,
            default_registry_http_request_timeout()
        );
        assert_eq!(
            registry.http.request_read_timeout,
            default_registry_http_request_read_timeout()
        );
        assert_eq!(
            registry.http.max_retries,
            default_registry_http_max_retries()
        );
        assert!(registry.http.proxy.is_none());
        assert_eq!(
            registry.fallback.request_timeout,
            default_registry_fallback_request_timeout()
        );
        assert_eq!(
            registry.fallback.request_read_timeout,
            default_registry_fallback_request_read_timeout()
        );
        assert_eq!(
            registry.fallback.max_retries,
            default_registry_fallback_max_retries()
        );
        assert_eq!(
            registry.fallback.rate_limit,
            default_registry_fallback_rate_limit()
        );
        assert!(!registry.http.tls.skip_verify);
        assert!(registry.http.tls.ca_certs.is_empty());
        assert!(registry.auth.is_none());
        assert!(registry.registry_token.is_none());
        assert!(registry.dragonfly.is_none());
    }

    #[test]
    fn rejects_unknown_backend_type() {
        let yaml = r#"
type: s3
config:
  bucket: blobs
"#;

        let err = serde_yaml::from_str::<BackendConfig>(yaml).unwrap_err();
        assert!(err.to_string().contains("unknown variant `s3`"));
    }

    #[test]
    fn rejects_missing_backend_config() {
        assert!(serde_yaml::from_str::<BackendConfig>("type: local\n").is_err());
    }

    #[test]
    fn rejects_unknown_backend_keys() {
        let yaml = r#"
type: local
config:
  dir: /blobs
junk: 1
"#;
        assert!(serde_yaml::from_str::<BackendConfig>(yaml).is_err());
        let yaml = r#"
type: registry
config:
  addr: http://127.0.0.1:5000
  repository: library/ubuntu
  junk: 1
"#;
        assert!(serde_yaml::from_str::<BackendConfig>(yaml).is_err());
    }

    #[test]
    fn deserialize_storage_correctly() {
        let storage: StorageConfig = serde_yaml::from_str("dir: /var/lib/nydus/cache\n").unwrap();
        assert_eq!(
            storage.dir.as_deref(),
            Some(Path::new("/var/lib/nydus/cache"))
        );
        assert!(!storage.skip_verify_checksums);

        let storage: StorageConfig =
            serde_yaml::from_str("dir: /cache\nskip_verify_checksums: true\n").unwrap();
        assert!(storage.skip_verify_checksums);
    }

    #[test]
    fn cache_direct_io_defaults_to_off_and_can_be_enabled() {
        let storage: StorageConfig = serde_yaml::from_str("dir: /cache\n").unwrap();
        assert!(!storage.cache_direct_io);

        let storage: StorageConfig =
            serde_yaml::from_str("dir: /cache\ncache_direct_io: true\n").unwrap();
        assert!(storage.cache_direct_io);
    }

    #[test]
    fn rejects_unknown_storage_key() {
        assert!(serde_yaml::from_str::<StorageConfig>("dir: /cache\njunk: 1\n").is_err());
    }

    #[test]
    fn storage_defaults_to_diskless_when_omitted() {
        let yaml = r#"
backend:
  type: local
  config:
    dir: /blobs
"#;

        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.storage.dir.is_none());
    }

    #[test]
    fn runtime_dir_defaults_when_omitted() {
        let yaml = r#"
backend:
  type: local
  config:
    dir: /blobs
"#;

        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.runtime_dir, default_runtime_dir());
    }

    #[test]
    fn deserialize_prefetch_correctly() {
        let yaml = r#"
concurrent_blob_count: 8
concurrent_request_count: 6
request_timeout: 2m
delay: 20s
scope: all
"#;

        let prefetch: PrefetchConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(prefetch.concurrent_blob_count, 8);
        assert_eq!(prefetch.concurrent_request_count, 6);
        assert_eq!(prefetch.request_timeout, Duration::from_secs(120));
        assert_eq!(prefetch.delay, Duration::from_secs(20));
        assert_eq!(prefetch.scope, PrefetchScope::All);
    }

    #[test]
    fn prefetch_default() {
        let prefetch = PrefetchConfig::default();
        assert_eq!(
            prefetch.concurrent_blob_count,
            default_prefetch_concurrent_blob_count()
        );
        assert_eq!(
            prefetch.concurrent_request_count,
            default_prefetch_concurrent_request_count()
        );
        assert_eq!(prefetch.request_timeout, default_prefetch_request_timeout());
        assert_eq!(prefetch.delay, default_prefetch_delay());
        assert_eq!(prefetch.scope, PrefetchScope::Auto);
    }

    #[test]
    fn prefetch_scope_accepts_every_spelling() {
        for (yaml, scope) in [
            ("scope: none\n", PrefetchScope::None),
            ("scope: ondemand\n", PrefetchScope::Ondemand),
            ("scope: all\n", PrefetchScope::All),
            ("scope: auto\n", PrefetchScope::Auto),
        ] {
            let prefetch: PrefetchConfig = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(prefetch.scope, scope, "{yaml}");
        }
        for yaml in ["scope: everything\n", "scope: opt\n"] {
            assert!(
                serde_yaml::from_str::<PrefetchConfig>(yaml).is_err(),
                "{yaml}"
            );
        }
    }

    #[test]
    fn registry_addr_is_parsed_as_a_url() {
        let test_cases = vec![
            ("http://127.0.0.1:5000", Some("http://127.0.0.1:5000/")),
            (
                "https://registry-1.docker.io",
                Some("https://registry-1.docker.io/"),
            ),
            (
                "https://registry.example.com/mirror",
                Some("https://registry.example.com/mirror"),
            ),
            ("registry.example.com", None),
        ];

        for (addr, expected) in test_cases {
            let yaml = format!(
                "backend:\n  type: registry\n  config:\n    addr: {addr}\n    repository: library/ubuntu\n"
            );
            let parsed =
                serde_yaml::from_str::<Config>(&yaml)
                    .ok()
                    .map(|config| match config.backend {
                        BackendConfig::Registry(registry) => registry.addr.to_string(),
                        backend => panic!("expected a registry backend, got {backend:?}"),
                    });
            assert_eq!(parsed.as_deref(), expected, "addr={addr}");
        }
    }

    #[test]
    fn prefetch_partial_fields_fall_back_to_defaults() {
        let prefetch: PrefetchConfig = serde_yaml::from_str("scope: none\n").unwrap();
        assert_eq!(prefetch.scope, PrefetchScope::None);
        assert_eq!(
            prefetch.concurrent_blob_count,
            default_prefetch_concurrent_blob_count()
        );
        assert_eq!(
            prefetch.concurrent_request_count,
            default_prefetch_concurrent_request_count()
        );
    }

    #[test]
    fn rejects_unknown_prefetch_key() {
        assert!(serde_yaml::from_str::<PrefetchConfig>("enabled: true\n").is_err());
    }

    #[test]
    fn deserialize_config_correctly() {
        let yaml = r#"
backend:
  type: local
  config:
    dir: /var/lib/nydus/blobs
storage:
  dir: /var/lib/nydus/cache
prefetch:
  concurrent_blob_count: 8
"#;

        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let BackendConfig::Local(local) = &config.backend else {
            panic!("expected a local backend, got {:?}", config.backend);
        };
        assert_eq!(local.dir, Path::new("/var/lib/nydus/blobs"));
        assert_eq!(
            config.storage.dir.as_deref(),
            Some(Path::new("/var/lib/nydus/cache"))
        );
        assert_eq!(config.prefetch.concurrent_blob_count, 8);
    }

    #[test]
    fn prefetch_defaults_when_omitted() {
        let yaml = r#"
backend:
  type: local
  config:
    dir: /blobs
storage:
  dir: /cache
"#;

        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.prefetch.concurrent_blob_count,
            default_prefetch_concurrent_blob_count()
        );
        assert_eq!(
            config.prefetch.concurrent_request_count,
            default_prefetch_concurrent_request_count()
        );
        assert_eq!(config.prefetch.scope, PrefetchScope::Auto);
    }

    #[test]
    fn validate_rejects_out_of_range_fields() {
        let config: Config =
            serde_yaml::from_str("backend:\n  type: local\n  config:\n    dir: /blobs\n").unwrap();
        let registry: BackendConfig = serde_yaml::from_str(
            "type: registry\nconfig:\n  addr: http://127.0.0.1:5000\n  repository: library/ubuntu\n  http:\n    request_timeout: 0s\n",
        )
        .unwrap();

        let test_cases: Vec<(
            Box<dyn Validate>,
            fn(std::result::Result<(), ValidationErrors>),
        )> = vec![
            (Box::new(config.clone()), |result| assert!(result.is_ok())),
            (
                Box::new(Config {
                    backend: registry,
                    ..config.clone()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "backend.http.request_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(Config {
                    prefetch: PrefetchConfig {
                        request_timeout: Duration::ZERO,
                        ..Default::default()
                    },
                    ..config.clone()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "prefetch.request_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(HttpConfig {
                    request_timeout: Duration::ZERO,
                    ..Default::default()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(HttpConfig {
                    request_read_timeout: Duration::ZERO,
                    ..Default::default()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_read_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(Config {
                    prefetch: PrefetchConfig {
                        concurrent_blob_count: 0,
                        ..Default::default()
                    },
                    ..config.clone()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert!(
                        err.starts_with("prefetch.concurrent_blob_count: Validation error: range")
                    );
                },
            ),
            (
                Box::new(Config {
                    prefetch: PrefetchConfig {
                        concurrent_request_count: 0,
                        ..Default::default()
                    },
                    ..config
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert!(err
                        .starts_with("prefetch.concurrent_request_count: Validation error: range"));
                },
            ),
        ];

        for (config, expect) in test_cases {
            expect(config.validate());
        }
    }

    #[cfg(feature = "dragonfly")]
    #[test]
    fn validate_rejects_invalid_dragonfly_fields() {
        let dragonfly: DragonflyConfig =
            serde_yaml::from_str("scheduler_endpoint: http://127.0.0.1:8002\n").unwrap();

        let test_cases: Vec<(
            Box<dyn Validate>,
            fn(std::result::Result<(), ValidationErrors>),
        )> = vec![
            (
                Box::new(dragonfly.clone()),
                |result| assert!(result.is_ok()),
            ),
            (
                Box::new(DragonflyConfig {
                    max_retries: 4,
                    ..dragonfly.clone()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert!(err.starts_with("max_retries: Validation error: range"));
                },
            ),
            (
                Box::new(DragonflyConfig {
                    request_timeout: Duration::ZERO,
                    ..dragonfly.clone()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(DragonflyConfig {
                    request_read_timeout: Duration::ZERO,
                    ..dragonfly
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_read_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(FallbackConfig {
                    request_timeout: Duration::ZERO,
                    ..FallbackConfig::default()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(FallbackConfig {
                    request_read_timeout: Duration::ZERO,
                    ..FallbackConfig::default()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert_eq!(err, "request_read_timeout: must be greater than 0s");
                },
            ),
            (
                Box::new(FallbackConfig {
                    rate_limit: 0,
                    ..FallbackConfig::default()
                }),
                |result| {
                    let err = result.unwrap_err().to_string();
                    assert!(err.starts_with("rate_limit: Validation error: range"));
                },
            ),
        ];

        for (config, expect) in test_cases {
            expect(config.validate());
        }
    }

    #[test]
    fn validate_rejects_a_dragonfly_block_without_the_feature() {
        let dragonfly: DragonflyConfig =
            serde_yaml::from_str("scheduler_endpoint: http://127.0.0.1:8002\n").unwrap();

        let result = dragonfly.validate();

        assert_eq!(result.is_ok(), cfg!(feature = "dragonfly"));
        if let Err(err) = result {
            assert_eq!(
                err.to_string(),
                "scheduler_endpoint: requires a build with the `dragonfly` feature"
            );
        }
    }

    #[test]
    fn load_reads_and_validates_file() {
        let test_cases: Vec<(&str, fn(Result<Config>))> = vec![
            (
                "backend:\n  type: local\n  config:\n    dir: /blobs\nprefetch:\n  concurrent_blob_count: 2\n",
                |result| {
                    let config = result.unwrap();
                    assert_eq!(config.prefetch.concurrent_blob_count, 2);
                },
            ),
            (
                "backend:\n  type: local\n  config:\n    dir: /blobs\nprefetch:\n  concurrent_blob_count: 0\n",
                |result| assert!(matches!(result, Err(Error::InvalidConfig(_)))),
            ),
            ("backend: [", |result| {
                assert!(matches!(result, Err(Error::Context { .. })))
            }),
        ];

        for (content, expect) in test_cases {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(content.as_bytes()).unwrap();
            expect(Config::load(file.path()));
        }
    }

    #[test]
    fn load_reports_missing_file() {
        let err = Config::load(Path::new("/nonexistent/nydus.yaml")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "failed to read config /nonexistent/nydus.yaml"
        );
        assert!(err.io_error().is_some());
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        let yaml = r#"
backend:
  type: local
  config:
    dir: /blobs
storage:
  dir: /cache
junk: 1
"#;

        assert!(serde_yaml::from_str::<Config>(yaml).is_err());
    }

    const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBhjCCASugAwIBAgIUMNliJgii9SrYpkxqWpnEufwCqJkwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNbnlkdXMtdGVzdC1jYTAeFw0yNjA4MTQwNTI1MTJaFw0yNjA4
MTUwNTI1MTJaMBgxFjAUBgNVBAMMDW55ZHVzLXRlc3QtY2EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASlz1ln2JmyEyPwuoG2511q8jCVRzjxoC++PjxeabnX8kIp
5aRORqm8CkbokMUOx+ruhMJH6pi9hl6LFERvlwwzo1MwUTAdBgNVHQ4EFgQUwGYO
6bT2akEE5W747hzi6ladVz8wHwYDVR0jBBgwFoAUwGYO6bT2akEE5W747hzi6lad
Vz8wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAkw7Dc6E8oqmm
tV53OA5UQIvMDO2jdkxiJ7mpQf1l7KkCIQC/ex2sVgEuCUMPo4zDQJLOL29rY5Gt
Y+f+/xlWpHEkSQ==
-----END CERTIFICATE-----
";

    fn tls_config(ca_certs: Vec<PathBuf>) -> TlsConfig {
        TlsConfig {
            ca_certs,
            ..Default::default()
        }
    }

    #[test]
    fn load_ca_certs_der_returns_empty_when_not_configured() {
        assert!(tls_config(Vec::new())
            .load_ca_certs_der()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn load_ca_certs_der_loads_multiple_files_and_bundles() {
        let mut bundle = tempfile::NamedTempFile::new().unwrap();
        write!(bundle, "{TEST_CA_CERT_PEM}{TEST_CA_CERT_PEM}").unwrap();

        let mut extra = tempfile::NamedTempFile::new().unwrap();
        write!(extra, "{TEST_CA_CERT_PEM}").unwrap();

        let certs = tls_config(vec![
            bundle.path().to_path_buf(),
            extra.path().to_path_buf(),
        ])
        .load_ca_certs_der()
        .unwrap();
        assert_eq!(certs.len(), 3);
    }

    #[test]
    fn load_ca_certs_der_rejects_a_missing_or_empty_file() {
        let err = tls_config(vec![PathBuf::from("/nonexistent/ca.pem")])
            .load_ca_certs_der()
            .unwrap_err();
        assert!(err.to_string().contains("failed to read CA cert"));

        let file = tempfile::NamedTempFile::new().unwrap();
        let err = tls_config(vec![file.path().to_path_buf()])
            .load_ca_certs_der()
            .unwrap_err();
        assert!(err.to_string().contains("contains no certificates"));
    }

    #[test]
    fn version_value_parser_references_non_real_values() {
        let parser = VersionValueParser;
        let cmd = clap::Command::new("test_app");
        let value = OsStr::new("false");
        let result = parser.parse_ref(&cmd, None, value);
        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[test]
    fn read_kind_displays_its_label() {
        let test_cases = vec![
            (ReadKind::Ondemand, "ondemand"),
            (ReadKind::Prefetch, "prefetch"),
        ];

        for (kind, expected) in test_cases {
            assert_eq!(kind.to_string(), expected);
        }
    }
}
