//! The direct HTTP transport to the origin registry.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use reqwest::{Certificate, Client};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};
use tracing::debug;
use url::{Position, Url};

use nydus_config::{FallbackConfig, HttpConfig, ProxyConfig, TlsConfig};

use crate::Source;

use crate::registry::response::Response;

use super::middleware::{CircuitBreaker, RateLimit};
use super::Fetcher;

/// The HTTP client of the origin registry.
///
/// ```text
/// GET ──▶ origin ──▶ 2xx / 3xx / 4xx ────────────────────────────────▶ handed back as is
///           │ 429 / 5xx / 408 / transport failure
///           ├─ again, max_retries times, exponential backoff
///           └─ then handed back as is, a transport failure as an error
/// ```
///
/// A proxy that fails to connect is never tried again at once, see
/// [`CircuitBreaker`].
#[derive(Clone)]
pub(crate) struct Http {
    /// The reqwest client wrapped with retry, rate limit, and circuit breaker
    /// middleware.
    client: ClientWithMiddleware,

    /// The per-request timeout, its body included.
    request_timeout: Duration,

    /// The proxy the requests go through.
    proxy: Option<ProxyConfig>,
}

/// Implements the origin HTTP client.
impl Http {
    /// Creates a client, through `proxy` and limited by `rate_limit` when
    /// given.
    pub(crate) fn new(
        request_timeout: Duration,
        request_read_timeout: Duration,
        max_retries: u32,
        proxy: Option<&ProxyConfig>,
        tls: &TlsConfig,
        rate_limit: Option<RateLimit>,
    ) -> io::Result<Self> {
        let client = Self::client(request_read_timeout, proxy, tls)?;
        Ok(Self::from_client(
            client,
            request_timeout,
            max_retries,
            proxy,
            rate_limit,
        ))
    }

    /// Creates the HTTP client and its fallback client. When `proxy` is `None`
    /// and both use the same read timeout, they share one underlying
    /// `reqwest::Client` (TLS root store, DNS resolver, and connection pool).
    pub(crate) fn clients(
        http: &HttpConfig,
        fallback: &FallbackConfig,
        proxy: Option<&ProxyConfig>,
    ) -> io::Result<(Self, Self)> {
        let fallback_rate_limit = Some(RateLimit::new(fallback.rate_limit, Duration::from_secs(1)));
        if proxy.is_none() && fallback.request_read_timeout == http.request_read_timeout {
            let client = Self::client(http.request_read_timeout, None, &http.tls)?;
            let http_client = Self::from_client(
                client.clone(),
                http.request_timeout,
                http.max_retries,
                None,
                None,
            );

            let fallback_http_client = Self::from_client(
                client,
                fallback.request_timeout,
                fallback.max_retries,
                None,
                fallback_rate_limit,
            );

            return Ok((http_client, fallback_http_client));
        }

        let http_client = Self::new(
            http.request_timeout,
            http.request_read_timeout,
            http.max_retries,
            proxy,
            &http.tls,
            None,
        )?;

        let fallback_http_client = Self::new(
            fallback.request_timeout,
            fallback.request_read_timeout,
            fallback.max_retries,
            None,
            &http.tls,
            fallback_rate_limit,
        )?;

        Ok((http_client, fallback_http_client))
    }

    /// Builds a `reqwest::Client` with the TLS root store, DNS resolver,
    /// connection pool, proxy, and read/connect timeout.
    fn client(
        request_read_timeout: Duration,
        proxy: Option<&ProxyConfig>,
        tls: &TlsConfig,
    ) -> io::Result<Client> {
        // Return redirects so the caller caches them, and keep rustls even when
        // another crate enables reqwest's `default-tls`.
        let mut builder = Client::builder()
            .use_rustls_tls()
            .redirect(Policy::none())
            .hickory_dns(true);

        builder = match proxy {
            Some(proxy) => builder.proxy(reqwest::Proxy::all(&proxy.addr).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid proxy addr {}: {err}", proxy.addr),
                )
            })?),
            None => builder.no_proxy(),
        };

        // Bound each wait within a request: for the connection, the response and
        // every part of the body. The overall request timeout is applied per request.
        builder = builder
            .read_timeout(request_read_timeout)
            .connect_timeout(request_read_timeout);

        if tls.skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }

        for cert in tls.load_ca_certs_der().map_err(io::Error::other)? {
            builder = builder
                .add_root_certificate(Certificate::from_der(&cert).map_err(io::Error::other)?);
        }

        builder.build().map_err(io::Error::other)
    }

    /// Wraps an existing `reqwest::Client` with request timeout, retry,
    /// rate-limit, and proxy circuit-breaker middleware.
    fn from_client(
        client: Client,
        request_timeout: Duration,
        max_retries: u32,
        proxy: Option<&ProxyConfig>,
        rate_limit: Option<RateLimit>,
    ) -> Self {
        let retry_policy = ExponentialBackoff::builder().build_with_max_retries(max_retries);
        let mut client = ClientBuilder::new(client)
            .with(RetryTransientMiddleware::new_with_policy(retry_policy));

        if let Some(rate_limit) = rate_limit {
            client = client.with(rate_limit);
        }

        if let Some(proxy) = proxy {
            client = client.with(CircuitBreaker::new(&proxy.addr));
        }

        Self {
            client: client.build(),
            request_timeout,
            proxy: proxy.cloned(),
        }
    }

    /// Converts the reqwest answer to a `GET` into a response.
    fn response(result: reqwest_middleware::Result<reqwest::Response>) -> io::Result<Response> {
        result
            .map(|response| Response {
                status: response.status(),
                headers: response.headers().clone(),
                body: response.bytes_stream().map_err(io::Error::other).boxed(),
                fallback: Arc::default(),
            })
            .map_err(io::Error::other)
    }
}

/// Implements the fetcher over the origin HTTP client.
#[async_trait]
impl Fetcher for Http {
    /// Returns the `source` label of the reads, `http_proxy` through a proxy.
    fn source(&self) -> Source {
        match &self.proxy {
            Some(_) => Source::HttpProxy,
            None => Source::Http,
        }
    }

    /// Sends the `GET` of an on-demand read, the body left streaming.
    async fn get(&self, url: &Url, headers: HeaderMap) -> io::Result<Response> {
        let now = Instant::now();
        let result = Self::response(
            self.client
                .get(url.clone())
                .timeout(self.request_timeout)
                .headers(headers)
                .send()
                .await,
        );

        let url = &url[..Position::AfterPath];
        match &result {
            Ok(response) => debug!(
                "GET {url} (ondemand) from the origin returned {} in {:?}",
                response.status,
                now.elapsed()
            ),
            Err(err) => debug!(
                "GET {url} (ondemand) from the origin failed in {:?}: {err}",
                now.elapsed()
            ),
        }

        result
    }

    /// Sends the `GET` of a prefetch read, the body left streaming.
    async fn prefetch(&self, url: &Url, headers: HeaderMap) -> io::Result<Response> {
        let now = Instant::now();
        let result = Self::response(
            self.client
                .get(url.clone())
                .timeout(self.request_timeout)
                .headers(headers)
                .send()
                .await,
        );

        let url = &url[..Position::AfterPath];
        match &result {
            Ok(response) => debug!(
                "GET {url} (prefetch) from the origin returned {} in {:?}",
                response.status,
                now.elapsed()
            ),
            Err(err) => debug!(
                "GET {url} (prefetch) from the origin failed in {:?}: {err}",
                now.elapsed()
            ),
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::CertifiedKey;
    use std::fs;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio_rustls::rustls::crypto::ring;
    use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    #[cfg(feature = "dragonfly")]
    #[test]
    fn new_accepts_an_optional_rate_limit() {
        let tls = TlsConfig::default();
        assert!(Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &tls,
            None,
        )
        .is_ok());
        assert!(Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &tls,
            Some(RateLimit::new(10, Duration::from_secs(1))),
        )
        .is_ok());
    }

    async fn start_https_server(cert: CertifiedKey) -> String {
        let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    while stream.read_line(&mut line).await.unwrap() > 2 {
                        line.clear();
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                });
            }
        });

        format!("https://{addr}/")
    }

    #[tokio::test]
    async fn new_trusts_the_ca_cert_or_skips_verification() {
        let dir = tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let wrong_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let ca_cert = dir.path().join("ca.pem");
        let wrong_ca_cert = dir.path().join("wrong_ca.pem");
        fs::write(&ca_cert, cert.cert.pem()).unwrap();
        fs::write(&wrong_ca_cert, wrong_cert.cert.pem()).unwrap();
        let test_cases = vec![
            (false, vec![ca_cert.clone()], true),
            (false, vec![wrong_ca_cert.clone(), ca_cert], true),
            (false, vec![wrong_ca_cert], false),
            (false, Vec::new(), false),
            (true, Vec::new(), true),
        ];

        let url = start_https_server(cert).await.parse().unwrap();
        for (skip_verify, ca_certs, expected) in test_cases {
            let http = Http::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
                0,
                None,
                &TlsConfig {
                    skip_verify,
                    ca_certs,
                },
                None,
            )
            .unwrap();
            assert_eq!(http.get(&url, HeaderMap::new()).await.is_ok(), expected);
        }
    }

    #[tokio::test]
    async fn clients_enforce_independent_request_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                    let _ = stream.flush().await;
                });
            }
        });

        let http = HttpConfig {
            request_timeout: Duration::from_secs(2),
            request_read_timeout: Duration::from_secs(5),
            max_retries: 0,
            ..Default::default()
        };
        let fallback = FallbackConfig {
            request_timeout: Duration::from_millis(40),
            request_read_timeout: Duration::from_secs(5),
            max_retries: 0,
            rate_limit: 10,
        };
        let (slow_timeout, fast_timeout) = Http::clients(&http, &fallback, None).unwrap();
        let url: Url = format!("http://{addr}/").parse().unwrap();

        assert!(fast_timeout.get(&url, HeaderMap::new()).await.is_err());
        assert!(slow_timeout.get(&url, HeaderMap::new()).await.is_ok());
    }
}
