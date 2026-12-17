//! Registry authentication: the `WWW-Authenticate` challenge and the header
//! that answers it.
//!
//! ```text
//! GET /v2/org/app/blobs/sha256:9f8e...
//!   └─ 401 WWW-Authenticate:
//!        ├─ Basic realm="..."
//!        │    └─ retry with Authorization: Basic <base64(user:pass)>
//!        └─ Bearer realm="https://auth.example.com/token",service="...",scope="..."
//!             └─ GET realm (with Basic auth if configured) ──▶ cache token ──▶ retry
//! ```

use std::io;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http_auth::ChallengeParser;
use nydus_telemetry::metrics::Metrics;
use parking_lot::RwLock;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::Deserialize;
use url::Url;

use super::transport::Fetcher;

/// The margin before expiry within which a token counts as expired.
const TOKEN_EXPIRY_LEEWAY: Duration = Duration::from_secs(20);

/// The challenge a registry sends in `WWW-Authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Challenge {
    /// A `Basic realm="..."` challenge, answered with the configured credentials.
    Basic,

    /// A `Bearer realm="...",service="...",scope="..."` challenge, answered
    /// with a token fetched from `realm`.
    Bearer {
        /// The token server URL.
        realm: String,

        /// The service the token is for, empty when the registry names none.
        service: String,

        /// The access the token grants, empty when the registry names none.
        scope: String,
    },
}

/// Implements parsing from a `WWW-Authenticate` value.
impl FromStr for Challenge {
    type Err = io::Error;

    /// Parses the challenges in `value`, preferring `Bearer` over `Basic`.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut has_basic = false;
        for challenge in ChallengeParser::new(value) {
            let challenge = challenge
                .map_err(|err| io::Error::other(format!("invalid auth challenge: {err}")))?;

            // Answer a bearer challenge as soon as one appears.
            if challenge.scheme.eq_ignore_ascii_case("Bearer") {
                let mut realm = None;
                let mut service = String::new();
                let mut scope = String::new();
                for (key, param) in &challenge.params {
                    if key.eq_ignore_ascii_case("realm") {
                        realm = Some(param.to_unescaped());
                    } else if key.eq_ignore_ascii_case("service") {
                        service = param.to_unescaped();
                    } else if key.eq_ignore_ascii_case("scope") {
                        scope = param.to_unescaped();
                    }
                }

                let Some(realm) = realm else {
                    return Err(io::Error::other(format!(
                        "bearer challenge without realm: {value}"
                    )));
                };

                return Ok(Self::Bearer {
                    realm,
                    service,
                    scope,
                });
            }

            if challenge.scheme.eq_ignore_ascii_case("Basic") {
                has_basic = true;
            }
        }

        // Fall back to a basic challenge when the list carried one.
        if has_basic {
            return Ok(Self::Basic);
        }

        Err(io::Error::other(format!(
            "unsupported auth challenge: {value}"
        )))
    }
}

/// The header value that authorizes a request, marked sensitive so request
/// logs redact it.
#[derive(Debug, Clone)]
enum Authorization {
    /// The configured basic credentials, which never expire.
    Basic(HeaderValue),

    /// A bearer token provided directly via config, kept until a `401`
    /// invalidates it.
    ProvidedBearer(HeaderValue),

    /// A bearer token issued by a token server in answer to a `Bearer`
    /// challenge.
    IssuedBearer {
        /// The `Bearer ...` header value.
        value: HeaderValue,

        /// The instant the token was issued.
        created_at: Instant,

        /// The lifetime of the token, `None` when the token server omits it.
        expires_in: Option<Duration>,
    },
}

/// Implements the authorization header value.
impl Authorization {
    /// Returns the header value to send.
    fn value(&self) -> &HeaderValue {
        match self {
            Self::Basic(value) | Self::ProvidedBearer(value) | Self::IssuedBearer { value, .. } => {
                value
            }
        }
    }

    /// Returns whether the authorization answers a challenge. A provided bearer
    /// token does not, so `set_basic` leaves it intact.
    fn is_answer(&self) -> bool {
        matches!(self, Self::Basic(_) | Self::IssuedBearer { .. })
    }

    /// Returns whether the authorization is still valid, an issued bearer
    /// token until the leeway before it expires, at most half its lifetime.
    fn is_valid(&self) -> bool {
        match self {
            Self::Basic(_) | Self::ProvidedBearer(_) => true,
            Self::IssuedBearer {
                created_at,
                expires_in,
                ..
            } => expires_in.is_none_or(|expires_in| {
                let leeway = TOKEN_EXPIRY_LEEWAY.min(expires_in / 2);
                created_at.elapsed() + leeway < expires_in
            }),
        }
    }
}

/// The body a token server answers [`Authorizer::fetch_token`] with, either
/// field naming the token.
#[derive(Deserialize)]
struct FetchTokenResponse {
    /// The token, as the distribution spec names it.
    #[serde(default)]
    token: String,

    /// The token, as OAuth2 names it.
    #[serde(default)]
    access_token: String,

    /// The token's lifetime in seconds, when the server says.
    expires_in: Option<u64>,
}

/// Implements the token fetch response.
impl FetchTokenResponse {
    /// Converts the response into the bearer [Authorization] it carries.
    fn into_authorization(self) -> io::Result<Authorization> {
        let token = if self.token.is_empty() {
            self.access_token
        } else {
            self.token
        };

        if token.is_empty() {
            return Err(io::Error::other(
                "empty token from token server".to_string(),
            ));
        }

        if self.expires_in == Some(0) {
            return Err(io::Error::other(
                "invalid expires_in 0 from token server".to_string(),
            ));
        }

        Ok(Authorization::IssuedBearer {
            value: Authorizer::bearer_header(&token)?,
            created_at: Instant::now(),
            expires_in: self.expires_in.map(Duration::from_secs),
        })
    }
}

/// The credentials and active authorization of one registry, updated together
/// under one lock.
///
/// `basic_credentials` holds the static `Basic` credentials used only to answer
/// a `401` challenge (never sent proactively), while `authorization` holds the
/// active `Authorization` header attached to outgoing requests.
///
/// ```text
/// new(basic, bearer)
///   ├─ basic_credentials ◀─ basic (source credentials, never sent until challenged)
///   ├─ authorization     ◀─ ProvidedBearer(bearer) or None
///   └─ generation        ◀─ 0
///
/// authorize (every outgoing request)
///   └─ authorization is Some and valid ──▶ attach Authorization header ──▶ 2xx
///
/// 401 response
///   ├─ invalidate(stale) ──▶ clear authorization when it still matches stale
///   │                        (basic_credentials stays intact)
///   └─ authenticate(challenge)
///        ├─ Basic  ──▶ wrap basic_credentials as Authorization::Basic
///        ├─ Bearer ──▶ fetch token from realm using basic_credentials
///        │             ──▶ wrap as Authorization::IssuedBearer
///        └─ commit into authorization only if generation is unchanged;
///           otherwise retry the handshake with the new credentials
///
/// set_basic(username, password)
///   ├─ unchanged ──▶ no-op (keeps current authorization)
///   └─ changed   ──▶ replace basic_credentials, generation += 1
///                     ├─ authorization is Basic / IssuedBearer ──▶ clear to None
///                     └─ authorization is ProvidedBearer       ──▶ keep intact
/// ```
struct AuthorizerState {
    /// The static `Basic <base64>` credentials from the configured `auth` or
    /// [`Authorizer::set_basic`], never attached directly to outgoing requests
    /// and used only to answer a `401` challenge (`Basic` or `Bearer` token
    /// fetch).
    basic_credentials: Option<HeaderValue>,

    /// The active [`Authorization`] attached to outgoing requests: the
    /// configured bearer token at first, then the confirmed answer to the last
    /// `401` challenge, kept until it expires, a `401` invalidates it, or
    /// credential rotation clears a challenge answer.
    authorization: Option<Authorization>,

    /// The number of times `basic_credentials` was replaced, incremented on
    /// every change so an in-flight handshake started with stale credentials
    /// cannot overwrite `authorization`.
    generation: u64,
}

/// The registry authorizer managing [`AuthorizerState`] and serializing `401`
/// challenge handshakes. No error echoes a credential.
pub(crate) struct Authorizer {
    /// The basic credentials, active authorization and replacement generation.
    state: RwLock<AuthorizerState>,

    /// The lock one handshake holds while it answers a challenge, so a burst
    /// of challenged requests fetches one token and the rest reuse it.
    handshake: tokio::sync::Mutex<()>,

    /// The metrics of the image the authorizer serves.
    metrics: Arc<Metrics>,
}

/// Implements the registry authorizer.
impl Authorizer {
    /// Creates an authorizer with the `base64(user:pass)` credentials `basic`
    /// and the bearer token `bearer`, both validated here. `bearer` is sent
    /// before any challenge, `basic` answers the challenge once a `401`
    /// invalidates it.
    pub(crate) fn new(
        basic: Option<&str>,
        bearer: Option<&str>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Ok(Self {
            state: RwLock::new(AuthorizerState {
                basic_credentials: basic.map(Self::basic_header).transpose()?,
                authorization: bearer
                    .map(Self::bearer_header)
                    .transpose()?
                    .map(Authorization::ProvidedBearer),
                generation: 0,
            }),
            handshake: tokio::sync::Mutex::new(()),
            metrics,
        })
    }

    /// Replaces the basic credentials with `username` and `password` and
    /// forgets a kept answer, so the next challenge is answered with them.
    ///
    /// A `username` holding a colon is `InvalidInput`: the colon ends the
    /// user name of basic credentials, refer to
    /// https://www.rfc-editor.org/rfc/rfc7617#section-2.
    pub(crate) fn set_basic(&self, username: &str, password: &str) -> io::Result<()> {
        if username.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "username holds a colon",
            ));
        }

        let basic_credentials =
            Self::basic_header(&STANDARD.encode(format!("{username}:{password}")))?;

        // The same credentials replace nothing, so a push that repeats them
        // costs the daemon no token.
        let mut state = self.state.write();
        if state.basic_credentials.as_ref() == Some(&basic_credentials) {
            return Ok(());
        }

        state.basic_credentials = Some(basic_credentials);
        state.generation += 1;
        if state
            .authorization
            .as_ref()
            .is_some_and(Authorization::is_answer)
        {
            state.authorization = None;
        }

        Ok(())
    }

    /// Adds the `Authorization` header to `headers` when the configured bearer
    /// token or the answer to a challenge is kept and still valid.
    pub(crate) fn authorize(&self, headers: &mut HeaderMap) {
        if let Some(value) = self
            .state
            .read()
            .authorization
            .as_ref()
            .filter(|authorization| authorization.is_valid())
            .map(|authorization| authorization.value().clone())
        {
            headers.insert(AUTHORIZATION, value);
        }
    }

    /// Forgets the kept answer when it is still `stale`, the one a request was
    /// refused with.
    pub(crate) fn invalidate(&self, stale: &HeaderValue) {
        let mut state = self.state.write();
        if state
            .authorization
            .as_ref()
            .is_some_and(|current| current.value() == stale)
        {
            state.authorization = None;
        }
    }

    /// Answers `challenge` with the basic credentials or a bearer token fetched
    /// through `fetcher`, one handshake at a time, and returns the header
    /// value to send.
    ///
    /// A challenge whose answer a replaced credential outdated meanwhile is
    /// answered again, so the request is never sent without one.
    pub(crate) async fn authenticate(
        &self,
        fetcher: &impl Fetcher,
        challenge: Challenge,
    ) -> io::Result<HeaderValue> {
        let _handshake = self.handshake.lock().await;
        loop {
            // Check and load under the lock the setters bump and replace
            // under, so a replacement lands wholly before or after.
            let (generation, basic_credentials) = {
                let state = self.state.read();
                if let Some(valid) = state.authorization.as_ref().filter(|kept| kept.is_valid()) {
                    return Ok(valid.value().clone());
                }

                (state.generation, state.basic_credentials.clone())
            };

            let result = match &challenge {
                Challenge::Basic => basic_credentials.map(Authorization::Basic).ok_or_else(|| {
                    io::Error::other("registry requires basic-auth credentials".to_string())
                }),
                Challenge::Bearer {
                    realm,
                    service,
                    scope,
                } => {
                    let now = Instant::now();
                    let result = self
                        .fetch_token(fetcher, realm, service, scope, basic_credentials.as_ref())
                        .await;
                    match &result {
                        Ok(_) => self
                            .metrics
                            .backend
                            .collect_fetch_token_finished_metrics(now.elapsed()),
                        Err(_) => self.metrics.backend.collect_fetch_token_failure_metrics(),
                    }

                    result
                }
            };

            let authorization = match result {
                Ok(authorization) => authorization,
                Err(err) => {
                    if self.state.read().generation != generation {
                        continue;
                    }

                    return Err(err);
                }
            };

            let mut state = self.state.write();
            if state.generation == generation {
                let value = authorization.value().clone();
                state.authorization = Some(authorization);
                return Ok(value);
            }
        }
    }

    /// Fetches a bearer token from `realm` through `fetcher`, never Dragonfly,
    /// with `basic_credentials` when configured.
    async fn fetch_token(
        &self,
        fetcher: &impl Fetcher,
        realm: &str,
        service: &str,
        scope: &str,
        basic_credentials: Option<&HeaderValue>,
    ) -> io::Result<Authorization> {
        let mut url = Url::parse(realm)
            .map_err(|err| io::Error::other(format!("invalid realm {realm}: {err}")))?;
        url.query_pairs_mut().extend_pairs(
            [("service", service), ("scope", scope)]
                .into_iter()
                .filter(|(_, value)| !value.is_empty()),
        );

        let mut headers = HeaderMap::new();
        if let Some(basic_credentials) = basic_credentials {
            headers.insert(AUTHORIZATION, basic_credentials.clone());
        }

        let response = fetcher.get(&url, headers).await?;
        if !response.status.is_success() {
            return Err(response.into_io_error().await);
        }

        let body = response.text().await?;
        let token: FetchTokenResponse = serde_json::from_str(&body).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid token response: {err}"),
            )
        })?;

        token.into_authorization()
    }

    /// Parses `encoded`, the config's `base64(user:pass)`, into a sensitive
    /// `Basic ...` header value, or `InvalidInput` when it is not valid.
    fn basic_header(encoded: &str) -> io::Result<HeaderValue> {
        if !STANDARD
            .decode(encoded)
            .is_ok_and(|decoded| decoded.contains(&b':'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "auth is not base64 of user:pass",
            ));
        }

        Self::sensitive_header(&format!("Basic {encoded}"))
    }

    /// Parses a bearer `token` into a sensitive `Bearer ...` header value, or
    /// `InvalidInput` when `token` is empty or cannot be carried in a header.
    fn bearer_header(token: &str) -> io::Result<HeaderValue> {
        if token.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "registry bearer token is empty",
            ));
        }

        Self::sensitive_header(&format!("Bearer {token}"))
    }

    /// Parses `value` into a sensitive header value, or `InvalidInput` when a
    /// header cannot carry it.
    fn sensitive_header(value: &str) -> io::Result<HeaderValue> {
        let mut value: HeaderValue = value.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "credentials contain bytes that are invalid in an HTTP header",
            )
        })?;

        value.set_sensitive(true);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::*;
    use crate::registry::transport::Http;
    use nydus_config::TlsConfig;

    #[test]
    fn from_str_picks_the_challenge_to_answer() {
        let test_cases: Vec<(&str, fn(io::Result<Challenge>))> = vec![
            (
                r#"Bearer realm="https://auth.example.com/token",service="example.com",scope="repository:library/ubuntu:pull,push""#,
                |challenge| {
                    assert_eq!(
                        challenge.unwrap(),
                        Challenge::Bearer {
                            realm: "https://auth.example.com/token".to_string(),
                            service: "example.com".to_string(),
                            scope: "repository:library/ubuntu:pull,push".to_string(),
                        }
                    );
                },
            ),
            (
                r#"bearer realm="https://auth.example.com/token""#,
                |challenge| {
                    assert_eq!(
                        challenge.unwrap(),
                        Challenge::Bearer {
                            realm: "https://auth.example.com/token".to_string(),
                            service: String::new(),
                            scope: String::new(),
                        }
                    );
                },
            ),
            (
                r#"Basic realm="registry", Bearer realm="https://auth.example.com/token""#,
                |challenge| {
                    assert!(matches!(challenge.unwrap(), Challenge::Bearer { .. }));
                },
            ),
            (r#"Basic realm="registry""#, |challenge| {
                assert_eq!(challenge.unwrap(), Challenge::Basic);
            }),
            ("Basic", |challenge| {
                assert_eq!(challenge.unwrap(), Challenge::Basic);
            }),
            (
                r#"Digest realm="registry", Basic realm="registry""#,
                |challenge| {
                    assert_eq!(challenge.unwrap(), Challenge::Basic);
                },
            ),
            (r#"Bearer service="example.com""#, |challenge| {
                assert!(challenge.is_err());
            }),
            (r#"Bearer realm="unterminated"#, |challenge| {
                assert!(challenge.is_err());
            }),
            (r#"Digest realm="registry""#, |challenge| {
                assert!(challenge.is_err());
            }),
        ];

        for (header, assert_fn) in test_cases {
            assert_fn(header.parse());
        }
    }

    #[test]
    fn new_rejects_credentials_a_header_cannot_carry() {
        let test_cases = vec![
            (Some("YWxpY2U6c2VjcmV0"), None, true),
            (Some("bad\nvalue"), None, false),
            (None, Some("xyz"), true),
            (None, Some("bad\nvalue"), false),
        ];

        for (basic, bearer, ok) in test_cases {
            assert_eq!(
                Authorizer::new(basic, bearer, Arc::new(Metrics::new())).is_ok(),
                ok
            );
        }
    }

    #[test]
    fn new_rejects_an_empty_bearer_token() {
        let test_cases = vec!["", "   "];

        for bearer in test_cases {
            assert!(Authorizer::new(None, Some(bearer), Arc::new(Metrics::new())).is_err());
        }
    }

    #[test]
    fn new_rejects_malformed_credentials() {
        let test_cases = vec![
            (Some("Ym9i"), None),
            (Some("Ym9iOmh1bnRlcjI"), None),
            (Some("bob:hunter2"), None),
            (Some(""), None),
            (None, Some("")),
            (None, Some(" ")),
            (None, Some("a\nb")),
        ];

        for (basic, bearer) in test_cases {
            assert_eq!(
                Authorizer::new(basic, bearer, Arc::new(Metrics::new()))
                    .err()
                    .map(|err| err.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{basic:?} {bearer:?}"
            );
        }
    }

    #[test]
    fn new_keeps_rejected_credentials_out_of_the_error() {
        let test_cases = vec![(Some("secret\nvalue"), None), (None, Some("secret\nvalue"))];

        for (basic, bearer) in test_cases {
            let err = Authorizer::new(basic, bearer, Arc::new(Metrics::new()))
                .err()
                .unwrap();
            assert!(!err.to_string().contains("secret"), "{err}");
        }
    }

    #[test]
    fn new_keeps_the_configured_bearer_token_until_it_is_invalidated() {
        let authorizer = Authorizer::new(
            Some("YWxpY2U6c2VjcmV0"),
            Some("xyz"),
            Arc::new(Metrics::new()),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        authorizer.authorize(&mut headers);
        assert_eq!(headers[AUTHORIZATION], "Bearer xyz");
        assert!(headers[AUTHORIZATION].is_sensitive());

        authorizer.invalidate(&HeaderValue::from_static("Bearer xyz"));
        let mut headers = HeaderMap::new();
        authorizer.authorize(&mut headers);
        assert_eq!(headers.get(AUTHORIZATION), None);
    }

    #[test]
    fn basic_marks_the_header_value_sensitive() {
        let header = Authorizer::basic_header("YWxpY2U6c2VjcmV0").unwrap();
        assert!(header.is_sensitive());
        assert_eq!(format!("{header:?}"), "Sensitive");
    }

    #[test]
    fn authorize_adds_the_header_until_the_token_nears_expiry() {
        let issued = |expires_in: u64, age: u64| Authorization::IssuedBearer {
            value: HeaderValue::from_static("Bearer xyz"),
            created_at: Instant::now() - Duration::from_secs(age),
            expires_in: Some(Duration::from_secs(expires_in)),
        };
        let test_cases = vec![
            (
                Authorization::Basic(Authorizer::basic_header("YWxpY2U6c2VjcmV0").unwrap()),
                Some("Basic YWxpY2U6c2VjcmV0"),
            ),
            (
                Authorization::ProvidedBearer(Authorizer::bearer_header("xyz").unwrap()),
                Some("Bearer xyz"),
            ),
            (
                Authorization::IssuedBearer {
                    value: Authorizer::bearer_header("xyz").unwrap(),
                    created_at: Instant::now(),
                    expires_in: None,
                },
                Some("Bearer xyz"),
            ),
            (issued(3600, 0), Some("Bearer xyz")),
            (issued(40, 19), Some("Bearer xyz")),
            (issued(40, 21), None),
            (issued(30, 14), Some("Bearer xyz")),
            (issued(30, 16), None),
            (issued(21, 9), Some("Bearer xyz")),
            (issued(21, 11), None),
            (issued(20, 9), Some("Bearer xyz")),
            (issued(20, 11), None),
            (issued(1, 0), Some("Bearer xyz")),
            (issued(0, 0), None),
        ];

        for (authorization, expected) in test_cases {
            let authorizer = Authorizer::new(None, None, Arc::new(Metrics::new())).unwrap();
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_eq!(headers.get(AUTHORIZATION), None);

            authorizer.state.write().authorization = Some(authorization);
            authorizer.authorize(&mut headers);
            assert_eq!(
                headers.get(AUTHORIZATION),
                expected.map(HeaderValue::from_static).as_ref()
            );
        }
    }

    #[tokio::test]
    async fn authenticate_answers_a_basic_challenge_from_the_config() {
        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let test_cases: Vec<(
            Option<&str>,
            fn(io::Result<HeaderValue>, Option<HeaderValue>),
        )> = vec![
            (Some("YWxpY2U6c2VjcmV0"), |result, header| {
                assert!(result.is_ok());
                assert_eq!(header.unwrap(), "Basic YWxpY2U6c2VjcmV0");
            }),
            (None, |result, header| {
                assert!(result.is_err());
                assert_eq!(header, None);
            }),
        ];

        for (basic, assert_fn) in test_cases {
            let authorizer = Authorizer::new(basic, None, Arc::new(Metrics::new())).unwrap();
            let result = authorizer
                .authenticate(&http_client, Challenge::Basic)
                .await;
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_fn(result, headers.get(AUTHORIZATION).cloned());
        }
    }

    #[tokio::test]
    async fn authenticate_fetches_one_token_for_a_burst_of_challenges() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let realm = format!("http://{}/token", listener.local_addr().unwrap());
        let fetches = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let served = fetches.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let served = served.clone();
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => request.push(byte[0]),
                            _ => return,
                        }
                    }
                    served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    let body = r#"{"token":"abc","expires_in":300}"#;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let metrics = Arc::new(Metrics::new());
        let authorizer = Authorizer::new(None, None, metrics.clone()).unwrap();
        let challenge = || Challenge::Bearer {
            realm: realm.clone(),
            service: String::new(),
            scope: String::new(),
        };

        let (first, second) = tokio::join!(
            authorizer.authenticate(&http_client, challenge()),
            authorizer.authenticate(&http_client, challenge())
        );

        assert!(first.is_ok());
        assert!(second.is_ok());
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
        let mut headers = HeaderMap::new();
        authorizer.authorize(&mut headers);
        assert_eq!(headers[AUTHORIZATION], "Bearer abc");

        let families = metrics.registry().gather();
        assert_eq!(
            families
                .iter()
                .filter(|family| family.get_name() == "nydus_backend_fetch_token_total")
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>(),
            1.0
        );
        assert_eq!(
            families
                .iter()
                .filter(|family| family.get_name() == "nydus_backend_fetch_token_failure_total")
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>(),
            0.0
        );
        assert_eq!(
            families
                .iter()
                .filter(|family| {
                    family.get_name() == "nydus_backend_fetch_token_duration_milliseconds"
                })
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_histogram().get_sample_count())
                .sum::<u64>(),
            1
        );
    }

    #[tokio::test]
    async fn authenticate_counts_failed_bearer_token_fetch() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let realm = format!("http://{}/token", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            0,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let metrics = Arc::new(Metrics::new());
        let authorizer = Authorizer::new(None, None, metrics.clone()).unwrap();
        let result = authorizer
            .authenticate(
                &http_client,
                Challenge::Bearer {
                    realm,
                    service: String::new(),
                    scope: String::new(),
                },
            )
            .await;

        assert!(result.is_err());
        let families = metrics.registry().gather();
        assert_eq!(
            families
                .iter()
                .filter(|family| family.get_name() == "nydus_backend_fetch_token_total")
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>(),
            1.0
        );
        assert_eq!(
            families
                .iter()
                .filter(|family| family.get_name() == "nydus_backend_fetch_token_failure_total")
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>(),
            1.0
        );
        assert_eq!(
            families
                .iter()
                .filter(|family| {
                    family.get_name() == "nydus_backend_fetch_token_duration_milliseconds"
                })
                .flat_map(|family| family.get_metric())
                .map(|metric| metric.get_histogram().get_sample_count())
                .sum::<u64>(),
            0
        );
    }

    #[test]
    fn set_basic_replaces_the_credentials_and_drops_the_kept_answer() {
        let issued = || Authorization::IssuedBearer {
            value: Authorizer::bearer_header("xyz").unwrap(),
            created_at: Instant::now(),
            expires_in: Some(Duration::from_secs(3600)),
        };
        let issued_without_expiry = || Authorization::IssuedBearer {
            value: Authorizer::bearer_header("xyz").unwrap(),
            created_at: Instant::now(),
            expires_in: None,
        };
        let provided = || Authorization::ProvidedBearer(Authorizer::bearer_header("xyz").unwrap());
        let test_cases: Vec<(
            (&str, &str),
            fn() -> Authorization,
            Option<io::ErrorKind>,
            Option<&str>,
            &str,
        )> = vec![
            (
                ("bob", "hunter2"),
                issued,
                None,
                None,
                "Basic Ym9iOmh1bnRlcjI=",
            ),
            (
                ("bob", "hunter2"),
                issued_without_expiry,
                None,
                None,
                "Basic Ym9iOmh1bnRlcjI=",
            ),
            (("bob", ""), issued, None, None, "Basic Ym9iOg=="),
            (("bob", "pa:ss"), issued, None, None, "Basic Ym9iOnBhOnNz"),
            (
                ("alice", "secret"),
                issued,
                None,
                Some("Bearer xyz"),
                "Basic YWxpY2U6c2VjcmV0",
            ),
            (
                ("bob", "hunter2"),
                provided,
                None,
                Some("Bearer xyz"),
                "Basic Ym9iOmh1bnRlcjI=",
            ),
            (
                ("bo:b", "hunter2"),
                issued,
                Some(io::ErrorKind::InvalidInput),
                Some("Bearer xyz"),
                "Basic YWxpY2U6c2VjcmV0",
            ),
        ];

        for (case, ((username, password), initial, err, header, basic)) in
            test_cases.into_iter().enumerate()
        {
            let authorizer =
                Authorizer::new(Some("YWxpY2U6c2VjcmV0"), None, Arc::new(Metrics::new())).unwrap();
            authorizer.state.write().authorization = Some(initial());

            assert_eq!(
                authorizer
                    .set_basic(username, password)
                    .err()
                    .map(|err| err.kind()),
                err,
                "case {case}"
            );
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_eq!(
                headers.get(AUTHORIZATION),
                header.map(HeaderValue::from_static).as_ref(),
                "case {case}"
            );
            assert_eq!(
                authorizer.state.read().basic_credentials.as_ref().unwrap(),
                basic,
                "case {case}"
            );
        }
    }

    #[tokio::test]
    async fn authenticate_answers_a_basic_challenge_with_the_replaced_credentials() {
        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let test_cases = vec![
            (None, "Basic Ym9iOmh1bnRlcjI="),
            (Some("YWxpY2U6c2VjcmV0"), "Basic Ym9iOmh1bnRlcjI="),
        ];

        for (basic, expected) in test_cases {
            let authorizer = Authorizer::new(basic, None, Arc::new(Metrics::new())).unwrap();
            authorizer.set_basic("bob", "hunter2").unwrap();
            authorizer
                .authenticate(&http_client, Challenge::Basic)
                .await
                .unwrap();
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_eq!(headers[AUTHORIZATION], expected);
        }
    }

    #[tokio::test]
    async fn authenticate_answers_again_when_a_credential_is_replaced_meanwhile() {
        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            3,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let test_cases: Vec<(fn(&Authorizer) -> io::Result<()>, &str, Vec<&str>)> = vec![
            (|_| Ok(()), "Bearer abc", vec!["Basic YWxpY2U6c2VjcmV0"]),
            (
                |authorizer| authorizer.set_basic("bob", "hunter2"),
                "Bearer def",
                vec!["Basic YWxpY2U6c2VjcmV0", "Basic Ym9iOmh1bnRlcjI="],
            ),
        ];

        for (replace, expected, fetches) in test_cases {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let realm = format!("http://{}/token", listener.local_addr().unwrap());
            let fetched = std::sync::Arc::new(tokio::sync::Notify::new());
            let (release, released) = std::sync::mpsc::channel::<()>();
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (notify, recorded, count) = (fetched.clone(), requests.clone(), fetches.len());
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                for (i, token) in ["abc", "def"].into_iter().take(count).enumerate() {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8(request).unwrap());
                    if i == 0 {
                        notify.notify_one();
                        released.recv().unwrap();
                    }
                    let body = format!(r#"{{"token":"{token}","expires_in":300}}"#);
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                }
            });
            let authorizer =
                Authorizer::new(Some("YWxpY2U6c2VjcmV0"), None, Arc::new(Metrics::new())).unwrap();
            let challenge = Challenge::Bearer {
                realm,
                service: String::new(),
                scope: String::new(),
            };

            let (sent, ()) =
                tokio::join!(authorizer.authenticate(&http_client, challenge), async {
                    fetched.notified().await;
                    replace(&authorizer).unwrap();
                    release.send(()).unwrap();
                });

            assert_eq!(sent.unwrap(), expected);
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_eq!(headers[AUTHORIZATION], expected);
            let sent_with: Vec<String> = requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| {
                    request
                        .lines()
                        .find_map(|line| {
                            line.split_once(": ")
                                .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                                .map(|(_, value)| value.to_string())
                        })
                        .unwrap()
                })
                .collect();
            assert_eq!(sent_with, fetches, "{expected}");
        }
    }

    #[tokio::test]
    async fn authenticate_retries_a_failed_fetch_when_a_credential_is_replaced_meanwhile() {
        let http_client = Http::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            0,
            None,
            &TlsConfig::default(),
            None,
        )
        .unwrap();
        let test_cases: Vec<(fn(&Authorizer) -> io::Result<()>, Option<&str>, Vec<&str>)> = vec![
            (|_| Ok(()), None, vec!["Basic YWxpY2U6c2VjcmV0"]),
            (
                |authorizer| authorizer.set_basic("bob", "hunter2"),
                Some("Bearer def"),
                vec!["Basic YWxpY2U6c2VjcmV0", "Basic Ym9iOmh1bnRlcjI="],
            ),
        ];

        for (replace, expected, fetches) in test_cases {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let realm = format!("http://{}/token", listener.local_addr().unwrap());
            let fetched = std::sync::Arc::new(tokio::sync::Notify::new());
            let (release, released) = std::sync::mpsc::channel::<()>();
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (notify, recorded, count) = (fetched.clone(), requests.clone(), fetches.len());
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                for i in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8(request).unwrap());
                    if i == 0 {
                        notify.notify_one();
                        released.recv().unwrap();
                        let body = "unauthorized";
                        write!(
                            stream,
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .unwrap();
                    } else {
                        let body = r#"{"token":"def","expires_in":300}"#;
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .unwrap();
                    }
                }
            });
            let authorizer =
                Authorizer::new(Some("YWxpY2U6c2VjcmV0"), None, Arc::new(Metrics::new())).unwrap();
            let challenge = Challenge::Bearer {
                realm,
                service: String::new(),
                scope: String::new(),
            };

            let (sent, ()) =
                tokio::join!(authorizer.authenticate(&http_client, challenge), async {
                    fetched.notified().await;
                    replace(&authorizer).unwrap();
                    release.send(()).unwrap();
                });

            assert_eq!(
                sent.ok(),
                expected.map(HeaderValue::from_static),
                "{expected:?}"
            );
            let mut headers = HeaderMap::new();
            authorizer.authorize(&mut headers);
            assert_eq!(
                headers.get(AUTHORIZATION),
                expected.map(HeaderValue::from_static).as_ref(),
                "{expected:?}"
            );
            let sent_with: Vec<String> = requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| {
                    request
                        .lines()
                        .find_map(|line| {
                            line.split_once(": ")
                                .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                                .map(|(_, value)| value.to_string())
                        })
                        .unwrap()
                })
                .collect();
            assert_eq!(sent_with, fetches, "{expected:?}");
        }
    }

    #[test]
    fn invalidate_forgets_only_the_answer_a_request_was_refused_with() {
        let authorizer = Authorizer::new(None, None, Arc::new(Metrics::new())).unwrap();
        authorizer.state.write().authorization = Some(Authorization::IssuedBearer {
            value: Authorizer::bearer_header("fresh").unwrap(),
            created_at: Instant::now(),
            expires_in: Some(Duration::from_secs(3600)),
        });

        authorizer.invalidate(&HeaderValue::from_static("Bearer stale"));
        let mut headers = HeaderMap::new();
        authorizer.authorize(&mut headers);
        assert_eq!(headers[AUTHORIZATION], "Bearer fresh");

        authorizer.invalidate(&HeaderValue::from_static("Bearer fresh"));
        let mut headers = HeaderMap::new();
        authorizer.authorize(&mut headers);
        assert_eq!(headers.get(AUTHORIZATION), None);
    }

    #[test]
    fn into_authorization_accepts_either_token_field() {
        let test_cases: Vec<(&str, fn(io::Result<Authorization>))> = vec![
            (r#"{"token":"abc","expires_in":300}"#, |authorization| {
                let authorization = authorization.unwrap();
                assert_eq!(authorization.value(), "Bearer abc");
                assert!(authorization.is_answer());
                assert!(matches!(
                    authorization,
                    Authorization::IssuedBearer { expires_in: Some(expires_in), .. }
                        if expires_in == Duration::from_secs(300)
                ));
            }),
            (r#"{"access_token":"abc"}"#, |authorization| {
                let authorization = authorization.unwrap();
                assert_eq!(authorization.value(), "Bearer abc");
                assert!(authorization.is_answer());
                assert!(matches!(
                    authorization,
                    Authorization::IssuedBearer {
                        expires_in: None,
                        ..
                    }
                ));
            }),
            (r#"{"token":"abc","expires_in":1}"#, |authorization| {
                assert!(authorization.unwrap().is_valid());
            }),
            (r#"{"token":"abc","expires_in":0}"#, |authorization| {
                assert!(authorization.is_err());
            }),
            (r#"{"token":"","access_token":""}"#, |authorization| {
                assert!(authorization.is_err());
            }),
        ];

        for (body, assert_fn) in test_cases {
            let response: FetchTokenResponse = serde_json::from_str(body).unwrap();
            assert_fn(response.into_authorization());
        }
    }
}
