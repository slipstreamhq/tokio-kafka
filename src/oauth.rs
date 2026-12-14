//! Native Tokio async OAuth2 / OIDC (`client_credentials`, RFC 6749 §4.4)
//! `SASL/OAUTHBEARER` provider powered by [`cloud_auth_core`].
//!
//! Fetches, caches, validates (RFC 7628), and proactively refreshes bearer tokens
//! on `tokio::spawn` with zeroized secrets and `Send + Sync` handles.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use barnabas_client::sasl::try_oauthbearer_message;
pub use cloud_auth_core::{
    DEFAULT_OIDC_FALLBACK_TTL_SECS, DEFAULT_OIDC_MAX_RESPONSE_BYTES,
    DEFAULT_OIDC_MIN_REFRESH_INTERVAL, DEFAULT_OIDC_REFRESH_RATIO_PERCENT,
    DEFAULT_OIDC_REQUEST_TIMEOUT, OidcClientAuth, OidcConfig,
};
use cloud_auth_core::OidcTokenClient;
use tokio::task::JoinHandle;

use crate::http::TokioHttpAdapter;
use crate::{Credentials, Error, OAuthToken, OAuthTokenProvider, Result};

fn to_kafka_oauth_token(
    src: cloud_auth_core::OAuthToken,
) -> std::result::Result<OAuthToken, String> {
    let mut token = OAuthToken::new(src.access_token.clone());
    for (k, v) in &src.extensions {
        token = token.with_extension(k.clone(), v.clone());
    }
    try_oauthbearer_message(&token).map_err(|err| err.to_string())?;
    Ok(token)
}

/// Guard returned by [`OidcTokenSource::spawn_refresh_loop`] that cancels the
/// background Tokio refresh task cleanly when dropped or awaited via [`Self::stop`].
pub struct OidcRefreshGuard {
    stopped: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for OidcRefreshGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcRefreshGuard")
            .field(
                "active",
                &(!self.stopped.load(Ordering::Relaxed) && self.task.is_some()),
            )
            .finish()
    }
}

impl OidcRefreshGuard {
    /// Stops the background refresh task and awaits its cancellation.
    pub async fn stop(mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for OidcRefreshGuard {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Async Tokio `Send + Sync` OIDC token fetcher and cache for Kafka `SASL/OAUTHBEARER`.
#[derive(Clone, Debug)]
pub struct OidcTokenSource {
    inner: OidcTokenClient<TokioHttpAdapter>,
}

impl OidcTokenSource {
    /// Builds a hardened Tokio HTTPS client for `config` (with redirects disabled)
    /// and fetches the initial bearer token asynchronously.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] if configuration validation, TLS setup, HTTP fetch,
    /// JSON decoding, or RFC 7628 token validation fails.
    pub async fn connect(config: OidcConfig) -> Result<Self> {
        config.validate().map_err(|err| Error::Sasl(err.to_string()))?;
        let http = TokioHttpAdapter::build(config.request_timeout(), config.ca_pem())
            .map_err(Error::Sasl)?;
        Self::connect_with_adapter(config, http).await
    }

    /// Creates an [`OidcTokenSource`] backed by a caller-supplied [`reqwest::Client`]
    /// and fetches the initial bearer token asynchronously.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] on invalid config, HTTP fetch, or RFC 7628 validation failure.
    pub async fn with_client(config: OidcConfig, client: reqwest::Client) -> Result<Self> {
        Self::connect_with_adapter(config, TokioHttpAdapter::new(client)).await
    }

    async fn connect_with_adapter(config: OidcConfig, http: TokioHttpAdapter) -> Result<Self> {
        let inner = OidcTokenClient::connect(config, http)
            .await
            .map_err(|err| Error::Sasl(err.to_string()))?;
        let current = inner
            .current_token()
            .map_err(|err| Error::Sasl(err.to_string()))?;
        let _ = to_kafka_oauth_token(current).map_err(Error::Sasl)?;
        Ok(Self { inner })
    }

    /// Fetches a fresh bearer token asynchronously, validates it against RFC 7628,
    /// updates the cache, and returns its advertised TTL.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] on HTTP, JSON, or RFC 7628 token validation failure.
    pub async fn refresh_now(&self) -> Result<Duration> {
        let ttl = self
            .inner
            .refresh_now()
            .await
            .map_err(|err| Error::Sasl(err.to_string()))?;
        let current = self
            .inner
            .current_token()
            .map_err(|err| Error::Sasl(err.to_string()))?;
        let _ = to_kafka_oauth_token(current).map_err(Error::Sasl)?;
        Ok(ttl)
    }

    /// Returns a Kafka [`Credentials`] handle backed by this source's live token cache.
    #[must_use]
    pub fn credentials(&self) -> Credentials {
        let reader = self.inner.token_reader();
        let provider: OAuthTokenProvider = Arc::new(move || {
            let tok = reader()?;
            to_kafka_oauth_token(tok)
        });
        Credentials::oauthbearer_provider(provider)
    }

    /// Spawns a Tokio background task that proactively refreshes the cached bearer
    /// token before expiration.
    #[must_use]
    pub fn spawn_refresh_loop(&self) -> OidcRefreshGuard {
        let source = self.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_task = Arc::clone(&stopped);

        let task = tokio::spawn(async move {
            let mut consecutive_failures: u32 = 0;
            loop {
                if stopped_task.load(Ordering::SeqCst) {
                    break;
                }
                let sleep_dur = source.inner.next_refresh_delay(consecutive_failures);
                tokio::time::sleep(sleep_dur).await;
                if stopped_task.load(Ordering::SeqCst) {
                    break;
                }
                match source.refresh_now().await {
                    Ok(_) => consecutive_failures = 0,
                    Err(_) => consecutive_failures = consecutive_failures.saturating_add(1),
                }
            }
        });

        OidcRefreshGuard {
            stopped,
            task: Some(task),
        }
    }

    /// Total number of successful token fetches performed by this source.
    #[must_use]
    pub fn token_fetches(&self) -> usize {
        self.inner.token_fetches()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn oidc_rejects_plaintext_http_by_default_and_redacts_secret() {
        let cfg = OidcConfig::new("http://idp.example.com/token", "my-client", "top-secret");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("top-secret"));
        assert!(dbg.contains("redacted"));

        let err = OidcTokenSource::connect(cfg)
            .await
            .expect_err("plain http:// must be rejected by default");
        assert!(matches!(err, Error::Sasl(_)));
    }

    #[tokio::test]
    async fn oidc_fetches_proactively_rotates_and_stops_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = format!(r#"{{"access_token":"tok-v{n}","expires_in":1}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg = OidcConfig::new(format!("http://{addr}/oauth/token"), "svc-a", "s3cr3t")
            .allow_insecure_http(true)
            .with_min_refresh_interval(Duration::from_millis(80));
        let source = OidcTokenSource::connect(cfg).await.expect("initial OIDC fetch");
        assert_eq!(source.token_fetches(), 1);
        let _creds = source.credentials();

        let guard = source.spawn_refresh_loop();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while source.token_fetches() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(source.token_fetches() >= 2);

        guard.stop().await;
        let after_stop = source.token_fetches();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(source.token_fetches(), after_stop);

        server.abort();
    }
}
