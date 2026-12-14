//! Native Tokio AWS MSK IAM (`AWS_MSK_IAM_OAUTHBEARER`) credential provider
//! powered by [`cloud_auth_core`] and `cloud-auth-sigv4`.
//!
//! Supports the complete AWS compute credential chain (Static/Env, EKS Pod
//! Identity, ECS Task Role, EKS IRSA STS, EC2 IMDSv2) with `tokio::spawn`
//! proactive background rotation and `Send + Sync` handles.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use cloud_auth_core::{
    AwsAuthConfig, AwsCredentials as AuthAwsCredentials, AwsCredentialsBackend,
    DEFAULT_AWS_FALLBACK_TTL_SECS, DEFAULT_AWS_MAX_RESPONSE_BYTES,
    DEFAULT_AWS_MIN_REFRESH_INTERVAL, DEFAULT_AWS_REFRESH_RATIO_PERCENT,
    DEFAULT_AWS_REQUEST_TIMEOUT, DEFAULT_ECS_ENDPOINT, DEFAULT_IMDS_ENDPOINT,
};
use cloud_auth_core::AwsCredentialsClient;
use tokio::task::JoinHandle;

use crate::http::TokioHttpAdapter;
use crate::{AwsCredentials, AwsCredentialsProvider, Credentials, Error, MskIamConfig, Result};

fn to_kafka_aws_creds(src: cloud_auth_core::AwsCredentials) -> AwsCredentials {
    let mut creds = AwsCredentials::new(src.access_key_id.clone(), src.secret_access_key.clone());
    if let Some(ref tok) = src.session_token {
        creds = creds.with_session_token(tok.clone());
    }
    creds
}

/// Guard returned by [`AwsMskIamSource::spawn_refresh_loop`] that cancels the
/// background Tokio refresh task cleanly when dropped or awaited via [`Self::stop`].
pub struct AwsRefreshGuard {
    stopped: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for AwsRefreshGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsRefreshGuard")
            .field(
                "active",
                &(!self.stopped.load(Ordering::Relaxed) && self.task.is_some()),
            )
            .finish()
    }
}

impl AwsRefreshGuard {
    /// Stops the background refresh task and awaits its cancellation.
    pub async fn stop(mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for AwsRefreshGuard {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Configuration for [`AwsMskIamSource`], pairing Kafka [`MskIamConfig`]
/// signing parameters with a [`cloud_auth_core::AwsAuthConfig`].
#[derive(Clone, Debug)]
pub struct AwsMskIamConfig {
    msk: MskIamConfig,
    auth: AwsAuthConfig,
}

impl AwsMskIamConfig {
    /// Creates an explicit [`AwsMskIamConfig`] pairing `msk` signing parameters
    /// with `backend`.
    #[must_use]
    pub fn new(msk: MskIamConfig, backend: AwsCredentialsBackend) -> Self {
        Self {
            msk,
            auth: AwsAuthConfig::new(backend),
        }
    }

    /// Resolves the AWS credential backend from the standard environment / EC2
    /// IMDSv2 chain using `msk.region()` for STS endpoints.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] if no backend is available and EC2 IMDS is disabled.
    pub fn from_env(msk: MskIamConfig) -> Result<Self> {
        let auth = AwsAuthConfig::from_env(Some(msk.region()))
            .map_err(|err| Error::Sasl(err.to_string()))?;
        Ok(Self { msk, auth })
    }

    /// Builds a configuration targeting EC2 IMDSv2 (`http://169.254.169.254`).
    #[must_use]
    pub fn imds_v2(msk: MskIamConfig) -> Self {
        Self {
            msk,
            auth: AwsAuthConfig::imds_v2(),
        }
    }

    /// Sets the per-request HTTP timeout when contacting AWS metadata or STS endpoints.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.auth = self.auth.with_request_timeout(timeout);
        self
    }

    /// Caps the maximum HTTP response body size accepted from metadata or STS endpoints.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.auth = self.auth.with_max_response_bytes(max_bytes);
        self
    }

    /// Sets the proactive refresh ratio as a percentage of credential TTL (clamped to `10..=95`).
    #[must_use]
    pub fn with_refresh_ratio_percent(mut self, percent: u8) -> Self {
        self.auth = self.auth.with_refresh_ratio_percent(percent);
        self
    }

    /// Sets the minimum delay between proactive credential refresh cycles.
    #[must_use]
    pub fn with_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.auth = self.auth.with_min_refresh_interval(interval);
        self
    }

    /// Supplies a custom PEM-encoded root CA bundle (for private STS endpoints or tests).
    #[must_use]
    pub fn with_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.auth = self.auth.with_ca_pem(pem);
        self
    }

    /// Permits plain `http://` STS / non-loopback container URIs (strictly for local tests).
    #[must_use]
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.auth = self.auth.allow_insecure_http(allow);
        self
    }
}

/// Tokio `Send + Sync` AWS credential fetcher, cache, and proactive refresher for
/// Kafka `AWS_MSK_IAM_OAUTHBEARER`.
#[derive(Clone, Debug)]
pub struct AwsMskIamSource {
    msk: MskIamConfig,
    inner: AwsCredentialsClient<TokioHttpAdapter>,
}

impl AwsMskIamSource {
    /// Auto-detects AWS credentials from the standard environment / EC2 IMDSv2
    /// chain and fetches initial credentials over Tokio.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] if no backend is available or initial retrieval fails.
    pub async fn from_env(msk: MskIamConfig) -> Result<Self> {
        let cfg = AwsMskIamConfig::from_env(msk)?;
        Self::connect(cfg).await
    }

    /// Builds a hardened Tokio HTTP(S) client and performs the initial credential
    /// fetch asynchronously.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] if validation, TLS setup, or initial fetch fails.
    pub async fn connect(config: AwsMskIamConfig) -> Result<Self> {
        config
            .auth
            .validate()
            .map_err(|err| Error::Sasl(err.to_string()))?;
        let http = TokioHttpAdapter::build(config.auth.request_timeout(), config.auth.ca_pem())
            .map_err(Error::Sasl)?;
        let inner = AwsCredentialsClient::connect(config.auth, http)
            .await
            .map_err(|err| Error::Sasl(err.to_string()))?;
        Ok(Self {
            msk: config.msk,
            inner,
        })
    }

    /// Creates an [`AwsMskIamSource`] backed by a caller-supplied [`reqwest::Client`]
    /// and performs the initial credential fetch asynchronously.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] on invalid config or initial fetch failure.
    pub async fn with_client(config: AwsMskIamConfig, client: reqwest::Client) -> Result<Self> {
        let inner = AwsCredentialsClient::connect(config.auth, TokioHttpAdapter::new(client))
            .await
            .map_err(|err| Error::Sasl(err.to_string()))?;
        Ok(Self {
            msk: config.msk,
            inner,
        })
    }

    /// Fetches fresh AWS credentials asynchronously and updates the cache.
    ///
    /// # Errors
    /// Returns [`Error::Sasl`] on metadata/STS transport, status, or parse errors.
    pub async fn refresh_now(&self) -> Result<Option<Duration>> {
        self.inner
            .refresh_now()
            .await
            .map_err(|err| Error::Sasl(err.to_string()))
    }

    /// Returns a Kafka [`Credentials`] handle that mints fresh SigV4
    /// `AWS_MSK_IAM_OAUTHBEARER` presigned-URL bearer tokens from the live cache.
    #[must_use]
    pub fn credentials(&self) -> Credentials {
        let reader = self.inner.credentials_reader();
        let provider: AwsCredentialsProvider = Arc::new(move || {
            let creds = reader()?;
            Ok(to_kafka_aws_creds(creds))
        });
        Credentials::aws_msk_iam_provider(self.msk.clone(), provider)
    }

    /// Spawns a Tokio background task that proactively refreshes temporary
    /// credentials before expiration. Returns an idle guard for static credentials.
    #[must_use]
    pub fn spawn_refresh_loop(&self) -> AwsRefreshGuard {
        let stopped = Arc::new(AtomicBool::new(false));
        if self.inner.is_static() {
            return AwsRefreshGuard {
                stopped,
                task: None,
            };
        }

        let source = self.clone();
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

        AwsRefreshGuard {
            stopped,
            task: Some(task),
        }
    }

    /// Total number of successful credential fetches performed by this source.
    #[must_use]
    pub fn credential_fetches(&self) -> usize {
        self.inner.credential_fetches()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    fn future_rfc3339(offset_secs: u64) -> String {
        let target = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + offset_secs;
        let (date, amz) = cloud_auth_core::sigv4::unix_secs_to_amz_date(target);
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &date[0..4],
            &date[4..6],
            &date[6..8],
            &amz[9..11],
            &amz[11..13],
            &amz[13..15]
        )
    }

    #[tokio::test]
    async fn aws_pod_identity_ssrf_guard_rejects_untrusted_http_host() {
        let bad_cfg = AwsMskIamConfig::new(
            MskIamConfig::new("us-east-1"),
            AwsCredentialsBackend::ContainerFull {
                full_uri: String::from("http://evil.example.com/creds"),
                auth_token_file: None,
                auth_token: None,
            },
        );
        assert!(matches!(
            AwsMskIamSource::connect(bad_cfg).await,
            Err(Error::Sasl(_))
        ));
    }

    #[tokio::test]
    async fn aws_imds_v2_fetches_rotates_and_stops_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_srv = Arc::clone(&seq);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seq_conn = Arc::clone(&seq_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let body = if first_line.starts_with("PUT /latest/api/token ") {
                        String::from("imds-tok")
                    } else if first_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ")
                    {
                        String::from("kafka-role\n")
                    } else {
                        let k = seq_conn.fetch_add(1, Ordering::SeqCst) + 1;
                        let exp = future_rfc3339(2);
                        format!(
                            r#"{{"Code":"Success","AccessKeyId":"ASIA{k}","SecretAccessKey":"sec{k}","Token":"tok{k}","Expiration":"{exp}"}}"#
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg = AwsMskIamConfig::new(
            MskIamConfig::new("us-east-1"),
            AwsCredentialsBackend::ImdsV2 {
                endpoint: format!("http://{addr}"),
            },
        )
        .with_refresh_ratio_percent(20)
        .with_min_refresh_interval(Duration::from_millis(80));

        let source = AwsMskIamSource::connect(cfg)
            .await
            .expect("initial IMDSv2 fetch");
        assert_eq!(source.credential_fetches(), 1);
        let _creds = source.credentials();

        let guard = source.spawn_refresh_loop();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while source.credential_fetches() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(source.credential_fetches() >= 2);
        guard.stop().await;

        let after_stop = source.credential_fetches();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(source.credential_fetches(), after_stop);

        server.abort();
    }
}
