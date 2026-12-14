//! Hardened `Send + Sync` Tokio HTTP adapter (`reqwest` + `rustls`/`aws-lc-rs`) bridging
//! [`cloud_auth_core::AuthHttpClient`] and [`schema_registry_core::SchemaRegistryHttpClient`]
//! with redirects disabled, per-request timeouts, custom root CA PEM support, and strict
//! streaming response-size caps.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Method, redirect::Policy};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, RootCertStore};

pub(crate) fn build_http_client(
    timeout: Duration,
    ca_pem: Option<&[u8]>,
) -> std::result::Result<Client, String> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let der = cert.map_err(|err| format!("invalid custom CA PEM certificate: {err}"))?;
            roots
                .add(der)
                .map_err(|err| format!("failed to add custom CA certificate: {err}"))?;
            added += 1;
        }
        if added == 0 {
            return Err(String::from("custom CA PEM bundle contained no certificates"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| format!("TLS protocol version setup failed: {err}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();

    Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .use_preconfigured_tls(tls_cfg)
        .build()
        .map_err(|err| format!("Tokio HTTP client build failed: {err}"))
}

pub(crate) async fn send_bounded(
    client: &Client,
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
    max_response_bytes: usize,
) -> std::result::Result<(u16, Vec<u8>), String> {
    let mut builder = client.request(method, url).timeout(timeout);
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(bytes) = body {
        builder = builder.body(bytes);
    }
    let mut resp = builder.send().await.map_err(|err| err.to_string())?;
    let status = resp.status().as_u16();
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| err.to_string())? {
        if out.len().saturating_add(chunk.len()) > max_response_bytes {
            return Err(format!(
                "HTTP response body exceeded max_response_bytes ({max_response_bytes})"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((status, out))
}

/// Hardened `Send + Sync` Tokio HTTP adapter backed by [`reqwest::Client`].
#[derive(Clone)]
pub struct TokioHttpAdapter {
    client: Client,
}

impl fmt::Debug for TokioHttpAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioHttpAdapter").finish_non_exhaustive()
    }
}

impl TokioHttpAdapter {
    /// Wraps a caller-provided [`reqwest::Client`].
    #[must_use]
    pub const fn new(client: Client) -> Self {
        Self { client }
    }

    /// Builds a hardened [`TokioHttpAdapter`] with redirects disabled, explicit timeout,
    /// and optional custom root CA PEM bundle.
    ///
    /// # Errors
    /// Returns an error string if TLS or HTTP client setup fails.
    pub fn build(timeout: Duration, ca_pem: Option<&[u8]>) -> std::result::Result<Self, String> {
        let client = build_http_client(timeout, ca_pem)?;
        Ok(Self { client })
    }
}

#[cfg(any(feature = "oauth-oidc", feature = "aws-msk-iam"))]
impl cloud_auth_core::AuthHttpClient for TokioHttpAdapter {
    async fn send(
        &self,
        req: cloud_auth_core::AuthHttpRequest,
    ) -> std::result::Result<cloud_auth_core::AuthHttpResponse, String> {
        let method = match req.method {
            cloud_auth_core::HttpMethod::Get => Method::GET,
            cloud_auth_core::HttpMethod::Post => Method::POST,
            cloud_auth_core::HttpMethod::Put => Method::PUT,
        };
        let (status, body) = send_bounded(
            &self.client,
            method,
            &req.url,
            &req.headers,
            req.body.clone(),
            req.timeout,
            req.max_response_bytes,
        )
        .await?;
        Ok(cloud_auth_core::AuthHttpResponse { status, body })
    }
}

#[cfg(feature = "schema-registry")]
impl schema_registry_core::SchemaRegistryHttpClient for TokioHttpAdapter {
    async fn send(
        &self,
        req: schema_registry_core::RegistryHttpRequest,
    ) -> std::result::Result<schema_registry_core::RegistryHttpResponse, String> {
        let method = match req.method {
            schema_registry_core::HttpMethod::Get => Method::GET,
            schema_registry_core::HttpMethod::Post => Method::POST,
            schema_registry_core::HttpMethod::Delete => Method::DELETE,
        };
        let (status, body) = send_bounded(
            &self.client,
            method,
            &req.url,
            &req.headers,
            req.body.clone(),
            req.timeout,
            req.max_response_bytes,
        )
        .await?;
        Ok(schema_registry_core::RegistryHttpResponse { status, body })
    }
}
