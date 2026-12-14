//! Native Tokio `Send + Sync` Confluent / Redpanda / Apicurio Schema Registry
//! client powered by [`schema_registry_core`] and [`reqwest::Client`].

use std::fmt;

use bytes::Bytes;
pub use schema_registry_core::{
    CachedSchema, DEFAULT_SCHEMA_REGISTRY_CACHE_CAPACITY,
    DEFAULT_SCHEMA_REGISTRY_MAX_RESPONSE_BYTES, DEFAULT_SCHEMA_REGISTRY_TIMEOUT, HttpMethod,
    RegisteredSchema, RegistryHttpRequest, RegistryHttpResponse, SCHEMA_REGISTRY_MAGIC_BYTE,
    SchemaReference, SchemaRegistryAuth, SchemaRegistryConfig, SchemaRegistryHttpClient,
    SchemaType, SubjectNameStrategy, decode_protobuf_wire, decode_wire_payload,
    encode_protobuf_wire, encode_wire_payload,
};

use crate::http::TokioHttpAdapter;
use crate::{Error, Result};

fn sr_err(err: impl fmt::Display) -> Error {
    Error::Core(barnabas_core::Error::Codec(err.to_string()))
}

/// Tokio `Send + Sync` Schema Registry client backed by [`schema_registry_core`]
/// and [`reqwest::Client`].
#[derive(Clone, Debug)]
pub struct SchemaRegistryClient {
    inner: schema_registry_core::SchemaRegistryClient<TokioHttpAdapter>,
}

impl SchemaRegistryClient {
    /// Constructs a [`SchemaRegistryClient`] backed by a hardened Tokio HTTP(S)
    /// client (with redirects disabled, timeout, response-size cap, and optional
    /// custom root CA PEM).
    ///
    /// # Errors
    /// Returns [`Error::Core`] if `config` validation or TLS/HTTP client setup fails.
    pub fn connect(config: SchemaRegistryConfig) -> Result<Self> {
        config.validate().map_err(sr_err)?;
        let http = TokioHttpAdapter::build(config.request_timeout(), config.ca_pem())
            .map_err(sr_err)?;
        let inner =
            schema_registry_core::SchemaRegistryClient::with_client(config, http).map_err(sr_err)?;
        Ok(Self { inner })
    }

    /// Constructs a [`SchemaRegistryClient`] using a caller-supplied [`reqwest::Client`].
    ///
    /// # Errors
    /// Returns [`Error::Core`] if `config` validation fails.
    pub fn with_client(config: SchemaRegistryConfig, client: reqwest::Client) -> Result<Self> {
        let inner = schema_registry_core::SchemaRegistryClient::with_client(
            config,
            TokioHttpAdapter::new(client),
        )
        .map_err(sr_err)?;
        Ok(Self { inner })
    }

    /// Registers `schema` under `subject` and returns its global `u32` schema ID.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the registry rejects the schema or HTTP fails.
    pub async fn register_schema(
        &self,
        subject: &str,
        schema: &str,
        schema_type: SchemaType,
        references: &[SchemaReference],
    ) -> Result<u32> {
        self.inner
            .register_schema(subject, schema, schema_type, references)
            .await
            .map_err(sr_err)
    }

    /// Fetches a schema by global `id` (`GET /schemas/ids/{id}`).
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the ID is unknown (`404`) or HTTP fails.
    pub async fn get_schema_by_id(&self, id: u32) -> Result<CachedSchema> {
        self.inner.get_schema_by_id(id).await.map_err(sr_err)
    }

    /// Fetches the latest registered version for `subject`.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if `subject` does not exist or HTTP fails.
    pub async fn get_latest_version(&self, subject: &str) -> Result<RegisteredSchema> {
        self.inner.get_latest_version(subject).await.map_err(sr_err)
    }

    /// Checks whether `schema` is compatible with the latest registered version
    /// of `subject`.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the registry call fails.
    pub async fn check_compatibility(
        &self,
        subject: &str,
        schema: &str,
        schema_type: SchemaType,
        references: &[SchemaReference],
    ) -> Result<bool> {
        self.inner
            .check_compatibility(subject, schema, schema_type, references)
            .await
            .map_err(sr_err)
    }

    /// Lists all active subjects (`GET /subjects`).
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the registry call fails.
    pub async fn list_subjects(&self) -> Result<Vec<String>> {
        self.inner.list_subjects().await.map_err(sr_err)
    }

    /// Soft- or hard-deletes `subject` and evicts matching registration cache entries.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the registry call fails.
    pub async fn delete_subject(&self, subject: &str, permanent: bool) -> Result<Vec<i32>> {
        self.inner
            .delete_subject(subject, permanent)
            .await
            .map_err(sr_err)
    }

    /// Registers `schema` under `subject` and prepends the Confluent 5-byte wire header.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if registration fails.
    pub async fn encode_record(
        &self,
        subject: &str,
        schema_type: SchemaType,
        schema: &str,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.inner
            .encode_record(subject, schema_type, schema, payload)
            .await
            .map_err(sr_err)
    }

    /// Strips the Confluent 5-byte wire header, resolves the schema ID, and
    /// returns `(schema_id, schema, raw_payload)`.
    ///
    /// # Errors
    /// Returns [`Error::Core`] if the wire header is malformed or schema lookup fails.
    pub async fn decode_record<'a>(
        &self,
        wire_bytes: &'a [u8],
    ) -> Result<(u32, CachedSchema, &'a [u8])> {
        self.inner.decode_record(wire_bytes).await.map_err(sr_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tokio_schema_registry_round_trips_and_caches_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, body) = if first_line.starts_with("POST /subjects/orders-value/versions ") {
                        ("200 OK", r#"{"id":77}"#)
                    } else if first_line.starts_with("GET /subjects ") {
                        ("200 OK", r#"["orders-value"]"#)
                    } else {
                        ("404 Not Found", r#"{"error_code":40401}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/vnd.schemaregistry.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let sr = SchemaRegistryClient::connect(SchemaRegistryConfig::new(format!("http://{addr}")))
            .expect("sr");
        let wire = sr
            .encode_record("orders-value", SchemaType::Avro, r#"{"type":"string"}"#, b"hi")
            .await
            .expect("encode");
        let (id, schema, payload) = sr.decode_record(&wire).await.expect("decode cached");
        assert_eq!(id, 77);
        assert_eq!(schema.schema_type, SchemaType::Avro);
        assert_eq!(payload, b"hi");

        let subjects = sr.list_subjects().await.expect("list subjects");
        assert_eq!(subjects, vec!["orders-value"]);

        server.abort();
    }
}
