//! Pure-Rust, `Send + Sync`, `#![forbid(unsafe_code)]` Tokio client for Apache Kafka
//! and Redpanda powered by [`barnabas_tokio`], [`barnabas_client`], and [`barnabas_core`].
//!
//! Every public handle ([`Cluster`], [`Consumer`], [`Producer`], [`Admin`],
//! [`ShareConsumer`]), optional TLS handle, auth refresher, Schema Registry client,
//! and public async method future is `Send`, so callers can freely pass them across
//! `tokio::spawn` tasks on multi-threaded work-stealing runtimes.
//!
//! # Optional Features
//! - `tls`: Encrypted broker transport via [`tls::TokioTls`] (`barnabas-tokio/tls-aws-lc-rs`).
//! - `gssapi`: Pure-Rust Kerberos 5 SASL/GSSAPI authentication (`krb5-gss`, zero C FFI).
//! - `oauth-oidc`: Async OAuth2 / OIDC `client_credentials` token fetcher & `tokio::spawn`
//!   proactive rotation ([`oauth::OidcTokenSource`]) powered by `cloud-auth-core`.
//! - `aws-msk-iam`: Full AWS compute credential chain (Static/Env, EKS Pod Identity, ECS
//!   Task Role, EKS IRSA STS, EC2 IMDSv2) & proactive rotation ([`aws_iam::AwsMskIamSource`]).
//! - `schema-registry`: Confluent / Redpanda / Apicurio Schema Registry REST client and
//!   wire framing ([`schema_registry::SchemaRegistryClient`]) powered by `schema-registry-core`.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

#[cfg(feature = "aws-msk-iam")]
pub mod aws_iam;
#[cfg(any(
    feature = "oauth-oidc",
    feature = "aws-msk-iam",
    feature = "schema-registry"
))]
pub(crate) mod http;
#[cfg(feature = "oauth-oidc")]
pub mod oauth;
#[cfg(feature = "schema-registry")]
pub mod schema_registry;
#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "aws-msk-iam")]
pub use crate::aws_iam::{
    AwsCredentialsBackend, AwsMskIamConfig, AwsMskIamSource, AwsRefreshGuard,
};
#[cfg(feature = "gssapi")]
pub use barnabas_tokio::{GssapiConfig, GssapiCredentialsSource};
#[cfg(feature = "oauth-oidc")]
pub use crate::oauth::{OidcClientAuth, OidcConfig, OidcRefreshGuard, OidcTokenSource};
#[cfg(feature = "schema-registry")]
pub use crate::schema_registry::{
    CachedSchema, RegisteredSchema, SCHEMA_REGISTRY_MAGIC_BYTE, SchemaReference,
    SchemaRegistryAuth, SchemaRegistryClient, SchemaRegistryConfig, SchemaType,
    SubjectNameStrategy, decode_protobuf_wire, decode_wire_payload, encode_protobuf_wire,
    encode_wire_payload,
};
#[cfg(feature = "tls")]
pub use crate::tls::{
    TlsAdmin, TlsCluster, TlsConsumer, TlsProducer, TlsShareConsumer, TokioTls,
};

pub use barnabas_client::builder::{ConsumerBuilder, ProducerBuilder};
pub use barnabas_client::producer::CompressionCodec;
pub use barnabas_client::{
    AwsCredentials, AwsCredentialsProvider, BrokerInfo, ConsumerGroupProtocol, ConsumerRecords,
    Credentials, EARLIEST, Error, GroupMetadata, LATEST, MskIamConfig, NewTopic, OAuthToken,
    OAuthTokenProvider, ProducerRecord, RebalanceListener, RecordRef, Result, SaslMechanism,
    ShareConsumerBuilder, ShareRecord, StartOffset, TelemetryPushOutcome, TelemetryReporter,
    Transport,
};
pub use barnabas_core::group::{
    Assignment, Assignor, CooperativeStickyAssignor, RangeAssignor, RoundRobinAssignor,
    StickyAssignor, Subscription, TopicPartition,
};
pub use barnabas_core::share::{
    AcknowledgeType, AcquiredRecord, ShareGroupMember, ShareHeartbeatFields, ShareHeartbeatOutcome,
    ShareMemberState,
};
pub use barnabas_core::telemetry::{
    TELEMETRY_COMPRESSION_GZIP, TELEMETRY_COMPRESSION_LZ4, TELEMETRY_COMPRESSION_NONE,
    TELEMETRY_COMPRESSION_SNAPPY, TELEMETRY_COMPRESSION_ZSTD, TelemetryBatchState, TelemetryMetric,
    TelemetryMetricKind, TelemetrySubscription, TelemetryWatermark,
};
pub use barnabas_core::{Disposition, ErrorCode, IsolationLevel, Partitioner, TxnState};
pub use barnabas_tokio::{Admin, Cluster, Consumer, Producer, ShareConsumer, Tokio};

/// Staged [`ConsumerBuilder`] preserving `Send` listener and assignor bounds.
pub type TokioConsumerBuilder<T = Tokio> =
    ConsumerBuilder<T, dyn RebalanceListener + Send, dyn Assignor + Send>;

/// Starts a staged [`TokioConsumerBuilder`] pre-bound to the plaintext [`Tokio`] transport.
#[must_use]
pub fn consumer() -> TokioConsumerBuilder<Tokio> {
    Consumer::builder(Tokio)
}

/// Starts a staged [`ShareConsumerBuilder`] pre-bound to the plaintext [`Tokio`] transport.
#[must_use]
pub fn share_consumer() -> ShareConsumerBuilder<Tokio> {
    ShareConsumer::builder(Tokio)
}

/// Starts a staged [`ProducerBuilder`] pre-bound to the plaintext [`Tokio`] transport.
#[must_use]
pub fn producer() -> ProducerBuilder<Tokio> {
    Producer::builder(Tokio)
}

/// Connects a plaintext [`Admin`] client to `bootstrap` brokers on Tokio.
///
/// # Errors
/// Returns [`Error`] if connecting or negotiating Kafka `ApiVersions` fails.
pub async fn admin(bootstrap: &[String], client_id: &str) -> Result<Admin> {
    Admin::connect(Tokio, bootstrap, client_id).await
}
