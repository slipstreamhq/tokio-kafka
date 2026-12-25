//! TLS over Tokio (`barnabas-tokio/tls-aws-lc-rs`, `rustls` + `aws-lc-rs` + `webpki-roots`),
//! implementing [`barnabas_client::Transport`] with mandatory certificate & hostname verification.

pub use barnabas_tokio::tls::{
    ClientConfig, RootCertStore, TlsAdmin, TlsCluster, TlsConsumer, TlsProducer, TlsShareConsumer,
    TokioTls,
};

use crate::{ProducerBuilder, Result, ShareConsumerBuilder, TokioConsumerBuilder};

/// Starts a staged [`TokioConsumerBuilder`] over the given [`TokioTls`] transport.
#[must_use]
pub fn consumer(tls: TokioTls) -> TokioConsumerBuilder<TokioTls> {
    TlsConsumer::builder(tls)
}

/// Starts a staged [`ShareConsumerBuilder`] over the given [`TokioTls`] transport.
#[must_use]
pub fn share_consumer(tls: TokioTls) -> ShareConsumerBuilder<TokioTls> {
    TlsShareConsumer::builder(tls)
}

/// Starts a staged [`ProducerBuilder`] over the given [`TokioTls`] transport.
#[must_use]
pub fn producer(tls: TokioTls) -> ProducerBuilder<TokioTls> {
    TlsProducer::builder(tls)
}

/// Connects a [`TlsAdmin`] client over the given [`TokioTls`] transport.
///
/// # Errors
/// Returns [`crate::Error`] if connecting or negotiating Kafka `ApiVersions` fails.
pub async fn admin(tls: TokioTls, bootstrap: &[String], client_id: &str) -> Result<TlsAdmin> {
    TlsAdmin::connect(tls, bootstrap, client_id).await
}
