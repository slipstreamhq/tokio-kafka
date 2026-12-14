//! Pure-Rust, `Send + Sync`, `#![forbid(unsafe_code)]` Tokio client for Apache Kafka
//! and Redpanda powered by [`barnabas_client`] and [`barnabas_core`].
//!
//! Every public handle ([`Cluster`], [`Consumer`], [`Producer`], [`Admin`],
//! [`ShareConsumer`]), optional TLS handle, auth refresher, Schema Registry client,
//! and public async method future is `Send`, so callers can freely pass them across
//! `tokio::spawn` tasks on multi-threaded work-stealing runtimes.
//!
//! # Optional Features
//! - `tls`: Encrypted broker transport via [`tls::TokioTls`] (`tokio-rustls` + `rustls`).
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

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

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
pub use barnabas_client::{GssapiConfig, GssapiCredentialsSource};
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

const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Plaintext Tokio [`Transport`] selector.
///
/// Configures outbound TCP sockets with `TCP_NODELAY` and `SO_KEEPALIVE` immediately
/// after connecting.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tokio;

impl Transport for Tokio {
    type Stream = TcpStream;

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(KEEPALIVE_TIME)
            .with_interval(KEEPALIVE_INTERVAL);
        socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive)?;
        Ok(stream)
    }

    async fn read(stream: &mut Self::Stream, buf: &mut [u8]) -> io::Result<usize> {
        stream.read(buf).await
    }

    async fn read_into(
        stream: &mut Self::Stream,
        buf: &mut bytes::BytesMut,
        max_bytes: usize,
    ) -> io::Result<usize> {
        if max_bytes == 0 {
            return Ok(0);
        }
        if buf.len().checked_add(max_bytes).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read_into length overflow",
            ));
        }
        buf.reserve(max_bytes);
        stream
            .read_buf(&mut bytes::BufMut::limit(buf, max_bytes))
            .await
    }

    async fn write_all(stream: &mut Self::Stream, buf: &[u8]) -> io::Result<()> {
        stream.write_all(buf).await
    }

    async fn sleep(dur: Duration) {
        tokio::time::sleep(dur).await;
    }
}

/// A cluster metadata & RPC handle on Tokio (`Send`).
pub type Cluster = barnabas_client::Cluster<Tokio>;

/// An assign-only or group consumer on Tokio (`Send`).
pub type Consumer = barnabas_client::Consumer<
    Tokio,
    dyn RebalanceListener + Send,
    dyn Assignor + Send,
>;

/// An idempotent, optionally transactional producer on Tokio (`Send`).
pub type Producer = barnabas_client::Producer<Tokio>;

/// A Kafka/Redpanda admin client on Tokio (`Send`).
pub type Admin = barnabas_client::Admin<Tokio>;

/// A KIP-932 Share Group competing-consumer queue client on Tokio (`Send`).
pub type ShareConsumer = barnabas_client::ShareConsumer<Tokio>;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn sleep_repoll_does_not_leak_wakers() {
        let w1 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker1 = Waker::from(Arc::clone(&w1));
        let mut cx1 = Context::from_waker(&waker1);

        let mut sleep = Box::pin(Tokio::sleep(Duration::from_secs(60)));
        for _ in 0..200 {
            assert_eq!(Pin::as_mut(&mut sleep).poll(&mut cx1), Poll::Pending);
        }
        assert_eq!(Arc::strong_count(&w1), 3);

        let w2 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker2 = Waker::from(Arc::clone(&w2));
        let mut cx2 = Context::from_waker(&waker2);
        for _ in 0..50 {
            assert_eq!(Pin::as_mut(&mut sleep).poll(&mut cx2), Poll::Pending);
        }
        assert_eq!(Arc::strong_count(&w1), 2);
        assert_eq!(Arc::strong_count(&w2), 3);

        drop(sleep);
        assert_eq!(Arc::strong_count(&w1), 2);
        assert_eq!(Arc::strong_count(&w2), 2);
        assert_eq!(w1.0.load(Ordering::Relaxed), 0);
        assert_eq!(w2.0.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn sleep_zero_and_short_durations_behave() {
        Tokio::sleep(Duration::ZERO).await;
        Tokio::sleep(Duration::from_millis(5)).await;
    }

    #[tokio::test]
    async fn connect_preserves_connection_refused_error_kind() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let closed_addr = listener.local_addr().expect("local_addr");
        drop(listener);

        let err = Tokio
            .connect(&closed_addr.to_string())
            .await
            .expect_err("connect to closed port must fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn connect_sets_nodelay_keepalive_and_round_trips() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.expect("read_exact");
            stream.write_all(&buf).await.expect("write_all");
        });

        let mut client = Tokio.connect(&addr.to_string()).await.expect("connect");
        assert!(client.nodelay().expect("nodelay"));
        assert!(socket2::SockRef::from(&client).keepalive().expect("keepalive"));

        Tokio::write_all(&mut client, b"hello")
            .await
            .expect("write_all");
        let mut reply = [0u8; 5];
        let mut got = 0;
        while got < reply.len() {
            let n = Tokio::read(&mut client, &mut reply[got..])
                .await
                .expect("read");
            assert!(n > 0);
            got += n;
        }
        assert_eq!(&reply, b"hello");

        server.await.expect("server task");
    }

    #[tokio::test]
    async fn transport_reports_unencrypted_and_refuses_sasl_plain_and_oauthbearer() {
        assert!(!Tokio.is_encrypted());
        let plain_err = Cluster::connect_with_credentials(
            Tokio,
            &["127.0.0.1:1".to_owned()],
            "plain-check",
            Some(Credentials::plain("alice", "secret")),
        )
        .await
        .err()
        .expect("SASL/PLAIN must be rejected on unencrypted Tokio");
        assert!(matches!(plain_err, Error::Sasl(_)));

        let oauth_err = Cluster::connect_with_credentials(
            Tokio,
            &["127.0.0.1:1".to_owned()],
            "oauth-check",
            Some(Credentials::oauthbearer("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0.")),
        )
        .await
        .err()
        .expect("SASL/OAUTHBEARER must be rejected on unencrypted Tokio");
        assert!(matches!(oauth_err, Error::Sasl(_)));
    }

    #[tokio::test]
    async fn read_into_respects_max_bytes_handles_partial_eof_and_cancellation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            s.set_nodelay(true).expect("nodelay");
            s.write_all(b"abcdefghij").await.expect("write 1");
            rx.await.expect("signal");
            s.write_all(b"XYZ").await.expect("write 2");
            s.shutdown().await.expect("shutdown");
        });

        let mut client = Tokio.connect(&addr.to_string()).await.expect("connect");
        let mut buf = bytes::BytesMut::from(&b"PRE:"[..]);
        buf.reserve(1024);

        assert_eq!(
            Tokio::read_into(&mut client, &mut buf, 0)
                .await
                .expect("zero read"),
            0
        );
        assert_eq!(
            Tokio::read_into(&mut client, &mut buf, usize::MAX)
                .await
                .expect_err("length overflow must error")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(&buf[..], b"PRE:");

        while buf.len() < 4 + 10 {
            let n = Tokio::read_into(&mut client, &mut buf, 4)
                .await
                .expect("capped read");
            assert!((1..=4).contains(&n));
        }
        assert_eq!(&buf[..], b"PRE:abcdefghij");

        let len_before = buf.len();
        let waker = Waker::from(Arc::new(CountingWaker(AtomicUsize::new(0))));
        let mut cx = Context::from_waker(&waker);
        {
            let mut fut = Box::pin(Tokio::read_into(&mut client, &mut buf, 64));
            assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));
        }
        assert_eq!(buf.len(), len_before);
        assert_eq!(&buf[..], b"PRE:abcdefghij");

        tx.send(()).expect("send signal");
        while buf.len() < len_before + 3 {
            let n = Tokio::read_into(&mut client, &mut buf, 64)
                .await
                .expect("post-cancel read");
            assert!(n > 0);
        }
        assert_eq!(&buf[..], b"PRE:abcdefghijXYZ");
        assert_eq!(
            Tokio::read_into(&mut client, &mut buf, 64)
                .await
                .expect("eof read"),
            0
        );
        assert_eq!(&buf[..], b"PRE:abcdefghijXYZ");

        server.await.expect("server task");
    }
}
