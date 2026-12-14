# `tokio-kafka`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.
>
> *Note: `tokio-kafka` is a community Tokio binding maintained under `slipstreamhq` (not an official `tokio-rs` crate).*

Pure-Rust, `Send + Sync`, `#![forbid(unsafe_code)]` Tokio client for Apache Kafka and Redpanda — zero C `librdkafka` or `libkrb5` FFI, powered by the runtime-agnostic sans-IO protocol cores:

- [`barnabas`](https://github.com/slipstreamhq/barnabas) (`barnabas-core` + `barnabas-client`): connection pooling, KIP-227 incremental fetch sessions, pipelined prefetch, idempotent & transactional KIP-360/KIP-447 EOS producers, classic + KIP-848 consumer groups, KIP-345 static membership, KIP-932 Share Groups, KIP-714 OTLP telemetry, SASL (`PLAIN`, `SCRAM-SHA-256/512`, `OAUTHBEARER`, `AWS_MSK_IAM_OAUTHBEARER`), and Admin API.
- [`krb5-gss`](https://github.com/slipstreamhq/krb5-gss) (`gssapi` feature): pure-Rust Kerberos 5 SASL/GSSAPI (RFC 4120 / 4121 / 4752) with zero C FFI.
- [`cloud-auth`](https://github.com/slipstreamhq/cloud-auth) (`oauth-oidc` and `aws-msk-iam` features): RFC 6749 §4.4 OAuth2/OIDC `client_credentials` and full AWS compute credential chain (Static/Env, EKS Pod Identity, ECS Task Role, EKS IRSA STS, EC2 IMDSv2) with `tokio::spawn` proactive background rotation and AWS CRT-verified SigV4 signing (`cloud-auth-sigv4`).
- [`schema-registry`](https://github.com/slipstreamhq/schema-registry) (`schema-registry` feature): Confluent / Redpanda / Apicurio Schema Registry REST client and Avro / JSON Schema / Protobuf wire framing.

---

## Feature Flags

| Feature | Enables |
|---|---|
| *(default)* | Plaintext `Tokio` transport (`TCP_NODELAY`, `SO_KEEPALIVE`), `Consumer`, `Producer`, `Admin`, `ShareConsumer`, SCRAM, PLAIN, static OAuth/MSK IAM |
| `tls` | `TokioTls` (`tokio-rustls` + `rustls` + `webpki-roots`, custom roots, mTLS) + `TlsConsumer`, `TlsProducer`, `TlsAdmin`, `TlsShareConsumer` |
| `gssapi` | Pure-Rust Kerberos 5 SASL/GSSAPI (`krb5-gss`, zero C `libkrb5`) |
| `oauth-oidc` | `OidcTokenSource` (`cloud-auth-core` + `tokio::spawn` proactive token rotation + RFC 7628 validation) |
| `aws-msk-iam` | `AwsMskIamSource` (Static/Env, EKS Pod Identity, ECS Task Role, EKS IRSA STS, EC2 IMDSv2 + `tokio::spawn` rotation) |
| `schema-registry` | `SchemaRegistryClient` (`schema-registry-core` + Confluent 5-byte & Protobuf wire framing) |

---

## Quick Start

```rust
use tokio_kafka::{IsolationLevel, ProducerRecord, StartOffset};

async fn example() -> tokio_kafka::Result<()> {
    let mut producer = tokio_kafka::producer()
        .bootstrap(["localhost:9092"])
        .client_id("my-app")
        .build()
        .await?;

    producer
        .produce("events", ProducerRecord::new(Some(b"k1".as_slice()), Some(b"hello".as_slice())))
        .await?;
    producer.flush().await?;

    let mut consumer = tokio_kafka::consumer()
        .bootstrap(["localhost:9092"])
        .client_id("my-app")
        .isolation(IsolationLevel::ReadCommitted)
        .assign("events", 0, StartOffset::Earliest)
        .build()
        .await?;

    for batch in consumer.poll().await? {
        for record in batch.iter() {
            let _ = (record.key_bytes(), record.value_bytes());
        }
    }
    Ok(())
}
```

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
