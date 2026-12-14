//! Compile-time and runtime `Send` proofs for `tokio-kafka`.
//!
//! `barnabas-client`, `cloud-auth-core`, and `schema-registry-core` carry zero
//! runtime-specific `Send` bounds so Glommio bindings stay `!Send` thread-per-core.
//! On `tokio-kafka`, every public handle, value type, staged builder, optional TLS /
//! auth / Schema Registry type, and public async method future MUST be `Send` so
//! callers can freely pass them to `tokio::spawn` on multi-threaded runtimes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use barnabas_client::group::{ClassicProtocol, GroupProtocol};
use tokio_kafka::{
    Admin, Assignor, BrokerInfo, Cluster, CompressionCodec, Consumer, ConsumerRecords, Credentials,
    Disposition, EARLIEST, Error, ErrorCode, GroupMetadata, IsolationLevel, NewTopic, Partitioner,
    Producer, ProducerRecord, RangeAssignor, RecordRef, SaslMechanism, ShareConsumer, StartOffset,
    Tokio, TopicPartition, Transport as _,
};

fn assert_send<T: Send>() {}
fn assert_val_send<T: Send>(_: &T) {}
fn assert_future_send<F: Future + Send>(_: F) {}

#[test]
fn all_public_types_are_send() {
    assert_send::<Tokio>();
    assert_send::<Cluster>();
    assert_send::<Consumer>();
    assert_send::<Producer>();
    assert_send::<Admin>();
    assert_send::<ShareConsumer>();
    assert_send::<ConsumerRecords>();
    assert_send::<ProducerRecord>();
    assert_send::<Error>();
    assert_send::<BrokerInfo>();
    assert_send::<GroupMetadata>();
    assert_send::<NewTopic>();
    assert_send::<Credentials>();
    assert_send::<SaslMechanism>();
    assert_send::<StartOffset>();
    assert_send::<CompressionCodec>();
    assert_send::<Disposition>();
    assert_send::<ErrorCode>();
    assert_send::<IsolationLevel>();
    assert_send::<Partitioner>();
    assert_send::<ClassicProtocol<dyn Assignor + Send>>();
}

#[cfg(feature = "tls")]
#[test]
fn all_tls_public_types_are_send() {
    use tokio_kafka::tls::{
        ClientConfig, RootCertStore, TlsAdmin, TlsCluster, TlsConsumer, TlsProducer,
        TlsShareConsumer, TokioTls,
    };

    assert_send::<TokioTls>();
    assert_send::<TlsCluster>();
    assert_send::<TlsConsumer>();
    assert_send::<TlsProducer>();
    assert_send::<TlsAdmin>();
    assert_send::<TlsShareConsumer>();
    assert_send::<ClientConfig>();
    assert_send::<RootCertStore>();
}

#[cfg(feature = "oauth-oidc")]
#[test]
fn all_oauth_oidc_types_and_futures_are_send() {
    use tokio_kafka::{OidcConfig, OidcRefreshGuard, OidcTokenSource};

    assert_send::<OidcConfig>();
    assert_send::<OidcTokenSource>();
    assert_send::<OidcRefreshGuard>();

    fn check(src: &OidcTokenSource, guard: OidcRefreshGuard, cfg: OidcConfig) {
        assert_future_send(OidcTokenSource::connect(cfg));
        assert_future_send(src.refresh_now());
        assert_future_send(guard.stop());
    }
    let _ = check;
}

#[cfg(feature = "aws-msk-iam")]
#[test]
fn all_aws_msk_iam_types_and_futures_are_send() {
    use tokio_kafka::{AwsMskIamConfig, AwsMskIamSource, AwsRefreshGuard, MskIamConfig};

    assert_send::<AwsMskIamConfig>();
    assert_send::<AwsMskIamSource>();
    assert_send::<AwsRefreshGuard>();

    fn check(src: &AwsMskIamSource, guard: AwsRefreshGuard, cfg: AwsMskIamConfig) {
        assert_future_send(AwsMskIamSource::from_env(MskIamConfig::new("us-east-1")));
        assert_future_send(AwsMskIamSource::connect(cfg));
        assert_future_send(src.refresh_now());
        assert_future_send(guard.stop());
    }
    let _ = check;
}

#[cfg(feature = "schema-registry")]
#[test]
fn all_schema_registry_types_and_futures_are_send() {
    use tokio_kafka::{SchemaRegistryClient, SchemaRegistryConfig, SchemaType};

    assert_send::<SchemaRegistryConfig>();
    assert_send::<SchemaRegistryClient>();

    fn check(sr: &SchemaRegistryClient) {
        assert_future_send(sr.register_schema("s", "{}", SchemaType::Avro, &[]));
        assert_future_send(sr.get_schema_by_id(1));
        assert_future_send(sr.get_latest_version("s"));
        assert_future_send(sr.check_compatibility("s", "{}", SchemaType::Avro, &[]));
        assert_future_send(sr.list_subjects());
        assert_future_send(sr.delete_subject("s", false));
        assert_future_send(sr.encode_record("s", SchemaType::Avro, "{}", b"hi"));
        assert_future_send(sr.decode_record(b"\0\0\0\0\x01hi"));
    }
    let _ = check;
}

#[test]
fn all_plain_async_methods_are_send() {
    fn check_transport(
        t: &Tokio,
        s: &mut tokio::net::TcpStream,
        buf: &mut [u8],
        rx: &mut bytes::BytesMut,
    ) {
        assert_future_send(t.connect("127.0.0.1:9092"));
        assert_future_send(Tokio::read(s, buf));
        assert_future_send(Tokio::read_into(s, rx, 4096));
        assert_future_send(Tokio::write_all(s, b"hi"));
        assert_future_send(Tokio::sleep(Duration::from_millis(1)));
    }

    fn check_cluster(cluster: &mut Cluster, addrs: &[String]) {
        assert_future_send(Cluster::connect(Tokio, addrs, "id"));
        assert_future_send(Cluster::connect_with_credentials(
            Tokio,
            addrs,
            "id",
            Some(Credentials::scram_sha256("u", "p")),
        ));
        assert_future_send(cluster.refresh_metadata("t"));
        assert_future_send(cluster.refresh_if_stale("t"));
        assert_future_send(cluster.refresh_cluster());
        assert_future_send(cluster.controller_addr());
        assert_future_send(cluster.leader_addr("t", 0));
        assert_future_send(cluster.partition_count("t"));
    }

    fn check_consumer(consumer: &mut Consumer, addrs: &[String], rec: &RecordRef<'_>) {
        let builder = tokio_kafka::consumer()
            .bootstrap(["127.0.0.1:9092"])
            .client_id("id")
            .assign("t", 0, StartOffset::Earliest)
            .max_partition_bytes(1024 * 1024)
            .max_response_bytes(4 * 1024 * 1024)
            .min_bytes(1);
        assert_val_send(&builder);
        assert_future_send(builder.build());

        consumer.set_max_partition_bytes(1024 * 1024);
        consumer.set_max_response_bytes(4 * 1024 * 1024);
        consumer.set_min_bytes(1);
        let _: Option<&[u8]> = rec.key_bytes();
        let _: Option<&[u8]> = rec.value_bytes();

        assert_future_send(Consumer::new(
            Tokio,
            addrs,
            "id",
            IsolationLevel::ReadCommitted,
        ));
        assert_future_send(Consumer::for_partition(
            Tokio,
            addrs,
            "id",
            "t",
            0,
            EARLIEST,
            IsolationLevel::ReadCommitted,
        ));
        assert_future_send(consumer.assign("t", 0, EARLIEST));
        assert_future_send(consumer.partition_count("t"));
        assert_future_send(consumer.subscribe(
            "g",
            vec!["t".to_owned()],
            Box::new(RangeAssignor),
            EARLIEST,
        ));
        assert_future_send(consumer.heartbeat());
        assert_future_send(consumer.unsubscribe());
        assert_future_send(consumer.commit());
        assert_future_send(consumer.list_offset("t", 0, EARLIEST));
        assert_future_send(consumer.end_offsets(&[TopicPartition::new("t", 0)]));
        assert_future_send(consumer.beginning_offsets(&[TopicPartition::new("t", 0)]));
        assert_future_send(consumer.offsets_for_times(&[(TopicPartition::new("t", 0), 0)]));
        assert_future_send(consumer.lag());
        assert_future_send(consumer.committed(&[TopicPartition::new("t", 0)]));
        assert_future_send(consumer.poll());
    }

    fn check_share_consumer(sc: &mut ShareConsumer) {
        let builder = tokio_kafka::share_consumer()
            .bootstrap(["127.0.0.1:9092"])
            .client_id("id")
            .group_id("sg")
            .subscribe(["t"]);
        assert_val_send(&builder);
        assert_future_send(builder.build());
        assert_future_send(sc.poll());
        assert_future_send(sc.commit_sync());
        assert_future_send(sc.close());
    }

    fn check_producer(
        producer: &mut Producer,
        addrs: &[String],
        recs: &[ProducerRecord],
        offsets: &BTreeMap<TopicPartition, i64>,
        meta: &GroupMetadata,
    ) {
        let builder = tokio_kafka::producer()
            .bootstrap(["127.0.0.1:9092"])
            .client_id("id")
            .compression(CompressionCodec::Lz4)
            .max_in_flight(5);
        assert_val_send(&builder);
        assert_future_send(builder.build());

        assert_future_send(Producer::idempotent(Tokio, addrs, "id"));
        assert_future_send(Producer::transactional(Tokio, addrs, "id", "tid"));
        assert_future_send(producer.commit_transaction());
        assert_future_send(producer.abort_transaction());
        assert_future_send(producer.send_offsets_to_transaction(offsets, meta));
        assert_future_send(producer.send("t", 0, recs));
        assert_future_send(producer.enqueue("t", 0, recs));
        assert_future_send(producer.produce("t", ProducerRecord::new(None, None)));
        assert_future_send(producer.produce_to("t", 0, ProducerRecord::new(None, None)));
        assert_future_send(producer.tick());
        assert_future_send(producer.flush());
        assert_future_send(producer.send_keyed("t", recs));
        assert_future_send(producer.partition_for("t", Some(b"k")));
    }

    fn check_admin(admin: &mut Admin, addrs: &[String]) {
        assert_future_send(tokio_kafka::admin(addrs, "id"));
        assert_future_send(Admin::connect_with_credentials(Tokio, addrs, "id", None));
        assert_future_send(admin.create_topics(&[NewTopic::new("t", 1, 1)]));
        assert_future_send(admin.delete_topics(&["t".to_owned()]));
        assert_future_send(admin.create_partitions("t", 2));
        assert_future_send(admin.describe_cluster());
        assert_future_send(admin.describe_topic_config("t"));
        assert_future_send(admin.delete_records(&[(TopicPartition::new("t", 0), 1)]));
    }

    fn check_group_protocol(
        proto: &mut ClassicProtocol<dyn Assignor + Send>,
        cluster: &mut Cluster,
        offsets: &BTreeMap<TopicPartition, i64>,
    ) {
        assert_future_send(GroupProtocol::advance(proto, cluster));
        assert_future_send(GroupProtocol::leave(proto, cluster));
        assert_future_send(GroupProtocol::commit(proto, cluster, offsets));
        assert_future_send(GroupProtocol::committed(
            proto,
            cluster,
            &[TopicPartition::new("t", 0)],
        ));
    }

    let _ = (
        check_transport,
        check_cluster,
        check_consumer,
        check_share_consumer,
        check_producer,
        check_admin,
        check_group_protocol,
    );
}

#[cfg(feature = "tls")]
#[test]
fn all_tls_async_methods_are_send() {
    use tokio_kafka::tls::{
        TlsAdmin, TlsCluster, TlsConsumer, TlsProducer, TlsShareConsumer, TokioTls,
    };

    fn check_tls(
        cluster: &mut TlsCluster,
        consumer: &mut TlsConsumer,
        share: &mut TlsShareConsumer,
        producer: &mut TlsProducer,
        admin: &mut TlsAdmin,
        addrs: &[String],
    ) {
        assert_future_send(TlsCluster::connect(TokioTls::new(), addrs, "id"));
        assert_future_send(cluster.refresh_cluster());
        assert_future_send(consumer.poll());
        assert_future_send(share.poll());
        assert_future_send(producer.flush());
        assert_future_send(admin.describe_cluster());
    }
    let _ = check_tls;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handles_spawn_cleanly_on_multi_thread_runtime() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let closed_addr = listener.local_addr().expect("local_addr").to_string();
    drop(listener);

    let a = closed_addr.clone();
    let cluster_task = tokio::spawn(async move {
        Cluster::connect_with_credentials(
            Tokio,
            &[a],
            "spawn-check",
            Some(Credentials::plain("u", "p")),
        )
        .await
    });
    let a = closed_addr.clone();
    let consumer_task = tokio::spawn(async move {
        tokio_kafka::consumer()
            .bootstrap([a])
            .client_id("spawn-check")
            .build()
            .await
    });
    let a = closed_addr.clone();
    let share_task = tokio::spawn(async move {
        tokio_kafka::share_consumer()
            .bootstrap([a])
            .client_id("spawn-check")
            .group_id("sg")
            .subscribe(["t"])
            .build()
            .await
    });
    let a = closed_addr.clone();
    let producer_task = tokio::spawn(async move {
        tokio_kafka::producer()
            .bootstrap([a])
            .client_id("spawn-check")
            .build()
            .await
    });
    let a = closed_addr.clone();
    let admin_task = tokio::spawn(async move { tokio_kafka::admin(&[a], "spawn-check").await });

    assert!(matches!(
        cluster_task.await.expect("join"),
        Err(Error::Sasl(_))
    ));
    assert!(consumer_task.await.expect("join").is_err());
    assert!(share_task.await.expect("join").is_err());
    assert!(producer_task.await.expect("join").is_err());
    assert!(admin_task.await.expect("join").is_err());
}
