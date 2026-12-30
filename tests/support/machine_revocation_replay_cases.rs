//! PostgreSQL publication order and independent replay acceptance.

use super::*;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and OpenSSL; use scripts/machine_revocation_outbox_acceptance.sh"]
async fn late_commit_is_published_after_an_earlier_visible_event() {
    use keylo::machine_revocation_stream::{read_after, INITIAL_CURSOR};

    let pool = db::init_db_pool(&database_fixture_url()).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (first, _) = fixture.leaf(
        "first",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/first",
    );
    let (second, _) = fixture.leaf(
        "second",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/second",
    );
    seed_fixture(&pool, &first, "/workload/first").await;
    seed_fixture(&pool, &second, "/workload/second").await;
    let fingerprint = |cert: &Path| hex::encode(Sha256::digest(pem_certificates(cert)[0].as_ref()));
    let first_fingerprint = fingerprint(&first);
    let second_fingerprint = fingerprint(&second);
    let first_binding = db::lookup_active_machine_certificate_binding(&pool, &first_fingerprint)
        .await
        .unwrap()
        .unwrap();
    let second_binding = db::lookup_active_machine_certificate_binding(&pool, &second_fingerprint)
        .await
        .unwrap()
        .unwrap();

    let mut late = pool.begin().await.unwrap();
    db::set_global_scope(&mut late).await.unwrap();
    sqlx::query("UPDATE machine_certificate_bindings SET status = 'revoked' WHERE id = $1")
        .bind(&first_binding.id)
        .execute(&mut *late)
        .await
        .unwrap();
    let first_id: i64 =
        sqlx::query_scalar("SELECT id FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(&first_binding.id)
            .fetch_one(&mut *late)
            .await
            .unwrap();
    assert!(
        db::revoke_machine_certificate_binding(&pool, &second_binding.id, None)
            .await
            .unwrap()
    );
    assert!(keylo::machine_revocation_outbox::publish_one(&pool)
        .await
        .unwrap());
    let visible = read_after(&pool, INITIAL_CURSOR, 256).await.unwrap();
    assert!(visible
        .events()
        .iter()
        .any(|event| event.certificate_sha256() == second_fingerprint));
    assert!(!visible
        .events()
        .iter()
        .any(|event| event.certificate_sha256() == first_fingerprint));
    let second_id: i64 =
        sqlx::query_scalar("SELECT id FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(&second_binding.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        first_id < second_id,
        "the late transaction must have the lower outbox id"
    );
    late.commit().await.unwrap();
    assert!(keylo::machine_revocation_outbox::publish_one(&pool)
        .await
        .unwrap());
    let resumed = read_after(&pool, visible.next_cursor(), 256).await.unwrap();
    assert!(resumed.next_cursor() > visible.next_cursor());
    let event = resumed
        .events()
        .iter()
        .find(|event| event.certificate_sha256() == first_fingerprint)
        .expect("late commit must remain visible after the previous cursor");
    assert_eq!(event.epoch(), first_id as u64);
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and OpenSSL; use scripts/machine_revocation_outbox_acceptance.sh"]
async fn independent_consumers_resume_and_restart_from_the_durable_stream() {
    use keylo::{
        machine_connection::{MachineConnectionIdentity, MachineConnectionState},
        machine_connection_runtime::MachineConnectionRuntime,
        machine_revocation_stream::{MachineRevocationStreamConsumer, INITIAL_CURSOR},
    };

    let pool = db::init_db_pool(&database_fixture_url()).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (certificate, _) = fixture.leaf(
        "client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/consumer",
    );
    seed_fixture(&pool, &certificate, "/workload/consumer").await;
    let fingerprint = hex::encode(Sha256::digest(pem_certificates(&certificate)[0].as_ref()));
    let binding = db::lookup_active_machine_certificate_binding(&pool, &fingerprint)
        .await
        .unwrap()
        .unwrap();
    let a = MachineConnectionRuntime::new();
    let b = MachineConnectionRuntime::new();
    let identity = MachineConnectionIdentity::new(&binding.id, &fingerprint).unwrap();
    a.admit_or_get("a", identity.clone()).unwrap();
    b.admit_or_get("b", identity).unwrap();
    let make_consumer = |runtime: MachineConnectionRuntime, cursor| {
        MachineRevocationStreamConsumer::new(
            pool.clone(),
            runtime,
            cursor,
            64,
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .unwrap()
    };
    let mut consumer_a = make_consumer(a.clone(), INITIAL_CURSOR);
    let mut consumer_b = make_consumer(b.clone(), INITIAL_CURSOR);
    consumer_a.poll_once().await.unwrap();
    consumer_b.poll_once().await.unwrap();
    let previous = consumer_b.cursor();
    assert!(
        db::revoke_machine_certificate_binding(&pool, &binding.id, None)
            .await
            .unwrap()
    );
    assert!(keylo::machine_revocation_outbox::publish_one(&pool)
        .await
        .unwrap());
    assert!(consumer_a.poll_once().await.unwrap().applied_count() >= 1);
    assert_eq!(b.state("b").unwrap(), MachineConnectionState::Active);
    drop(consumer_b);
    let mut resumed = make_consumer(b.clone(), previous);
    assert!(resumed.poll_once().await.unwrap().applied_count() >= 1);
    assert_eq!(a.state("a").unwrap(), MachineConnectionState::Revoked);
    assert_eq!(b.state("b").unwrap(), MachineConnectionState::Revoked);
    let mut restarted = make_consumer(b, INITIAL_CURSOR);
    assert!(restarted.poll_once().await.unwrap().stale_count() >= 1);
}
