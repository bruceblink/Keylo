//! Local multi-instance Redis Streams revocation matrix.
//!
//! Each consumer owns an independent Redis client, runtime, and cursor. The
//! ignored test proves that one stream event is applied by both instances and
//! that reconnecting from the last cursor does not skip or duplicate state.

use keylo::machine_connection::{MachineConnectionIdentity, MachineConnectionState};
use keylo::machine_connection_runtime::{MachineConnectionRuntime, MachineRevocationEvent};
use keylo::machine_revocation_stream::{
    append, MachineRevocationStreamConsumer, INITIAL_CURSOR, MACHINE_REVOCATION_STREAM,
};
use redis::{AsyncCommands, Client};
use std::time::{Duration, Instant};

fn identity(binding: &str, byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new(binding, byte.to_string().repeat(64))
        .expect("test identity must be valid")
}

fn event(byte: char, epoch: u64) -> MachineRevocationEvent {
    MachineRevocationEvent::new(byte.to_string().repeat(64), epoch)
        .expect("test event must be valid")
}

#[test]
fn multi_instance_matrix_uses_independent_cursor_contract() {
    let client = Client::open("redis://127.0.0.1:1/").expect("client URL must parse");
    let runtime = MachineConnectionRuntime::new();
    assert!(MachineRevocationStreamConsumer::new(
        client,
        runtime,
        "0-0",
        1,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .is_ok());
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn redis_stream_propagates_revocation_to_two_instances_and_reconnects() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let client_a = Client::open(redis_url.trim()).expect("first Redis client must be valid");
    let client_b = Client::open(redis_url.trim()).expect("second Redis client must be valid");
    let mut cleanup = client_a
        .get_multiplexed_async_connection()
        .await
        .expect("Redis must accept cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("stream cleanup must succeed");
    drop(cleanup);

    let runtime_a = MachineConnectionRuntime::new();
    let runtime_b = MachineConnectionRuntime::new();
    let matching_a = runtime_a
        .admit_or_get(
            "multi-instance-a-matching",
            identity("multi-instance-binding", 'a'),
        )
        .expect("instance A matching connection must be admitted");
    let matching_b = runtime_b
        .admit_or_get(
            "multi-instance-b-matching",
            identity("multi-instance-binding", 'a'),
        )
        .expect("instance B matching connection must be admitted");
    runtime_a
        .admit_or_get(
            "multi-instance-a-other",
            identity("multi-instance-binding", 'b'),
        )
        .expect("instance A unrelated connection must be admitted");
    runtime_b
        .admit_or_get(
            "multi-instance-b-other",
            identity("multi-instance-binding", 'b'),
        )
        .expect("instance B unrelated connection must be admitted");
    let lease_a = matching_a
        .begin_request()
        .expect("instance A request lease must be admitted");
    let lease_b = matching_b
        .begin_request()
        .expect("instance B request lease must be admitted");

    let mut consumer_a = MachineRevocationStreamConsumer::new(
        client_a.clone(),
        runtime_a.clone(),
        INITIAL_CURSOR,
        16,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .expect("instance A consumer must be valid");
    let mut consumer_b = MachineRevocationStreamConsumer::new(
        client_b.clone(),
        runtime_b.clone(),
        INITIAL_CURSOR,
        16,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .expect("instance B consumer must be valid");

    let first_id = append(&client_a, &event('a', 11))
        .await
        .expect("revocation event must append");
    let started = Instant::now();
    let (first_a, first_b) = tokio::join!(consumer_a.poll_once(), consumer_b.poll_once());
    let first_a = first_a.expect("instance A must apply the first event");
    let first_b = first_b.expect("instance B must apply the first event");
    eprintln!(
        "multi_instance_propagation_ms={}",
        started.elapsed().as_secs_f64() * 1000.0
    );
    for report in [&first_a, &first_b] {
        assert_eq!(report.next_cursor(), first_id);
        assert_eq!(report.event_count(), 1);
        assert_eq!(report.applied_count(), 1);
        assert_eq!(report.stale_count(), 0);
    }
    assert_eq!(consumer_a.cursor(), consumer_b.cursor());
    assert_eq!(
        runtime_a.state("multi-instance-a-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime_b.state("multi-instance-b-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime_a.state("multi-instance-a-other").unwrap(),
        MachineConnectionState::Active
    );
    assert_eq!(
        runtime_b.state("multi-instance-b-other").unwrap(),
        MachineConnectionState::Active
    );

    let duplicate_id = append(&client_a, &event('a', 11))
        .await
        .expect("duplicate event must append");
    let stale_id = append(&client_a, &event('a', 10))
        .await
        .expect("stale event must append");
    let (second_a, second_b) = tokio::join!(consumer_a.poll_once(), consumer_b.poll_once());
    let second_a = second_a.expect("instance A duplicate page must apply idempotently");
    let second_b = second_b.expect("instance B duplicate page must apply idempotently");
    for report in [&second_a, &second_b] {
        assert_eq!(report.next_cursor(), stale_id);
        assert_eq!(report.event_count(), 2);
        assert_eq!(report.applied_count(), 0);
        assert_eq!(report.stale_count(), 2);
    }
    assert_ne!(duplicate_id, stale_id);

    let saved_cursor = consumer_a.cursor().to_owned();
    drop(consumer_a);
    drop(client_a);
    let reconnect_client = Client::open(redis_url.trim()).expect("reconnect client must be valid");
    let reconnect_runtime = MachineConnectionRuntime::new();
    let mut reconnect_consumer = MachineRevocationStreamConsumer::new(
        reconnect_client.clone(),
        reconnect_runtime,
        &saved_cursor,
        16,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .expect("reconnect consumer must be valid");
    let empty = reconnect_consumer
        .poll_once()
        .await
        .expect("reconnect from the saved cursor must succeed");
    assert_eq!(empty.next_cursor(), saved_cursor);
    assert_eq!(empty.event_count(), 0);
    assert_eq!(reconnect_consumer.cursor(), saved_cursor);

    drop(lease_a);
    drop(lease_b);
    assert_eq!(
        runtime_a.state("multi-instance-a-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    assert_eq!(
        runtime_b.state("multi-instance-b-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    drop(consumer_b);
    drop(reconnect_consumer);

    let mut cleanup = reconnect_client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis must accept final cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("final stream cleanup must succeed");
}
