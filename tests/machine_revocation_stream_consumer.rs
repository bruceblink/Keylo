//! Explicit Tokio consumer tests for Redis Streams machine revocation events.
//!
//! The consumer is never started by library initialization. Tests create it,
//! drive one page or cancellation explicitly, and retain the last successful
//! cursor when Redis is unavailable.

use keylo::machine_connection::{MachineConnectionIdentity, MachineConnectionState};
use keylo::machine_connection_runtime::{MachineConnectionRuntime, MachineRevocationEvent};
use keylo::machine_revocation_stream::{
    append, MachineRevocationStreamConsumer, MachineRevocationStreamError, INITIAL_CURSOR,
    MACHINE_REVOCATION_STREAM, MAX_READ_COUNT,
};
use redis::{AsyncCommands, Client};
use std::time::Duration;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

fn identity(byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("binding-consumer", byte.to_string().repeat(64))
        .expect("test identity must be valid")
}

fn event(byte: char, epoch: u64) -> MachineRevocationEvent {
    MachineRevocationEvent::new(byte.to_string().repeat(64), epoch)
        .expect("test event must be valid")
}

#[test]
fn consumer_constructor_validates_cursor_count_and_poll_interval() {
    let client = Client::open("redis://127.0.0.1:1/").expect("client URL must parse");
    let runtime = MachineConnectionRuntime::new();
    assert!(matches!(
        MachineRevocationStreamConsumer::new(
            client.clone(),
            runtime.clone(),
            "bad-cursor",
            1,
            Duration::ZERO,
            Duration::from_millis(1),
        ),
        Err(MachineRevocationStreamError::InvalidCursor)
    ));
    assert!(matches!(
        MachineRevocationStreamConsumer::new(
            client.clone(),
            runtime.clone(),
            INITIAL_CURSOR,
            0,
            Duration::ZERO,
            Duration::from_millis(1),
        ),
        Err(MachineRevocationStreamError::InvalidCount)
    ));
    assert!(matches!(
        MachineRevocationStreamConsumer::new(
            client.clone(),
            runtime.clone(),
            INITIAL_CURSOR,
            MAX_READ_COUNT + 1,
            Duration::ZERO,
            Duration::from_millis(1),
        ),
        Err(MachineRevocationStreamError::InvalidCount)
    ));
    assert!(matches!(
        MachineRevocationStreamConsumer::new(
            client,
            runtime,
            INITIAL_CURSOR,
            1,
            Duration::ZERO,
            Duration::ZERO,
        ),
        Err(MachineRevocationStreamError::InvalidPollInterval)
    ));
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn consumer_polls_replays_and_cancels_with_a_stable_cursor() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let client = Client::open(redis_url.trim()).expect("REDIS_URL must be valid");
    let mut cleanup = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("stream cleanup should succeed");
    drop(cleanup);

    let runtime = MachineConnectionRuntime::new();
    let matching = runtime
        .admit_or_get("consumer-matching", identity('a'))
        .expect("matching connection must be admitted");
    let request = matching
        .begin_request()
        .expect("matching request must be admitted");
    let mut consumer = MachineRevocationStreamConsumer::new(
        client.clone(),
        runtime.clone(),
        INITIAL_CURSOR,
        16,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .expect("consumer configuration must be valid");

    let first_id = append(&client, &event('a', 5))
        .await
        .expect("first event should append");
    let first = consumer.poll_once().await.expect("first page should apply");
    assert_eq!(first.next_cursor(), first_id);
    assert_eq!(first.event_count(), 1);
    assert_eq!(first.applied_count(), 1);
    assert_eq!(first.stale_count(), 0);
    assert_eq!(consumer.cursor(), first_id);
    assert_eq!(
        runtime.state("consumer-matching").unwrap(),
        MachineConnectionState::Draining
    );

    let duplicate_id = append(&client, &event('a', 5))
        .await
        .expect("duplicate event should append");
    let stale_id = append(&client, &event('a', 4))
        .await
        .expect("stale event should append");
    let second = consumer
        .poll_once()
        .await
        .expect("duplicate and stale events should be idempotent");
    assert_eq!(second.next_cursor(), stale_id);
    assert_eq!(second.event_count(), 2);
    assert_eq!(second.applied_count(), 0);
    assert_eq!(second.stale_count(), 2);
    assert_ne!(duplicate_id, stale_id);

    let empty = consumer
        .poll_once()
        .await
        .expect("empty page should be successful");
    assert_eq!(empty.event_count(), 0);
    assert_eq!(empty.next_cursor(), stale_id);

    let saved_cursor = consumer.cursor().to_owned();
    let unavailable_client =
        Client::open("redis://127.0.0.1:1/").expect("unavailable client URL must parse");
    let mut unavailable = MachineRevocationStreamConsumer::new(
        unavailable_client,
        runtime.clone(),
        &saved_cursor,
        16,
        Duration::ZERO,
        Duration::from_millis(1),
    )
    .expect("unavailable consumer configuration must be valid");
    let unavailable_result = timeout(Duration::from_secs(2), unavailable.poll_once())
        .await
        .expect("unavailable Redis must fail within the test budget");
    assert!(matches!(
        unavailable_result,
        Err(MachineRevocationStreamError::Redis(_))
    ));
    assert_eq!(unavailable.cursor(), saved_cursor);

    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let summary = consumer
        .run_until_cancel(&cancellation)
        .await
        .expect("already-cancelled consumer should return its report");
    assert_eq!(summary.next_cursor(), saved_cursor);
    assert_eq!(summary.page_count(), 0);
    assert_eq!(summary.event_count(), 0);
    assert_eq!(summary.applied_count(), 0);
    assert_eq!(summary.stale_count(), 0);

    drop(request);
    assert_eq!(
        runtime.state("consumer-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    let mut cleanup = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept final cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("final stream cleanup should succeed");
}
