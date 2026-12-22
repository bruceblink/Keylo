//! Isolated Redis Streams acceptance for machine certificate revocation replay.
//!
//! Run this test only with `REDIS_URL` pointing to a disposable local Redis
//! container. The service does not start a stream reader by itself; this test
//! owns both runtimes, cursors, and event application.

use keylo::machine_connection::{
    MachineConnectionError, MachineConnectionIdentity, MachineConnectionState,
};
use keylo::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use keylo::machine_revocation_stream::{
    append, read_after, INITIAL_CURSOR, MACHINE_REVOCATION_STREAM,
};
use redis::{AsyncCommands, Client};
use std::time::Duration;

fn identity(certificate_byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("binding-stream", certificate_byte.to_string().repeat(64))
        .expect("test certificate identity must be valid")
}

async fn apply_page(client: &Client, runtime: &MachineConnectionRuntime, cursor: &str) -> String {
    let page = read_after(client, cursor, 16)
        .await
        .expect("stream page should be readable");
    assert!(
        !page.events().is_empty(),
        "the page should contain replay events"
    );
    for event in page.events() {
        runtime
            .apply_revocation_event(event, Duration::from_secs(5))
            .expect("replayed event should apply or remain idempotent");
    }
    page.next_cursor().to_owned()
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn redis_revocation_stream_replays_after_disconnect_and_is_idempotent() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let client = Client::open(redis_url.trim()).expect("REDIS_URL must be a valid Redis URL");
    let mut cleanup_connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept a cleanup connection");
    let _: usize = cleanup_connection
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("stream cleanup should succeed");
    drop(cleanup_connection);

    let first_runtime = MachineConnectionRuntime::new();
    let second_runtime = MachineConnectionRuntime::new();
    let first_matching = first_runtime
        .admit_or_get("stream-first-a", identity('a'))
        .expect("first matching connection should be admitted");
    first_runtime
        .admit_or_get("stream-first-b", identity('b'))
        .expect("first unrelated connection should be admitted");
    let second_matching = second_runtime
        .admit_or_get("stream-second-a", identity('a'))
        .expect("second matching connection should be admitted");
    second_runtime
        .admit_or_get("stream-second-b", identity('b'))
        .expect("second unrelated connection should be admitted");
    let first_lease = first_matching
        .begin_request()
        .expect("first matching connection should hold a request");
    let second_lease = second_matching
        .begin_request()
        .expect("second matching connection should hold a request");

    let first_event =
        MachineRevocationEvent::new("a".repeat(64), 7).expect("first test event should be valid");
    let first_id = append(&client, &first_event)
        .await
        .expect("first event should append");
    assert!(
        first_id.contains('-'),
        "Redis should return a stream entry ID"
    );

    let first_cursor = apply_page(&client, &first_runtime, INITIAL_CURSOR).await;
    let second_cursor = apply_page(&client, &second_runtime, INITIAL_CURSOR).await;
    assert_eq!(
        first_cursor, second_cursor,
        "independent subscribers share a cursor"
    );
    assert_eq!(
        first_runtime.state("stream-first-a").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        second_runtime.state("stream-second-a").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        first_runtime.state("stream-first-b").unwrap(),
        MachineConnectionState::Active
    );
    assert_eq!(
        second_runtime.state("stream-second-b").unwrap(),
        MachineConnectionState::Active
    );

    // The first subscriber is disconnected after recording its cursor. A new
    // client reads both duplicate and stale entries from that cursor.
    let duplicate_id = append(&client, &first_event)
        .await
        .expect("duplicate event should append for replay testing");
    let stale_event =
        MachineRevocationEvent::new("a".repeat(64), 6).expect("stale test event should be valid");
    let stale_id = append(&client, &stale_event)
        .await
        .expect("stale event should append for replay testing");
    assert_ne!(first_id, duplicate_id);
    assert_ne!(duplicate_id, stale_id);

    let reconnect_client =
        Client::open(redis_url.trim()).expect("reconnect Redis URL should produce a new client");
    let replay_cursor = apply_page(&reconnect_client, &first_runtime, &first_cursor).await;
    let second_replay_cursor = apply_page(&client, &second_runtime, &second_cursor).await;
    assert_eq!(replay_cursor, stale_id);
    assert_eq!(second_replay_cursor, stale_id);
    assert_eq!(
        first_runtime.state("stream-first-a").unwrap(),
        MachineConnectionState::Draining,
        "duplicate and stale epochs must not change the draining state"
    );
    assert_eq!(
        second_runtime.state("stream-second-a").unwrap(),
        MachineConnectionState::Draining
    );

    drop(first_lease);
    drop(second_lease);
    assert_eq!(
        first_runtime.state("stream-first-a").unwrap(),
        MachineConnectionState::Revoked
    );
    assert_eq!(
        second_runtime.state("stream-second-a").unwrap(),
        MachineConnectionState::Revoked
    );
    assert!(matches!(
        first_runtime.admit_or_get("stream-first-a-new", identity('a')),
        Err(MachineConnectionRuntimeError::Connection(
            MachineConnectionError::CertificateRevoked
        ))
    ));
    assert!(second_runtime
        .admit_or_get("stream-second-b-new", identity('b'))
        .is_ok());

    let mut cleanup_connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept a final cleanup connection");
    let _: usize = cleanup_connection
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("final stream cleanup should succeed");
}
