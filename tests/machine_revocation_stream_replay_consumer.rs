//! Bounded Redis Streams replay/apply tests.
//!
//! The normal tests use only the local runtime and validated events. The
//! ignored test uses a disposable Redis service to prove that a caller can
//! reconnect and resume from the cursor returned by the previous page.

use keylo::machine_connection::{
    MachineConnectionError, MachineConnectionIdentity, MachineConnectionState,
};
use keylo::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use keylo::machine_revocation_stream::{
    apply_page, replay_page, MachineRevocationStreamPage, INITIAL_CURSOR, MACHINE_REVOCATION_STREAM,
};
use redis::{AsyncCommands, Client};
use std::time::Duration;

fn identity(certificate_byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("binding-replay", certificate_byte.to_string().repeat(64))
        .expect("test identity must be valid")
}

fn event(certificate_byte: char, epoch: u64) -> MachineRevocationEvent {
    MachineRevocationEvent::new(certificate_byte.to_string().repeat(64), epoch)
        .expect("test event must be valid")
}

#[test]
fn apply_page_reports_applied_and_stale_events_and_preserves_other_connections() {
    let runtime = MachineConnectionRuntime::new();
    let matching = runtime
        .admit_or_get("replay-matching", identity('a'))
        .expect("matching connection must be admitted");
    let other = runtime
        .admit_or_get("replay-other", identity('b'))
        .expect("other connection must be admitted");
    let request = matching
        .begin_request()
        .expect("matching request must be admitted");
    let page = MachineRevocationStreamPage::from_parts(
        "10-2",
        vec![event('a', 5), event('a', 4), event('a', 5)],
    )
    .expect("page cursor must be valid");

    let report =
        apply_page(&runtime, &page, Duration::from_secs(1)).expect("validated page must apply");
    assert_eq!(report.next_cursor(), "10-2");
    assert_eq!(report.event_count(), 3);
    assert_eq!(report.applied_count(), 1);
    assert_eq!(report.stale_count(), 2);
    assert_eq!(
        runtime.state("replay-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime.state("replay-other").unwrap(),
        MachineConnectionState::Active
    );

    drop(request);
    assert_eq!(
        runtime.state("replay-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    assert!(matches!(
        runtime.admit_or_get("replay-matching-new", identity('a')),
        Err(MachineConnectionRuntimeError::Connection(
            MachineConnectionError::CertificateRevoked
        ))
    ));
    assert!(other.begin_request().is_ok());
}

#[test]
fn apply_empty_page_keeps_the_cursor_and_reports_no_events() {
    let runtime = MachineConnectionRuntime::new();
    let page = MachineRevocationStreamPage::from_parts("25-7", Vec::new())
        .expect("page cursor must be valid");
    let report = apply_page(&runtime, &page, Duration::ZERO).expect("empty page must apply");
    assert_eq!(report.next_cursor(), "25-7");
    assert_eq!(report.event_count(), 0);
    assert_eq!(report.applied_count(), 0);
    assert_eq!(report.stale_count(), 0);
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn replay_page_reconnects_and_resumes_from_the_previous_cursor() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let first_client = Client::open(redis_url.trim()).expect("REDIS_URL must be valid");
    let mut cleanup = first_client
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
        .admit_or_get("replay-redis-matching", identity('c'))
        .expect("matching connection must be admitted");
    let other = runtime
        .admit_or_get("replay-redis-other", identity('d'))
        .expect("other connection must be admitted");
    let request = matching
        .begin_request()
        .expect("matching request must be admitted");

    let first_id = keylo::machine_revocation_stream::append(&first_client, &event('c', 9))
        .await
        .expect("first event should append");
    let first_report = replay_page(
        &first_client,
        &runtime,
        INITIAL_CURSOR,
        16,
        Duration::from_secs(1),
    )
    .await
    .expect("first page should apply");
    assert_eq!(first_report.event_count(), 1);
    assert_eq!(first_report.applied_count(), 1);
    assert_eq!(first_report.stale_count(), 0);
    assert_eq!(first_report.next_cursor(), first_id);
    assert_eq!(
        runtime.state("replay-redis-matching").unwrap(),
        MachineConnectionState::Draining
    );
    drop(first_client);

    let second_client = Client::open(redis_url.trim()).expect("reconnect client should open");
    let duplicate_id = keylo::machine_revocation_stream::append(&second_client, &event('c', 9))
        .await
        .expect("duplicate event should append");
    let stale_id = keylo::machine_revocation_stream::append(&second_client, &event('c', 8))
        .await
        .expect("stale event should append");
    let second_report = replay_page(
        &second_client,
        &runtime,
        first_report.next_cursor(),
        16,
        Duration::ZERO,
    )
    .await
    .expect("replayed page should apply idempotently");
    assert_eq!(second_report.event_count(), 2);
    assert_eq!(second_report.applied_count(), 0);
    assert_eq!(second_report.stale_count(), 2);
    assert_eq!(second_report.next_cursor(), stale_id);
    assert_ne!(duplicate_id, stale_id);
    assert_eq!(
        runtime.state("replay-redis-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime.state("replay-redis-other").unwrap(),
        MachineConnectionState::Active
    );

    drop(request);
    assert_eq!(
        runtime.state("replay-redis-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    assert!(other.begin_request().is_ok());

    let empty_report = replay_page(
        &second_client,
        &runtime,
        second_report.next_cursor(),
        16,
        Duration::ZERO,
    )
    .await
    .expect("empty page should be successful");
    assert_eq!(empty_report.event_count(), 0);
    assert_eq!(empty_report.next_cursor(), second_report.next_cursor());

    let mut cleanup = second_client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept final cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("final stream cleanup should succeed");
}
