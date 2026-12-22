//! Redis Streams transport fault and boundary acceptance.
//!
//! The integration test is ignored by default. Run it with `REDIS_URL` set to
//! a disposable local Redis container. It records local operation durations,
//! but it does not define the service latency thresholds from the plan.

use keylo::machine_connection::{MachineConnectionIdentity, MachineConnectionState};
use keylo::machine_connection_runtime::{MachineConnectionRuntime, MachineRevocationEvent};
use keylo::machine_revocation_stream::{
    append, read_after, replay_page, MachineRevocationStreamError, MachineRevocationStreamPage,
    INITIAL_CURSOR, MACHINE_REVOCATION_STREAM,
};
use redis::{AsyncCommands, Client};
use std::time::{Duration, Instant};
use tokio::time::timeout;

fn identity(byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("binding-redis-fault", byte.to_string().repeat(64))
        .expect("test identity must be valid")
}

fn event(byte: char, epoch: u64) -> MachineRevocationEvent {
    MachineRevocationEvent::new(byte.to_string().repeat(64), epoch)
        .expect("test event must be valid")
}

async fn delete_stream(client: &Client) {
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis must accept the cleanup connection");
    let _: usize = connection
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("stream cleanup must succeed");
}

async fn xadd_fields(client: &Client, fields: &[(&str, &str)]) -> String {
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis must accept the raw XADD connection");
    let mut command = redis::cmd("XADD");
    command.arg(MACHINE_REVOCATION_STREAM).arg("*");
    for (name, value) in fields {
        command.arg(name).arg(value);
    }
    command
        .query_async(&mut connection)
        .await
        .expect("raw XADD must return an entry ID")
}

#[test]
fn redis_stream_page_cursor_boundary_is_strict() {
    let page = MachineRevocationStreamPage::from_parts(INITIAL_CURSOR, Vec::new())
        .expect("the initial cursor must be accepted");
    assert_eq!(page.next_cursor(), INITIAL_CURSOR);
    assert!(matches!(
        MachineRevocationStreamPage::from_parts("1", Vec::new()),
        Err(MachineRevocationStreamError::InvalidCursor)
    ));
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn redis_revocation_stream_fault_matrix() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let first_client = Client::open(redis_url.trim()).expect("REDIS_URL must be valid");
    delete_stream(&first_client).await;

    let runtime = MachineConnectionRuntime::new();
    let matching = runtime
        .admit_or_get("redis-fault-matching", identity('a'))
        .expect("matching connection must be admitted");
    let other = runtime
        .admit_or_get("redis-fault-other", identity('b'))
        .expect("other connection must be admitted");
    let lease = matching
        .begin_request()
        .expect("matching connection must hold an in-flight request");

    let append_started = Instant::now();
    let first_id = append(&first_client, &event('a', 11))
        .await
        .expect("first event must append");
    let append_ms = append_started.elapsed().as_millis();

    let read_started = Instant::now();
    let first_page = replay_page(
        &first_client,
        &runtime,
        INITIAL_CURSOR,
        16,
        Duration::from_secs(5),
    )
    .await
    .expect("first page must be readable and applicable");
    let read_ms = read_started.elapsed().as_millis();
    assert_eq!(first_page.next_cursor(), first_id);
    assert_eq!(first_page.event_count(), 1);
    assert_eq!(first_page.applied_count(), 1);
    assert_eq!(first_page.stale_count(), 0);
    assert_eq!(
        runtime.state("redis-fault-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime.state("redis-fault-other").unwrap(),
        MachineConnectionState::Active
    );

    let second_client = Client::open(redis_url.trim()).expect("second Redis client must open");
    let duplicate_id = append(&second_client, &event('a', 11))
        .await
        .expect("duplicate event must append");
    let stale_id = append(&second_client, &event('a', 10))
        .await
        .expect("stale event must append");
    let reconnect_started = Instant::now();
    drop(first_client);
    let replay = replay_page(
        &second_client,
        &runtime,
        first_page.next_cursor(),
        16,
        Duration::ZERO,
    )
    .await
    .expect("reconnected client must resume from the saved cursor");
    let reconnect_ms = reconnect_started.elapsed().as_millis();
    assert_eq!(replay.next_cursor(), stale_id);
    assert_eq!(replay.event_count(), 2);
    assert_eq!(replay.applied_count(), 0);
    assert_eq!(replay.stale_count(), 2);
    assert_ne!(duplicate_id, stale_id);

    let empty_page = read_after(&second_client, replay.next_cursor(), 16)
        .await
        .expect("the stream tail must be readable");
    assert!(empty_page.events().is_empty());
    assert_eq!(empty_page.next_cursor(), replay.next_cursor());
    assert_eq!(
        runtime.state("redis-fault-matching").unwrap(),
        MachineConnectionState::Draining
    );
    assert_eq!(
        runtime.state("redis-fault-other").unwrap(),
        MachineConnectionState::Active
    );
    drop(lease);
    assert_eq!(
        runtime.state("redis-fault-matching").unwrap(),
        MachineConnectionState::Revoked
    );
    let other_lease = other
        .begin_request()
        .expect("the unrelated certificate must remain usable");
    drop(other_lease);

    delete_stream(&second_client).await;
    let forged_payload = r#"{"certificate_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","epoch":12}"#;
    let _unknown_id = xadd_fields(
        &second_client,
        &[
            ("payload", forged_payload),
            ("unexpected", "forged-secret-marker"),
        ],
    )
    .await;
    let unknown_error = read_after(&second_client, INITIAL_CURSOR, 16)
        .await
        .expect_err("unknown stream fields must fail fast");
    assert!(!unknown_error.to_string().contains("forged-secret-marker"));
    assert!(matches!(
        unknown_error,
        MachineRevocationStreamError::InvalidEntry {
            reason: "unknown_or_missing_field",
            ..
        }
    ));

    delete_stream(&second_client).await;
    let invalid_payload = "invalid-payload-marker";
    let _invalid_id = xadd_fields(&second_client, &[("payload", invalid_payload)]).await;
    let invalid_error = read_after(&second_client, INITIAL_CURSOR, 16)
        .await
        .expect_err("invalid payload must fail fast");
    assert!(!invalid_error.to_string().contains(invalid_payload));
    assert!(matches!(
        invalid_error,
        MachineRevocationStreamError::Serialization(_)
    ));

    let unreachable = Client::open("redis://127.0.0.1:1/")
        .expect("an unreachable Redis URL is still syntactically valid");
    let unreachable_result = timeout(
        Duration::from_secs(2),
        read_after(&unreachable, INITIAL_CURSOR, 1),
    )
    .await;
    assert!(
        matches!(unreachable_result, Ok(Err(_)) | Err(_)),
        "unreachable Redis must return an error or bounded timeout"
    );

    eprintln!(
        "redis_stream_fault_matrix append_ms={append_ms} read_ms={read_ms} reconnect_ms={reconnect_ms}"
    );
    delete_stream(&second_client).await;
}
