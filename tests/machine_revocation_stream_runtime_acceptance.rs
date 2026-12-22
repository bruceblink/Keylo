//! Runtime acceptance for the Tokio Redis Streams consumer.
//!
//! This test uses an isolated Redis service. It proves that the startup-owned
//! task replays a revocation event, preserves duplicate/stale idempotency, and
//! exits when the caller cancels it. The consumer unit and replay tests cover
//! unavailable Redis and reconnect cursor behavior separately.

use keylo::machine_connection::{MachineConnectionIdentity, MachineConnectionState};
use keylo::machine_connection_runtime::{MachineConnectionRuntime, MachineRevocationEvent};
use keylo::machine_revocation_stream::{append, MACHINE_REVOCATION_STREAM};
use keylo::machine_revocation_stream_runtime::{
    MachineRevocationStreamRuntime, MachineRevocationStreamRuntimeConfig,
};
use redis::{AsyncCommands, Client};
use std::time::Duration;
use tokio::time::{sleep, timeout};

fn identity(byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("runtime-acceptance-binding", byte.to_string().repeat(64))
        .expect("acceptance identity must be valid")
}

fn event(byte: char, epoch: u64) -> MachineRevocationEvent {
    MachineRevocationEvent::new(byte.to_string().repeat(64), epoch)
        .expect("acceptance event must be valid")
}

async fn wait_for_state(
    runtime: &MachineConnectionRuntime,
    connection_id: &str,
    expected: MachineConnectionState,
) {
    timeout(Duration::from_secs(3), async {
        loop {
            if runtime.state(connection_id).ok() == Some(expected.clone()) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime consumer must apply the event within the acceptance budget");
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn runtime_consumer_replays_and_shutdowns_with_idempotent_events() {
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
    let handle = runtime
        .admit_or_get("runtime-consumer-connection", identity('a'))
        .expect("connection must be admitted");
    let request = handle
        .begin_request()
        .expect("request lease must be admitted");
    let config = MachineRevocationStreamRuntimeConfig {
        idle_poll_interval: Duration::from_millis(10),
        retry_backoff: Duration::from_millis(10),
        max_retry_backoff: Duration::from_millis(100),
        shutdown_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let mut stream_runtime = MachineRevocationStreamRuntime::start_with_config(
        redis_url.trim(),
        runtime.clone(),
        config,
    )
    .expect("runtime consumer must start with a valid Redis URL");

    let first_id = append(&client, &event('a', 5))
        .await
        .expect("first revocation event should append");
    wait_for_state(
        &runtime,
        "runtime-consumer-connection",
        MachineConnectionState::Draining,
    )
    .await;

    let duplicate_id = append(&client, &event('a', 5))
        .await
        .expect("duplicate event should append");
    let stale_id = append(&client, &event('a', 4))
        .await
        .expect("stale event should append");
    assert_ne!(first_id, duplicate_id);
    assert_ne!(duplicate_id, stale_id);
    sleep(Duration::from_millis(100)).await;

    drop(request);
    assert_eq!(
        runtime.state("runtime-consumer-connection").unwrap(),
        MachineConnectionState::Revoked
    );
    stream_runtime.shutdown().await;
    assert_eq!(stream_runtime.cursor(), stale_id);

    let mut cleanup = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis should accept final cleanup connection");
    let _: usize = cleanup
        .del(MACHINE_REVOCATION_STREAM)
        .await
        .expect("final stream cleanup should succeed");
}
