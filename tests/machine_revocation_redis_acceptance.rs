//! Isolated Redis acceptance for machine certificate revocation propagation.
//!
//! Run this test only with `REDIS_URL` pointing to a dedicated local Redis
//! container. The production service does not start this subscriber by itself;
//! the test owns the task and its cancellation token.

use keylo::machine_connection::{
    MachineConnectionError, MachineConnectionIdentity, MachineConnectionState,
};
use keylo::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use keylo::machine_revocation_bus::{publish, subscribe_and_apply};
use redis::Client;
use std::time::Duration;
use tokio::time::timeout;
use tokio::{task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;

fn identity(certificate_byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new("binding-redis", certificate_byte.to_string().repeat(64))
        .expect("test certificate identity must be valid")
}

async fn wait_for_state(
    runtime: &MachineConnectionRuntime,
    connection_id: &str,
    expected: MachineConnectionState,
) {
    timeout(Duration::from_secs(3), async {
        loop {
            if runtime.state(connection_id).ok() == Some(expected) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("connection state did not reach the expected value");
}

async fn publish_until_subscribed(
    client: &Client,
    event: &MachineRevocationEvent,
    subscriber: &JoinHandle<Result<(), keylo::machine_revocation_bus::MachineRevocationBusError>>,
) {
    for _ in 0..40 {
        let subscribers = publish(client, event)
            .await
            .expect("Redis publish should succeed");
        if subscribers > 0 {
            return;
        }
        assert!(
            !subscriber.is_finished(),
            "Redis subscriber exited before receiving a subscription"
        );
        sleep(Duration::from_millis(25)).await;
    }
    panic!("Redis subscriber did not become ready before the publish deadline");
}

#[tokio::test]
#[ignore = "requires an isolated Redis Docker acceptance service"]
async fn redis_revocation_bus_propagates_event_and_cancels() {
    let redis_url = std::env::var("REDIS_URL")
        .expect("REDIS_URL must point to the isolated Redis acceptance service");
    assert!(!redis_url.trim().is_empty(), "REDIS_URL must not be empty");
    let client = Client::open(redis_url.trim()).expect("REDIS_URL must be a valid Redis URL");
    let runtime = MachineConnectionRuntime::new();

    let matched = runtime
        .admit_or_get("redis-connection-a", identity('a'))
        .expect("matching machine connection should be admitted");
    runtime
        .admit_or_get("redis-connection-b", identity('b'))
        .expect("unrelated machine connection should be admitted");
    let lease = matched
        .begin_request()
        .expect("matching connection should hold an in-flight request");

    let shutdown = CancellationToken::new();
    let subscriber_client = client.clone();
    let subscriber_runtime = runtime.clone();
    let subscriber_shutdown = shutdown.child_token();
    let subscriber = tokio::spawn(async move {
        subscribe_and_apply(&subscriber_client, &subscriber_runtime, subscriber_shutdown).await
    });

    let event = MachineRevocationEvent::new("a".repeat(64), 7)
        .expect("test revocation event should be valid");
    publish_until_subscribed(&client, &event, &subscriber).await;
    wait_for_state(
        &runtime,
        "redis-connection-a",
        MachineConnectionState::Draining,
    )
    .await;
    assert_eq!(
        runtime.state("redis-connection-b").unwrap(),
        MachineConnectionState::Active
    );

    assert!(publish(&client, &event).await.unwrap() > 0);
    let stale_event = MachineRevocationEvent::new("a".repeat(64), 6)
        .expect("older test revocation event should be valid");
    assert!(publish(&client, &stale_event).await.unwrap() > 0);
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        runtime.state("redis-connection-a").unwrap(),
        MachineConnectionState::Draining,
        "duplicate and stale events must not change the draining state"
    );

    drop(lease);
    wait_for_state(
        &runtime,
        "redis-connection-a",
        MachineConnectionState::Revoked,
    )
    .await;
    assert!(matches!(
        runtime.admit_or_get("redis-connection-a-new", identity('a')),
        Err(MachineConnectionRuntimeError::Connection(
            MachineConnectionError::CertificateRevoked
        ))
    ));
    assert!(runtime
        .admit_or_get("redis-connection-b-new", identity('b'))
        .is_ok());

    shutdown.cancel();
    let subscriber_result = timeout(Duration::from_secs(2), subscriber)
        .await
        .expect("Redis subscriber did not stop after cancellation")
        .expect("Redis subscriber task should not panic");
    assert!(
        subscriber_result.is_ok(),
        "Redis subscriber should stop cleanly: {subscriber_result:?}"
    );
}
