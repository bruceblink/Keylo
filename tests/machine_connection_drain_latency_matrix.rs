//! Local connection lifecycle and drain matrix.
//!
//! These tests exercise the real connection registry with short synthetic
//! workloads. They record observed elapsed times for review, but they do not
//! establish a product latency target. The runtime remains responsible for
//! rejecting new requests while an existing request drains.

use keylo::machine_connection::{
    MachineConnectionCloseResult, MachineConnectionError, MachineConnectionIdentity,
    MachineConnectionRegistry, MachineConnectionState, MachineDrainResult, MachineRevocationResult,
    MachineRevocationSignal, MachineRevocationTarget,
};
use std::sync::Arc;
use std::time::Instant;
use tokio::{sync::Barrier, time::Duration};

fn identity(binding: &str, byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new(binding, byte.to_string().repeat(64))
        .expect("fixture identity must be valid")
}

fn signal(binding: &str, epoch: u64) -> MachineRevocationSignal {
    MachineRevocationSignal::new(
        MachineRevocationTarget::binding(binding).expect("fixture target must be valid"),
        epoch,
    )
    .expect("fixture signal must be valid")
}

#[test]
fn idle_close_removes_the_connection_record() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("drain-idle", identity("drain-binding", 'a'))
        .expect("idle connection must be admitted");
    let started = Instant::now();

    assert_eq!(handle.close(), Ok(MachineConnectionCloseResult::Removed));
    let elapsed = started.elapsed();
    eprintln!("idle_close_elapsed_ms={}", elapsed.as_secs_f64() * 1000.0);
    assert_eq!(
        handle.state(),
        Err(MachineConnectionError::ConnectionNotFound)
    );
}

#[test]
fn in_flight_close_drains_then_removes_after_the_lease_is_dropped() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("drain-in-flight", identity("drain-binding", 'b'))
        .expect("in-flight connection must be admitted");
    let lease = handle
        .begin_request()
        .expect("request lease must be admitted");
    let started = Instant::now();

    assert_eq!(
        handle.close(),
        Ok(MachineConnectionCloseResult::Draining {
            in_flight_requests: 1
        })
    );
    assert_eq!(
        handle.state().expect("draining record must exist"),
        MachineConnectionState::Draining
    );
    drop(lease);

    let elapsed = started.elapsed();
    eprintln!(
        "in_flight_close_elapsed_ms={}",
        elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(
        handle.state(),
        Err(MachineConnectionError::ConnectionNotFound)
    );
}

#[tokio::test]
async fn revoke_and_drain_completes_after_the_request_lease_finishes() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("drain-complete", identity("drain-binding", 'c'))
        .expect("drain connection must be admitted");
    let lease = handle
        .begin_request()
        .expect("request lease must be admitted");
    let started = Instant::now();
    let revoking_registry = registry.clone();
    let task = tokio::spawn(async move {
        revoking_registry
            .revoke_and_drain(&signal("drain-binding", 1), Duration::from_secs(1))
            .await
            .expect("drain operation must complete")
    });

    let mut observed_draining = false;
    for _ in 0..100 {
        if handle.state() == Ok(MachineConnectionState::Draining) {
            observed_draining = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(observed_draining, "revocation must enter draining state");
    drop(lease);

    let result = task.await.expect("drain task must not panic");
    let elapsed = started.elapsed();
    eprintln!(
        "revoke_and_drain_completed_elapsed_ms={}",
        elapsed.as_secs_f64() * 1000.0
    );
    assert!(matches!(
        result,
        MachineDrainResult::Completed {
            revocation: MachineRevocationResult::Applied {
                affected_connections: 1,
                draining_connections: 1,
            },
        }
    ));
    assert_eq!(
        handle
            .state()
            .expect("revoked record must remain observable"),
        MachineConnectionState::Revoked
    );
}

#[tokio::test]
async fn revoke_and_drain_forces_a_request_after_the_timeout() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("drain-timeout", identity("drain-binding", 'd'))
        .expect("timeout connection must be admitted");
    let _lease = handle
        .begin_request()
        .expect("request lease must be admitted");
    let timeout = Duration::from_millis(15);
    let started = Instant::now();

    let result = registry
        .revoke_and_drain(&signal("drain-binding", 1), timeout)
        .await
        .expect("timeout drain must return a result");
    let elapsed = started.elapsed();
    eprintln!(
        "revoke_and_drain_timeout_elapsed_ms={}",
        elapsed.as_secs_f64() * 1000.0
    );
    assert!(matches!(
        result,
        MachineDrainResult::TimedOut {
            revocation: MachineRevocationResult::Applied {
                affected_connections: 1,
                draining_connections: 1,
            },
            forced_connections: 1,
        }
    ));
    assert_eq!(
        handle
            .state()
            .expect("forced record must remain observable"),
        MachineConnectionState::Revoked
    );
}

#[tokio::test]
async fn concurrent_close_and_revocation_remove_all_in_flight_records() {
    const CONNECTIONS: usize = 8;
    let registry = MachineConnectionRegistry::new();
    let barrier = Arc::new(Barrier::new(CONNECTIONS + 1));
    let finish_barrier = Arc::new(Barrier::new(CONNECTIONS + 1));
    let mut tasks = Vec::with_capacity(CONNECTIONS);

    for index in 0..CONNECTIONS {
        let registry = registry.clone();
        let barrier = barrier.clone();
        let finish_barrier = finish_barrier.clone();
        tasks.push(tokio::spawn(async move {
            let handle = registry
                .admit(
                    format!("drain-concurrent-{index}"),
                    identity("drain-concurrent-binding", 'e'),
                )
                .expect("concurrent connection must be admitted");
            let lease = handle
                .begin_request()
                .expect("concurrent request lease must be admitted");
            barrier.wait().await;
            let close_result = handle.close();
            finish_barrier.wait().await;
            drop(lease);
            (close_result, handle.state())
        }));
    }

    let revoking_registry = registry.clone();
    let revocation_barrier = barrier.clone();
    let finish_barrier = finish_barrier.clone();
    let revoker = tokio::spawn(async move {
        revocation_barrier.wait().await;
        let result = revoking_registry
            .revoke(
                &signal("drain-concurrent-binding", 1),
                Duration::from_secs(1),
            )
            .expect("concurrent revocation must apply");
        finish_barrier.wait().await;
        result
    });

    let revocation = revoker.await.expect("revocation task must not panic");
    assert_eq!(
        revocation,
        MachineRevocationResult::Applied {
            affected_connections: CONNECTIONS,
            draining_connections: CONNECTIONS,
        }
    );
    for task in tasks {
        let (close_result, state) = task.await.expect("close task must not panic");
        assert_eq!(
            close_result.expect("concurrent close must succeed"),
            MachineConnectionCloseResult::Draining {
                in_flight_requests: 1
            }
        );
        assert_eq!(
            state,
            Err(MachineConnectionError::ConnectionNotFound),
            "dropping the request lease must remove the closed record"
        );
    }
    assert!(matches!(
        registry.admit(
            "drain-concurrent-new",
            identity("drain-concurrent-binding", 'f')
        ),
        Err(MachineConnectionError::BindingRevoked)
    ));
}
