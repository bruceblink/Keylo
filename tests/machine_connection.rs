use keylo::machine_connection::*;
use std::time::Instant;
use tokio::time::{sleep, Duration};

fn identity(binding: &str, byte: char) -> MachineConnectionIdentity {
    MachineConnectionIdentity::new(binding, byte.to_string().repeat(64))
        .expect("fixture identity must be valid")
}

fn signal_binding(binding: &str, epoch: u64) -> MachineRevocationSignal {
    MachineRevocationSignal::new(
        MachineRevocationTarget::binding(binding).expect("fixture target must be valid"),
        epoch,
    )
    .expect("fixture signal must be valid")
}

#[test]
fn admission_starts_active_and_request_lease_releases() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Active
    );
    let lease = handle
        .begin_request()
        .expect("active connection admits request");
    assert_eq!(handle.in_flight_requests().expect("count must exist"), 1);
    drop(lease);
    assert_eq!(handle.in_flight_requests().expect("count must exist"), 0);
}

#[test]
fn duplicate_connection_and_invalid_values_fail_closed() {
    let registry = MachineConnectionRegistry::new();
    let valid_identity = identity("binding-1", 'a');
    assert!(matches!(
        MachineConnectionIdentity::new("binding-1", "not-a-digest"),
        Err(MachineConnectionError::InvalidCertificateFingerprint)
    ));
    assert!(matches!(
        MachineRevocationSignal::new(
            MachineRevocationTarget::binding("binding-1").expect("target"),
            0
        ),
        Err(MachineConnectionError::InvalidRevocationEpoch)
    ));
    registry
        .admit("connection-1", valid_identity.clone())
        .expect("first admission must succeed");
    assert!(matches!(
        registry.admit("connection-1", valid_identity),
        Err(MachineConnectionError::DuplicateConnection)
    ));
}

#[test]
fn binding_revocation_drains_in_flight_and_rejects_new_requests() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    let lease = handle.begin_request().expect("request must be admitted");
    let result = registry
        .revoke(&signal_binding("binding-1", 1), Duration::from_secs(30))
        .expect("revocation must apply");
    assert_eq!(
        result,
        MachineRevocationResult::Applied {
            affected_connections: 1,
            draining_connections: 1,
        }
    );
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Draining
    );
    assert!(matches!(
        handle.begin_request(),
        Err(MachineConnectionError::RequestRejected {
            state: MachineConnectionState::Draining
        })
    ));
    drop(lease);
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Revoked
    );
    assert!(matches!(
        registry.admit("connection-2", identity("binding-1", 'b')),
        Err(MachineConnectionError::BindingRevoked)
    ));
}

#[test]
fn certificate_revocation_allows_a_rotated_certificate() {
    let registry = MachineConnectionRegistry::new();
    registry
        .admit("connection-old", identity("binding-1", 'a'))
        .expect("old certificate admission must succeed");
    let target = MachineRevocationTarget::certificate("a".to_string().repeat(64))
        .expect("certificate target must be valid");
    registry
        .revoke(
            &MachineRevocationSignal::new(target, 2).expect("signal must be valid"),
            Duration::ZERO,
        )
        .expect("certificate revocation must apply");
    assert!(matches!(
        registry.admit("connection-old-2", identity("binding-1", 'a')),
        Err(MachineConnectionError::CertificateRevoked)
    ));
    registry
        .admit("connection-new", identity("binding-1", 'b'))
        .expect("rotated certificate must be admitted");
}

#[test]
fn stale_and_duplicate_epochs_do_not_change_state() {
    let registry = MachineConnectionRegistry::new();
    registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    let signal = signal_binding("binding-1", 3);
    assert!(matches!(
        registry.revoke(&signal, Duration::ZERO),
        Ok(MachineRevocationResult::Applied { .. })
    ));
    assert_eq!(
        registry.revoke(&signal, Duration::from_secs(1)),
        Ok(MachineRevocationResult::IgnoredStale { previous_epoch: 3 })
    );
    assert!(matches!(
        registry.admit("connection-2", identity("binding-1", 'b')),
        Err(MachineConnectionError::BindingRevoked)
    ));
}

#[test]
fn revocation_isolated_to_matching_binding_and_certificate() {
    let registry = MachineConnectionRegistry::new();
    let binding_a = registry
        .admit("connection-a", identity("binding-a", 'a'))
        .expect("binding A admission must succeed");
    let binding_b = registry
        .admit("connection-b", identity("binding-b", 'b'))
        .expect("binding B admission must succeed");
    registry
        .revoke(&signal_binding("binding-a", 1), Duration::ZERO)
        .expect("binding A revocation must apply");
    assert_eq!(
        binding_a.state().expect("state must exist"),
        MachineConnectionState::Revoked
    );
    assert_eq!(
        binding_b.state().expect("state must exist"),
        MachineConnectionState::Active
    );
    assert!(binding_b.begin_request().is_ok());
}

#[test]
fn expired_draining_is_forced_to_revoked() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    let _lease = handle.begin_request().expect("request must be admitted");
    registry
        .revoke(&signal_binding("binding-1", 1), Duration::from_secs(1))
        .expect("revocation must apply");
    let expired = registry
        .expire_draining(Instant::now() + Duration::from_secs(2))
        .expect("expiry must be processed");
    assert_eq!(expired, 1);
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Revoked
    );
}

#[tokio::test]
async fn bounded_revoke_and_drain_times_out_and_forces_revocation() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    let _lease = handle.begin_request().expect("request must be admitted");
    let result = registry
        .revoke_and_drain(&signal_binding("binding-1", 1), Duration::from_millis(10))
        .await
        .expect("drain must return a result");
    assert!(matches!(
        result,
        MachineDrainResult::TimedOut {
            forced_connections: 1,
            ..
        }
    ));
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Revoked
    );
}

#[tokio::test]
async fn concurrent_admissions_are_isolated_before_revocation() {
    let registry = MachineConnectionRegistry::new();
    let mut tasks = Vec::new();
    for index in 0..8 {
        let registry = registry.clone();
        tasks.push(tokio::spawn(async move {
            let connection_id = format!("connection-{index}");
            registry.admit(connection_id, identity("binding-1", 'a'))
        }));
    }
    let mut handles = Vec::new();
    for task in tasks {
        handles.push(task.await.expect("admission task must complete"));
    }
    assert_eq!(handles.iter().filter(|handle| handle.is_ok()).count(), 8);
    registry
        .revoke(&signal_binding("binding-1", 1), Duration::ZERO)
        .expect("revocation must apply");
    assert!(handles
        .into_iter()
        .all(|handle| handle.expect("admission must succeed").state()
            == Ok(MachineConnectionState::Revoked)));
}

#[tokio::test]
async fn completed_request_notifies_waiting_drain() {
    let registry = MachineConnectionRegistry::new();
    let handle = registry
        .admit("connection-1", identity("binding-1", 'a'))
        .expect("connection admission must succeed");
    let lease = handle.begin_request().expect("request must be admitted");
    let registry_for_task = registry.clone();
    let signal = signal_binding("binding-1", 1);
    let task = tokio::spawn(async move {
        registry_for_task
            .revoke_and_drain(&signal, Duration::from_secs(1))
            .await
            .expect("drain must complete")
    });
    sleep(Duration::from_millis(5)).await;
    drop(lease);
    assert!(matches!(
        task.await.expect("drain task must complete"),
        MachineDrainResult::Completed { .. }
    ));
    assert_eq!(
        handle.state().expect("state must exist"),
        MachineConnectionState::Revoked
    );
}

#[test]
fn close_removes_idle_connection_and_drains_in_flight_request() {
    let registry = MachineConnectionRegistry::new();
    let idle = registry
        .admit("connection-idle", identity("binding-idle", 'a'))
        .expect("idle connection admission must succeed");
    assert_eq!(idle.close(), Ok(MachineConnectionCloseResult::Removed));
    assert_eq!(
        idle.state(),
        Err(MachineConnectionError::ConnectionNotFound)
    );

    let active = registry
        .admit("connection-active", identity("binding-active", 'b'))
        .expect("active connection admission must succeed");
    let lease = active.begin_request().expect("request must be admitted");
    assert_eq!(
        active.close(),
        Ok(MachineConnectionCloseResult::Draining {
            in_flight_requests: 1
        })
    );
    assert!(matches!(
        active.begin_request(),
        Err(MachineConnectionError::RequestRejected {
            state: MachineConnectionState::Draining
        })
    ));
    drop(lease);
    assert_eq!(
        active.state(),
        Err(MachineConnectionError::ConnectionNotFound)
    );
}
