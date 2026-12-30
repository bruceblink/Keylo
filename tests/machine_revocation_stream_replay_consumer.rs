//! Replay application preserves draining and duplicate-event behavior.

use keylo::machine_connection::{
    MachineConnectionError, MachineConnectionIdentity, MachineConnectionState,
};
use keylo::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use keylo::machine_revocation_stream::{apply_page, MachineRevocationStreamPage};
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
        102,
        vec![event('a', 5), event('a', 4), event('a', 5)],
    )
    .expect("page cursor must be valid");

    let report =
        apply_page(&runtime, &page, Duration::from_secs(1)).expect("validated page must apply");
    assert_eq!(report.next_cursor(), 102);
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
    let page = MachineRevocationStreamPage::from_parts(257, Vec::new())
        .expect("page cursor must be valid");
    let report = apply_page(&runtime, &page, Duration::ZERO).expect("empty page must apply");
    assert_eq!(report.next_cursor(), 257);
    assert_eq!(report.event_count(), 0);
    assert_eq!(report.applied_count(), 0);
    assert_eq!(report.stale_count(), 0);
}
