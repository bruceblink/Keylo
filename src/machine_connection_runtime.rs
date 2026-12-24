//! Runtime adapter that propagates database identity revocation to connections.
//!
//! The adapter keeps only connection handles and revocation epochs. It does not
//! cache business permissions or replace the database identity lookup. Callers
//! must resolve the current certificate binding and application constraint for
//! every request before admitting work.

use crate::machine_connection::{
    MachineConnectionError, MachineConnectionHandle, MachineConnectionRegistry,
    MachineConnectionState, MachineRequestLease, MachineRevocationResult, MachineRevocationSignal,
    MachineRevocationTarget,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[path = "machine_connection_transports.rs"]
mod transports;
use transports::MachineTransportRegistry;

struct RuntimeState {
    registry: MachineConnectionRegistry,
    handles: Mutex<HashMap<String, MachineConnectionHandle>>,
    transports: MachineTransportRegistry,
    next_epoch: AtomicU64,
}

/// Connection-state adapter used by the machine router.
#[derive(Clone)]
pub struct MachineConnectionRuntime {
    state: Arc<RuntimeState>,
}

/// A transport-neutral certificate revocation event.
///
/// The event identifies only the verified leaf certificate and a monotonic
/// epoch. It carries no HTTP metadata, Principal value, or business permission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineRevocationEvent {
    certificate_sha256: String,
    epoch: u64,
}

impl MachineRevocationEvent {
    /// Construct one validated event from a certificate digest and epoch.
    pub fn new(
        certificate_sha256: impl Into<String>,
        epoch: u64,
    ) -> Result<Self, MachineConnectionRuntimeError> {
        let certificate_sha256 = certificate_sha256.into().trim().to_ascii_lowercase();
        if certificate_sha256.len() != 64
            || !certificate_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(MachineConnectionRuntimeError::InvalidEventCertificate);
        }
        if epoch == 0 {
            return Err(MachineConnectionRuntimeError::InvalidEventEpoch);
        }
        Ok(Self {
            certificate_sha256,
            epoch,
        })
    }

    pub fn certificate_sha256(&self) -> &str {
        &self.certificate_sha256
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl Default for MachineConnectionRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl MachineConnectionRuntime {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RuntimeState {
                registry: MachineConnectionRegistry::new(),
                handles: Mutex::new(HashMap::new()),
                transports: MachineTransportRegistry::default(),
                next_epoch: AtomicU64::new(0),
            }),
        }
    }

    /// Reuse the handle for one transport connection only when its verified
    /// binding and certificate remain identical.
    pub fn admit_or_get(
        &self,
        connection_id: &str,
        identity: crate::machine_connection::MachineConnectionIdentity,
    ) -> Result<MachineConnectionHandle, MachineConnectionRuntimeError> {
        let mut handles = self
            .state
            .handles
            .lock()
            .map_err(|_| MachineConnectionRuntimeError::StateUnavailable)?;
        if let Some(handle) = handles.get(connection_id) {
            if handle.identity() == &identity {
                return Ok(handle.clone());
            }
            return Err(MachineConnectionRuntimeError::IdentityMismatch);
        }
        let handle = self
            .state
            .registry
            .admit(connection_id.to_owned(), identity)
            .map_err(MachineConnectionRuntimeError::Connection)?;
        handles.insert(connection_id.to_owned(), handle.clone());
        Ok(handle)
    }

    pub fn begin_request(
        &self,
        connection_id: &str,
        identity: crate::machine_connection::MachineConnectionIdentity,
    ) -> Result<MachineRequestLease, MachineConnectionRuntimeError> {
        self.admit_or_get(connection_id, identity)?
            .begin_request()
            .map_err(MachineConnectionRuntimeError::Connection)
    }

    /// Publish a certificate revocation epoch after a verified database
    /// lookup reports a revoked or disabled machine identity.
    pub fn revoke_certificate(
        &self,
        certificate_sha256: &str,
        drain_timeout: Duration,
    ) -> Result<MachineRevocationResult, MachineConnectionRuntimeError> {
        let epoch = self.next_epoch()?;
        let target = MachineRevocationTarget::certificate(certificate_sha256.to_owned())
            .map_err(MachineConnectionRuntimeError::Connection)?;
        let signal = MachineRevocationSignal::new(target, epoch)
            .map_err(MachineConnectionRuntimeError::Connection)?;
        let result = self
            .state
            .registry
            .revoke(&signal, drain_timeout)
            .map_err(MachineConnectionRuntimeError::Connection)?;
        self.close_revoked_transports(certificate_sha256, drain_timeout, &result);
        Ok(result)
    }

    /// Apply an externally supplied event after its transport has authenticated
    /// the event source. Stale epochs are ignored by the shared registry.
    pub fn apply_revocation_event(
        &self,
        event: &MachineRevocationEvent,
        drain_timeout: Duration,
    ) -> Result<MachineRevocationResult, MachineConnectionRuntimeError> {
        self.observe_epoch(event.epoch());
        let target = MachineRevocationTarget::certificate(event.certificate_sha256().to_owned())
            .map_err(MachineConnectionRuntimeError::Connection)?;
        let signal = MachineRevocationSignal::new(target, event.epoch())
            .map_err(MachineConnectionRuntimeError::Connection)?;
        let result = self
            .state
            .registry
            .revoke(&signal, drain_timeout)
            .map_err(MachineConnectionRuntimeError::Connection)?;
        self.close_revoked_transports(event.certificate_sha256(), drain_timeout, &result);
        Ok(result)
    }

    /// Track a verified TLS transport before its first request. Registration
    /// checks the registry while holding the transport lock, so a concurrent
    /// revocation cannot miss a newly accepted connection.
    pub(crate) fn register_transport(
        &self,
        connection_id: &str,
        fingerprint: &str,
    ) -> Result<CancellationToken, MachineConnectionRuntimeError> {
        self.state
            .transports
            .register(connection_id, fingerprint, &self.state.registry)
    }

    pub(crate) fn unregister_transport(&self, connection_id: &str) {
        self.state.transports.remove(connection_id);
    }

    fn close_revoked_transports(
        &self,
        fingerprint: &str,
        drain_timeout: Duration,
        result: &MachineRevocationResult,
    ) {
        let MachineRevocationResult::Applied {
            draining_connections,
            ..
        } = result
        else {
            return;
        };
        let normalized = fingerprint.trim().to_ascii_lowercase();
        let transports = self.state.transports.matching(&normalized);
        let handles = self.state.handles.lock().ok();
        let mut draining = Vec::new();
        for (id, token) in transports {
            let in_flight = handles
                .as_ref()
                .and_then(|handles| handles.get(&id))
                .and_then(|handle| handle.in_flight_requests().ok())
                .unwrap_or(0);
            if in_flight == 0 {
                token.cancel();
            } else {
                draining.push(token);
            }
        }
        drop(handles);
        if draining.is_empty() && *draining_connections == 0 {
            return;
        }
        let registry = self.state.registry.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(drain_timeout).await;
                for token in draining {
                    token.cancel();
                }
                let _ = registry.expire_draining(Instant::now());
            });
        } else {
            // Without a Tokio runtime, close any transports immediately.
            // Registry state still expires at its actual deadline on access.
            for token in draining {
                token.cancel();
            }
        }
    }

    fn next_epoch(&self) -> Result<u64, MachineConnectionRuntimeError> {
        let mut current = self.state.next_epoch.load(Ordering::SeqCst);
        loop {
            let next = current
                .checked_add(1)
                .ok_or(MachineConnectionRuntimeError::EpochExhausted)?;
            match self.state.next_epoch.compare_exchange(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = observed,
            }
        }
    }

    fn observe_epoch(&self, epoch: u64) {
        let mut current = self.state.next_epoch.load(Ordering::SeqCst);
        while current < epoch {
            match self.state.next_epoch.compare_exchange(
                current,
                epoch,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn state(
        &self,
        connection_id: &str,
    ) -> Result<MachineConnectionState, MachineConnectionRuntimeError> {
        let handle = self
            .state
            .handles
            .lock()
            .map_err(|_| MachineConnectionRuntimeError::StateUnavailable)?
            .get(connection_id)
            .cloned()
            .ok_or(MachineConnectionRuntimeError::Connection(
                MachineConnectionError::ConnectionNotFound,
            ))?;
        handle
            .state()
            .map_err(MachineConnectionRuntimeError::Connection)
    }

    pub fn close(
        &self,
        connection_id: &str,
    ) -> Result<
        crate::machine_connection::MachineConnectionCloseResult,
        MachineConnectionRuntimeError,
    > {
        let handle = self
            .state
            .handles
            .lock()
            .map_err(|_| MachineConnectionRuntimeError::StateUnavailable)?
            .remove(connection_id)
            .ok_or(MachineConnectionRuntimeError::Connection(
                MachineConnectionError::ConnectionNotFound,
            ))?;
        handle
            .close()
            .map_err(MachineConnectionRuntimeError::Connection)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachineConnectionRuntimeError {
    Connection(MachineConnectionError),
    IdentityMismatch,
    EpochExhausted,
    InvalidEventCertificate,
    InvalidEventEpoch,
    StateUnavailable,
}

impl fmt::Display for MachineConnectionRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(error) => write!(formatter, "{error}"),
            Self::IdentityMismatch => formatter.write_str("machine_connection_identity_mismatch"),
            Self::EpochExhausted => formatter.write_str("machine_connection_epoch_exhausted"),
            Self::InvalidEventCertificate => {
                formatter.write_str("machine_revocation_event_certificate_invalid")
            }
            Self::InvalidEventEpoch => {
                formatter.write_str("machine_revocation_event_epoch_invalid")
            }
            Self::StateUnavailable => formatter.write_str("machine_connection_state_unavailable"),
        }
    }
}

impl std::error::Error for MachineConnectionRuntimeError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(byte: char) -> crate::machine_connection::MachineConnectionIdentity {
        crate::machine_connection::MachineConnectionIdentity::new(
            "binding-1",
            byte.to_string().repeat(64),
        )
        .expect("fixture identity must be valid")
    }

    #[test]
    fn reuses_one_connection_handle_and_rejects_identity_swap() {
        let runtime = MachineConnectionRuntime::new();
        let first = runtime.admit_or_get("connection-1", identity('a')).unwrap();
        let second = runtime.admit_or_get("connection-1", identity('a')).unwrap();
        assert_eq!(first.connection_id(), second.connection_id());
        assert!(matches!(
            runtime.admit_or_get("connection-1", identity('b')),
            Err(MachineConnectionRuntimeError::IdentityMismatch)
        ));
    }

    #[test]
    fn certificate_revocation_reaches_the_connection_handle() {
        let runtime = MachineConnectionRuntime::new();
        let handle = runtime.admit_or_get("connection-1", identity('a')).unwrap();
        let lease = handle.begin_request().unwrap();
        let result = runtime
            .revoke_certificate(&"a".repeat(64), Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            result,
            MachineRevocationResult::Applied {
                affected_connections: 1,
                draining_connections: 1
            }
        );
        assert_eq!(
            runtime.state("connection-1").unwrap(),
            MachineConnectionState::Draining
        );
        drop(lease);
        assert_eq!(
            runtime.state("connection-1").unwrap(),
            MachineConnectionState::Revoked
        );
        assert!(matches!(
            handle.begin_request(),
            Err(MachineConnectionError::RequestRejected {
                state: MachineConnectionState::Revoked
            })
        ));
    }

    #[test]
    fn revocation_without_runtime_expires_at_the_actual_deadline() {
        let runtime = MachineConnectionRuntime::new();
        let handle = runtime.admit_or_get("connection-1", identity('a')).unwrap();
        let _lease = handle.begin_request().unwrap();
        runtime
            .revoke_certificate(&"a".repeat(64), Duration::from_millis(20))
            .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            runtime.state("connection-1").unwrap(),
            MachineConnectionState::Revoked
        );
    }

    #[test]
    fn revocation_event_has_stable_wire_fields_and_round_trips() {
        let digest = "AB".repeat(32);
        let event = MachineRevocationEvent::new(digest, 7).expect("event must be valid");
        let json = serde_json::to_string(&event).expect("event must serialize");
        assert_eq!(
            json,
            format!(
                "{{\"certificate_sha256\":\"{}\",\"epoch\":7}}",
                "ab".repeat(32)
            )
        );
        let decoded: MachineRevocationEvent =
            serde_json::from_str(&json).expect("event must deserialize");
        assert_eq!(decoded, event);
    }

    #[test]
    fn revocation_event_rejects_invalid_certificate_or_epoch() {
        assert_eq!(
            MachineRevocationEvent::new("not-a-digest", 1),
            Err(MachineConnectionRuntimeError::InvalidEventCertificate)
        );
        assert_eq!(
            MachineRevocationEvent::new("aa".repeat(32), 0),
            Err(MachineConnectionRuntimeError::InvalidEventEpoch)
        );
    }

    #[test]
    fn external_event_drains_matching_connection_and_ignores_stale_events() {
        let runtime = MachineConnectionRuntime::new();
        let matching = runtime
            .admit_or_get("connection-a", identity('a'))
            .expect("matching connection must be admitted");
        let other = runtime
            .admit_or_get("connection-b", identity('b'))
            .expect("other connection must be admitted");
        let lease = matching.begin_request().expect("request must be admitted");
        let event = MachineRevocationEvent::new("a".repeat(64), 5).expect("event must be valid");

        assert_eq!(
            runtime
                .apply_revocation_event(&event, Duration::from_secs(1))
                .expect("event must apply"),
            MachineRevocationResult::Applied {
                affected_connections: 1,
                draining_connections: 1,
            }
        );
        assert_eq!(
            runtime.state("connection-a").expect("state must exist"),
            MachineConnectionState::Draining
        );
        assert_eq!(
            runtime.state("connection-b").expect("state must exist"),
            MachineConnectionState::Active
        );
        assert_eq!(
            runtime
                .apply_revocation_event(&event, Duration::ZERO)
                .expect("duplicate event must be accepted idempotently"),
            MachineRevocationResult::IgnoredStale { previous_epoch: 5 }
        );
        let stale = MachineRevocationEvent::new("a".repeat(64), 4).expect("event must be valid");
        assert_eq!(
            runtime
                .apply_revocation_event(&stale, Duration::ZERO)
                .expect("stale event must be ignored"),
            MachineRevocationResult::IgnoredStale { previous_epoch: 5 }
        );
        drop(lease);
        assert_eq!(
            runtime.state("connection-a").expect("state must exist"),
            MachineConnectionState::Revoked
        );
        assert!(matches!(
            runtime.admit_or_get("connection-a-new", identity('a')),
            Err(MachineConnectionRuntimeError::Connection(
                MachineConnectionError::CertificateRevoked
            ))
        ));
        assert!(other.begin_request().is_ok());
    }
}
