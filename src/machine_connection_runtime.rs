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
use std::{
    collections::HashMap,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

struct RuntimeState {
    registry: MachineConnectionRegistry,
    handles: Mutex<HashMap<String, MachineConnectionHandle>>,
    next_epoch: AtomicU64,
}

/// Connection-state adapter used by the machine router.
#[derive(Clone)]
pub struct MachineConnectionRuntime {
    state: Arc<RuntimeState>,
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
        self.state
            .registry
            .revoke(&signal, drain_timeout)
            .map_err(MachineConnectionRuntimeError::Connection)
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
    StateUnavailable,
}

impl fmt::Display for MachineConnectionRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(error) => write!(formatter, "{error}"),
            Self::IdentityMismatch => formatter.write_str("machine_connection_identity_mismatch"),
            Self::EpochExhausted => formatter.write_str("machine_connection_epoch_exhausted"),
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
}
