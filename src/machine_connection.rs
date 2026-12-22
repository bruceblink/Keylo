//! Revocation and draining state for an accepted machine connection.
//!
//! This module receives external revocation signals and prevents new requests
//! after a binding or certificate is revoked. It does not query PostgreSQL,
//! observe the database, or cache RBAC/ABAC decisions. A listener or middleware
//! provides verified identity and calls [`MachineConnectionRegistry::revoke`] when its state owner publishes a newer epoch.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio::{sync::Notify, time::sleep};

/// A verified binding and certificate pair associated with one connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineConnectionIdentity {
    binding_id: String,
    certificate_sha256: String,
}
impl MachineConnectionIdentity {
    /// Build an identity from already verified binding and certificate values.
    /// The certificate digest is checked again at this boundary so malformed
    /// caller input cannot create an admission record.
    pub fn new(
        binding_id: impl Into<String>,
        certificate_sha256: impl Into<String>,
    ) -> Result<Self, MachineConnectionError> {
        let binding_id = normalize_identifier(binding_id.into(), "binding_id")?;
        let certificate_sha256 = certificate_fingerprint(certificate_sha256.into())?;
        Ok(Self {
            binding_id,
            certificate_sha256,
        })
    }
    pub fn binding_id(&self) -> &str {
        &self.binding_id
    }
    pub fn certificate_sha256(&self) -> &str {
        &self.certificate_sha256
    }
}
/// A revocation target. Binding revocation blocks every certificate for the
/// binding. Certificate revocation blocks only the matching certificate, so a
/// rotated certificate can be admitted when the binding remains active.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MachineRevocationTarget {
    kind: MachineRevocationKind,
    value: String,
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum MachineRevocationKind {
    Binding,
    Certificate,
}
impl MachineRevocationTarget {
    pub fn binding(binding_id: impl Into<String>) -> Result<Self, MachineConnectionError> {
        Ok(Self {
            kind: MachineRevocationKind::Binding,
            value: normalize_identifier(binding_id.into(), "binding_id")?,
        })
    }
    pub fn certificate(
        certificate_sha256: impl Into<String>,
    ) -> Result<Self, MachineConnectionError> {
        Ok(Self {
            kind: MachineRevocationKind::Certificate,
            value: certificate_fingerprint(certificate_sha256.into())?,
        })
    }
    fn matches(&self, identity: &MachineConnectionIdentity) -> bool {
        match self.kind {
            MachineRevocationKind::Binding => self.value == identity.binding_id,
            MachineRevocationKind::Certificate => self.value == identity.certificate_sha256,
        }
    }
}
/// An externally issued, monotonically increasing revocation signal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationSignal {
    target: MachineRevocationTarget,
    epoch: u64,
}
impl MachineRevocationSignal {
    pub fn new(
        target: MachineRevocationTarget,
        epoch: u64,
    ) -> Result<Self, MachineConnectionError> {
        if epoch == 0 {
            return Err(MachineConnectionError::InvalidRevocationEpoch);
        }
        Ok(Self { target, epoch })
    }
    pub fn target(&self) -> &MachineRevocationTarget {
        &self.target
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}
/// The state of one connection record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachineConnectionState {
    /// The connection is being checked before it becomes active.
    Admission,
    /// New requests may be admitted.
    Active,
    /// New requests are denied while in-flight work is allowed to finish.
    Draining,
    /// The connection can no longer process requests.
    Revoked,
}
impl MachineConnectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Revoked => "revoked",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachineRevocationResult {
    Applied {
        affected_connections: usize,
        draining_connections: usize,
    },
    IgnoredStale {
        previous_epoch: u64,
    },
}
impl MachineRevocationResult {
    fn draining_connections(&self) -> usize {
        match self {
            Self::Applied {
                draining_connections,
                ..
            } => *draining_connections,
            Self::IgnoredStale { .. } => 0,
        }
    }
}
/// Result of a bounded revoke-and-drain operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachineDrainResult {
    Completed {
        revocation: MachineRevocationResult,
    },
    TimedOut {
        revocation: MachineRevocationResult,
        forced_connections: usize,
    },
}

/// Result of closing a connection record. An in-flight request keeps the
/// record in draining state until its lease is dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachineConnectionCloseResult {
    Removed,
    Draining { in_flight_requests: usize },
}

#[derive(Debug)]
struct MachineConnectionRecord {
    identity: MachineConnectionIdentity,
    state: MachineConnectionState,
    in_flight_requests: usize,
    drain_deadline: Option<Instant>,
    close_requested: bool,
}

#[derive(Debug, Default)]
struct RegistryInner {
    connections: HashMap<String, MachineConnectionRecord>,
    revocation_epochs: HashMap<MachineRevocationTarget, u64>,
}

/// Thread-safe connection state shared by a machine listener and middleware.
#[derive(Clone, Debug)]
pub struct MachineConnectionRegistry {
    inner: Arc<Mutex<RegistryInner>>,
    notify: Arc<Notify>,
}
impl Default for MachineConnectionRegistry {
    fn default() -> Self {
        Self::new()
    }
}
impl MachineConnectionRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryInner::default())),
            notify: Arc::new(Notify::new()),
        }
    }
    /// Admit one verified connection. Business authorization is intentionally
    /// absent; the caller must perform it for each request.
    pub fn admit(
        &self,
        connection_id: impl Into<String>,
        identity: MachineConnectionIdentity,
    ) -> Result<MachineConnectionHandle, MachineConnectionError> {
        let connection_id = normalize_identifier(connection_id.into(), "connection_id")?;
        let mut inner = self.lock()?;
        if inner
            .revocation_epochs
            .contains_key(&MachineRevocationTarget::binding(
                identity.binding_id.clone(),
            )?)
        {
            return Err(MachineConnectionError::BindingRevoked);
        }
        if inner
            .revocation_epochs
            .contains_key(&MachineRevocationTarget::certificate(
                identity.certificate_sha256.clone(),
            )?)
        {
            return Err(MachineConnectionError::CertificateRevoked);
        }
        if inner.connections.contains_key(&connection_id) {
            return Err(MachineConnectionError::DuplicateConnection);
        }
        let record = MachineConnectionRecord {
            identity: identity.clone(),
            state: MachineConnectionState::Admission,
            in_flight_requests: 0,
            drain_deadline: None,
            close_requested: false,
        };
        inner.connections.insert(connection_id.clone(), record);
        if let Some(record) = inner.connections.get_mut(&connection_id) {
            record.state = MachineConnectionState::Active;
        }
        drop(inner);
        self.notify.notify_waiters();
        Ok(MachineConnectionHandle {
            registry: self.clone(),
            connection_id,
            identity,
        })
    }
    /// Apply a newer external revocation signal. Existing requests drain; all
    /// subsequent requests fail closed through the connection handle.
    pub fn revoke(
        &self,
        signal: &MachineRevocationSignal,
        drain_timeout: Duration,
    ) -> Result<MachineRevocationResult, MachineConnectionError> {
        let now = Instant::now();
        let deadline = now.checked_add(drain_timeout).unwrap_or(now);
        let mut inner = self.lock()?;
        if let Some(previous_epoch) = inner.revocation_epochs.get(signal.target()) {
            if *previous_epoch >= signal.epoch {
                return Ok(MachineRevocationResult::IgnoredStale {
                    previous_epoch: *previous_epoch,
                });
            }
        }
        inner
            .revocation_epochs
            .insert(signal.target.clone(), signal.epoch);
        let mut affected_connections = 0;
        let mut draining_connections = 0;
        for record in inner.connections.values_mut() {
            if !signal.target.matches(&record.identity)
                || record.state == MachineConnectionState::Revoked
            {
                continue;
            }
            affected_connections += 1;
            if record.in_flight_requests == 0 {
                record.state = MachineConnectionState::Revoked;
                record.drain_deadline = None;
            } else {
                record.state = MachineConnectionState::Draining;
                record.drain_deadline = Some(deadline);
                draining_connections += 1;
            }
        }
        drop(inner);
        self.notify.notify_waiters();
        Ok(MachineRevocationResult::Applied {
            affected_connections,
            draining_connections,
        })
    }
    /// Revoke a target and wait until in-flight requests finish. If the bound
    /// is reached, all matching records are forced to `revoked` and the caller
    /// receives a timeout result.
    pub async fn revoke_and_drain(
        &self,
        signal: &MachineRevocationSignal,
        drain_timeout: Duration,
    ) -> Result<MachineDrainResult, MachineConnectionError> {
        let revocation = self.revoke(signal, drain_timeout)?;
        if revocation.draining_connections() == 0 {
            return Ok(MachineDrainResult::Completed { revocation });
        }
        let deadline = Instant::now()
            .checked_add(drain_timeout)
            .unwrap_or_else(Instant::now);
        loop {
            let notified = self.notify.notified();
            self.expire_draining(Instant::now())?;
            if !self.has_in_flight(signal.target())? {
                return Ok(MachineDrainResult::Completed { revocation });
            }
            let now = Instant::now();
            if now >= deadline {
                let forced_connections = self.force_revoke(signal.target())?;
                return Ok(MachineDrainResult::TimedOut {
                    revocation,
                    forced_connections,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::select! {
                _ = notified => {},
                _ = sleep(remaining) => {},
            }
        }
    }
    /// Transition expired draining records to `revoked`. This method is useful
    /// for listeners that run their own periodic cleanup loop.
    pub fn expire_draining(&self, now: Instant) -> Result<usize, MachineConnectionError> {
        let mut inner = self.lock()?;
        let expired = expire_draining_locked(&mut inner, now);
        drop(inner);
        if expired > 0 {
            self.notify.notify_waiters();
        }
        Ok(expired)
    }
    fn force_revoke(
        &self,
        target: &MachineRevocationTarget,
    ) -> Result<usize, MachineConnectionError> {
        let mut inner = self.lock()?;
        let mut forced = 0;
        for record in inner.connections.values_mut() {
            if target.matches(&record.identity) && record.in_flight_requests > 0 {
                if record.state != MachineConnectionState::Revoked {
                    record.state = MachineConnectionState::Revoked;
                    record.drain_deadline = None;
                }
                forced += 1;
            }
        }
        drop(inner);
        if forced > 0 {
            self.notify.notify_waiters();
        }
        Ok(forced)
    }
    fn has_in_flight(
        &self,
        target: &MachineRevocationTarget,
    ) -> Result<bool, MachineConnectionError> {
        let inner = self.lock()?;
        Ok(inner
            .connections
            .values()
            .any(|record| target.matches(&record.identity) && record.in_flight_requests > 0))
    }
    fn connection_state(
        &self,
        connection_id: &str,
    ) -> Result<MachineConnectionState, MachineConnectionError> {
        self.expire_draining(Instant::now())?;
        let inner = self.lock()?;
        inner
            .connections
            .get(connection_id)
            .map(|record| record.state)
            .ok_or(MachineConnectionError::ConnectionNotFound)
    }
    fn in_flight_requests(&self, connection_id: &str) -> Result<usize, MachineConnectionError> {
        let inner = self.lock()?;
        inner
            .connections
            .get(connection_id)
            .map(|record| record.in_flight_requests)
            .ok_or(MachineConnectionError::ConnectionNotFound)
    }
    fn begin_request(
        &self,
        connection_id: &str,
    ) -> Result<MachineRequestLease, MachineConnectionError> {
        self.expire_draining(Instant::now())?;
        let mut inner = self.lock()?;
        let record = inner
            .connections
            .get_mut(connection_id)
            .ok_or(MachineConnectionError::ConnectionNotFound)?;
        if record.state != MachineConnectionState::Active {
            return Err(MachineConnectionError::RequestRejected {
                state: record.state,
            });
        }
        record.in_flight_requests += 1;
        drop(inner);
        Ok(MachineRequestLease {
            registry: self.clone(),
            connection_id: connection_id.to_owned(),
        })
    }
    fn close_connection(
        &self,
        connection_id: &str,
    ) -> Result<MachineConnectionCloseResult, MachineConnectionError> {
        let mut inner = self.lock()?;
        let in_flight_requests = inner
            .connections
            .get(connection_id)
            .ok_or(MachineConnectionError::ConnectionNotFound)?
            .in_flight_requests;
        if in_flight_requests == 0 {
            inner.connections.remove(connection_id);
            drop(inner);
            self.notify.notify_waiters();
            return Ok(MachineConnectionCloseResult::Removed);
        }
        let record = inner
            .connections
            .get_mut(connection_id)
            .ok_or(MachineConnectionError::ConnectionNotFound)?;
        record.state = MachineConnectionState::Draining;
        record.close_requested = true;
        record.drain_deadline = None;
        drop(inner);
        self.notify.notify_waiters();
        Ok(MachineConnectionCloseResult::Draining { in_flight_requests })
    }
    fn finish_request(&self, connection_id: &str) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let should_notify = {
            let Some(record) = inner.connections.get_mut(connection_id) else {
                return;
            };
            if record.in_flight_requests > 0 {
                record.in_flight_requests -= 1;
            }
            if record.state == MachineConnectionState::Draining && record.in_flight_requests == 0 {
                if record.close_requested {
                    true
                } else {
                    record.state = MachineConnectionState::Revoked;
                    record.drain_deadline = None;
                    true
                }
            } else {
                false
            }
        };
        if should_notify {
            let close_requested = inner
                .connections
                .get(connection_id)
                .is_some_and(|record| record.close_requested);
            if close_requested {
                inner.connections.remove(connection_id);
            }
            drop(inner);
            self.notify.notify_waiters();
        }
    }
    fn lock(&self) -> Result<MutexGuard<'_, RegistryInner>, MachineConnectionError> {
        self.inner
            .lock()
            .map_err(|_| MachineConnectionError::StateUnavailable)
    }
}
fn expire_draining_locked(inner: &mut RegistryInner, now: Instant) -> usize {
    let mut expired = 0;
    for record in inner.connections.values_mut() {
        if record.state == MachineConnectionState::Draining
            && record
                .drain_deadline
                .is_some_and(|deadline| deadline <= now)
        {
            record.state = MachineConnectionState::Revoked;
            record.drain_deadline = None;
            expired += 1;
        }
    }
    expired
}

/// A handle to an admitted connection. It never contains a cached business
/// authorization decision. Each request must call [`Self::begin_request`].
#[derive(Clone)]
pub struct MachineConnectionHandle {
    registry: MachineConnectionRegistry,
    connection_id: String,
    identity: MachineConnectionIdentity,
}
impl MachineConnectionHandle {
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }
    pub fn identity(&self) -> &MachineConnectionIdentity {
        &self.identity
    }
    pub fn state(&self) -> Result<MachineConnectionState, MachineConnectionError> {
        self.registry.connection_state(&self.connection_id)
    }
    pub fn in_flight_requests(&self) -> Result<usize, MachineConnectionError> {
        self.registry.in_flight_requests(&self.connection_id)
    }
    pub fn begin_request(&self) -> Result<MachineRequestLease, MachineConnectionError> {
        self.registry.begin_request(&self.connection_id)
    }
    /// Remove an idle connection record, or mark an in-flight connection for
    /// removal after its current requests finish.
    pub fn close(&self) -> Result<MachineConnectionCloseResult, MachineConnectionError> {
        self.registry.close_connection(&self.connection_id)
    }
}

/// A request admission lease. Dropping it decrements the connection's
/// in-flight count and completes draining when the count reaches zero.
#[must_use]
pub struct MachineRequestLease {
    registry: MachineConnectionRegistry,
    connection_id: String,
}
impl fmt::Debug for MachineRequestLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MachineRequestLease")
            .field("connection_id", &self.connection_id)
            .finish()
    }
}
impl Drop for MachineRequestLease {
    fn drop(&mut self) {
        self.registry.finish_request(&self.connection_id);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachineConnectionError {
    InvalidIdentifier(&'static str),
    InvalidCertificateFingerprint,
    InvalidRevocationEpoch,
    DuplicateConnection,
    BindingRevoked,
    CertificateRevoked,
    ConnectionNotFound,
    RequestRejected { state: MachineConnectionState },
    StateUnavailable,
}
impl fmt::Display for MachineConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(field) => write!(formatter, "{field}_invalid"),
            Self::InvalidCertificateFingerprint => {
                formatter.write_str("certificate_sha256_invalid")
            }
            Self::InvalidRevocationEpoch => formatter.write_str("revocation_epoch_invalid"),
            Self::DuplicateConnection => formatter.write_str("machine_connection_duplicate"),
            Self::BindingRevoked => formatter.write_str("machine_binding_revoked"),
            Self::CertificateRevoked => formatter.write_str("machine_certificate_revoked"),
            Self::ConnectionNotFound => formatter.write_str("machine_connection_not_found"),
            Self::RequestRejected { state } => {
                write!(
                    formatter,
                    "machine_connection_request_rejected:{}",
                    state.as_str()
                )
            }
            Self::StateUnavailable => formatter.write_str("machine_connection_state_unavailable"),
        }
    }
}
impl std::error::Error for MachineConnectionError {}
fn normalize_identifier(
    value: String,
    field: &'static str,
) -> Result<String, MachineConnectionError> {
    let value = value.trim().to_owned();
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(MachineConnectionError::InvalidIdentifier(field));
    }
    Ok(value)
}
fn certificate_fingerprint(value: String) -> Result<String, MachineConnectionError> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MachineConnectionError::InvalidCertificateFingerprint);
    }
    Ok(value)
}
