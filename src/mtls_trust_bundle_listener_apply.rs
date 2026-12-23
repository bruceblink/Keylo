//! Apply an already validated trust snapshot to a machine mTLS listener.
//!
//! This module only connects existing explicit boundaries. It does not read a
//! database, watch files, distribute snapshots, or close established
//! connections. The caller owns snapshot publication and lifecycle control.

use std::{fmt, path::Path};

use crate::{
    machine_mtls_listener::{
        MachineMtlsListener, MachineMtlsListenerConfigHandle, MachineMtlsListenerError,
    },
    mtls_trust_bundle_runtime::{
        MachineTrustBundleRuntime, TrustBundleRuntimeError, TrustBundleVersionMetadata,
    },
    mtls_trust_bundle_server::{
        build_machine_server_config_from_snapshot, TrustBundleServerConfigError,
    },
};

/// Errors returned while applying a published snapshot to a listener.
#[derive(Debug)]
pub enum TrustBundleListenerApplyError {
    Runtime(TrustBundleRuntimeError),
    SnapshotUnavailable,
    ServerConfig(TrustBundleServerConfigError),
    Listener(MachineMtlsListenerError),
}

pub(crate) trait TrustBundleListenerConfigTarget {
    fn replace_server_config(
        &self,
        server_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> Result<(), MachineMtlsListenerError>;
}

impl TrustBundleListenerConfigTarget for MachineMtlsListener {
    fn replace_server_config(
        &self,
        server_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> Result<(), MachineMtlsListenerError> {
        MachineMtlsListener::replace_server_config(self, server_config)
    }
}

impl TrustBundleListenerConfigTarget for MachineMtlsListenerConfigHandle {
    fn replace_server_config(
        &self,
        server_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> Result<(), MachineMtlsListenerError> {
        MachineMtlsListenerConfigHandle::replace_server_config(self, server_config)
    }
}

impl fmt::Display for TrustBundleListenerApplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(error) => write!(formatter, "trust_bundle_listener_runtime:{error}"),
            Self::SnapshotUnavailable => {
                formatter.write_str("trust_bundle_listener_snapshot_unavailable")
            }
            Self::ServerConfig(error) => {
                write!(formatter, "trust_bundle_listener_server_config:{error}")
            }
            Self::Listener(error) => write!(formatter, "trust_bundle_listener_replace:{error}"),
        }
    }
}

impl std::error::Error for TrustBundleListenerApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(error) => Some(error),
            Self::ServerConfig(error) => Some(error),
            Self::Listener(error) => Some(error),
            Self::SnapshotUnavailable => None,
        }
    }
}

/// Apply the runtime's current trust snapshot to future listener handshakes.
pub fn apply_trust_bundle_snapshot_to_listener(
    runtime: &MachineTrustBundleRuntime,
    server_certificate_path: &Path,
    server_private_key_path: &Path,
    listener: &MachineMtlsListener,
) -> Result<TrustBundleVersionMetadata, TrustBundleListenerApplyError> {
    apply_trust_bundle_snapshot_to_config_target(
        runtime,
        server_certificate_path,
        server_private_key_path,
        listener,
    )
}

/// Apply the runtime snapshot through a cloneable listener configuration handle.
pub fn apply_trust_bundle_snapshot_to_listener_handle(
    runtime: &MachineTrustBundleRuntime,
    server_certificate_path: &Path,
    server_private_key_path: &Path,
    handle: &MachineMtlsListenerConfigHandle,
) -> Result<TrustBundleVersionMetadata, TrustBundleListenerApplyError> {
    apply_trust_bundle_snapshot_to_config_target(
        runtime,
        server_certificate_path,
        server_private_key_path,
        handle,
    )
}

pub(crate) fn apply_trust_bundle_snapshot_to_config_target<T: TrustBundleListenerConfigTarget>(
    runtime: &MachineTrustBundleRuntime,
    server_certificate_path: &Path,
    server_private_key_path: &Path,
    target: &T,
) -> Result<TrustBundleVersionMetadata, TrustBundleListenerApplyError> {
    let snapshot = runtime
        .snapshot()
        .map_err(TrustBundleListenerApplyError::Runtime)?
        .ok_or(TrustBundleListenerApplyError::SnapshotUnavailable)?;
    let server_config = build_machine_server_config_from_snapshot(
        server_certificate_path,
        server_private_key_path,
        &snapshot,
    )
    .map_err(TrustBundleListenerApplyError::ServerConfig)?;
    target
        .replace_server_config(server_config)
        .map_err(TrustBundleListenerApplyError::Listener)?;
    Ok(snapshot.metadata)
}
