//! Poll a file-backed trust bundle and apply accepted snapshots to a listener.
//!
//! This module composes the file reload boundary with the existing listener
//! replacement boundary. It does not query a database, distribute state to
//! another process, or close connections that already completed a handshake.
//! A failed reload or listener replacement is logged and leaves the previous
//! runtime snapshot and listener configuration in place.

use std::{path::PathBuf, time::Duration};

use tokio::{sync::watch, time::interval};

use crate::{
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsListenerConfigHandle},
    mtls_trust_bundle_file::{
        publish_trust_bundle_file_candidate, read_trust_bundle_file, TrustBundleFileError,
    },
    mtls_trust_bundle_listener_apply::TrustBundleListenerConfigTarget,
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
    mtls_trust_bundle_server::build_machine_server_config_from_snapshot,
};

/// Paths and polling interval used by the file-backed listener watcher.
#[derive(Clone, Debug)]
pub struct TrustBundleFileListenerConfig {
    pub bundle_path: PathBuf,
    pub manifest_path: PathBuf,
    pub server_certificate_path: PathBuf,
    pub server_private_key_path: PathBuf,
    pub poll_interval: Duration,
}

/// Poll a PEM/manifest pair and apply each accepted snapshot to future
/// handshakes on `listener`.
///
/// The listener is borrowed so its lifetime remains owned by the caller. A
/// caller that runs this loop in a spawned task can move an `Arc` into that
/// task and borrow it inside the task. Zero intervals fail before a timer is
/// created. Shutdown and a dropped sender both return successfully.
pub async fn watch_trust_bundle_file_and_apply_listener(
    runtime: MachineTrustBundleRuntime,
    config: TrustBundleFileListenerConfig,
    listener: &MachineMtlsListener,
    shutdown: watch::Receiver<bool>,
) -> Result<(), TrustBundleFileError> {
    watch_trust_bundle_file_and_apply_target(runtime, config, listener, shutdown).await
}

/// Poll a PEM/manifest pair and apply accepted snapshots through a detached
/// listener configuration handle.
///
/// The handle shares only the listener acceptor state. It can be moved into a
/// lifecycle task without borrowing or taking ownership of the Axum TCP
/// listener. Existing connections remain on their original TLS configuration.
pub async fn watch_trust_bundle_file_and_apply_listener_handle(
    runtime: MachineTrustBundleRuntime,
    config: TrustBundleFileListenerConfig,
    handle: MachineMtlsListenerConfigHandle,
    shutdown: watch::Receiver<bool>,
) -> Result<(), TrustBundleFileError> {
    watch_trust_bundle_file_and_apply_target(runtime, config, &handle, shutdown).await
}

async fn watch_trust_bundle_file_and_apply_target<T: TrustBundleListenerConfigTarget>(
    runtime: MachineTrustBundleRuntime,
    config: TrustBundleFileListenerConfig,
    target: &T,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), TrustBundleFileError> {
    if config.poll_interval.is_zero() {
        return Err(TrustBundleFileError::InvalidPollInterval);
    }
    if *shutdown.borrow() {
        return Ok(());
    }

    let mut ticker = interval(config.poll_interval);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = ticker.tick() => {
                let previous = match runtime.snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        tracing::warn!(%error, "trust bundle runtime snapshot unavailable before file reload");
                        continue;
                    }
                };
                let candidate = match read_trust_bundle_file(&config.bundle_path, &config.manifest_path) {
                    Ok(candidate) => candidate,
                    Err(error) => {
                        tracing::warn!(error = %error, "trust bundle file candidate rejected for machine listener");
                        continue;
                    }
                };
                let candidate_runtime = MachineTrustBundleRuntime::new();
                if let Err(error) = publish_trust_bundle_file_candidate(&candidate_runtime, &candidate) {
                    tracing::warn!(error = %error, "trust bundle candidate failed runtime validation");
                    continue;
                }
                let Some(candidate_snapshot) = (match candidate_runtime.snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        tracing::warn!(%error, "trust bundle candidate snapshot unavailable");
                        continue;
                    }
                }) else {
                    tracing::warn!("trust bundle candidate snapshot missing");
                    continue;
                };
                if previous.as_ref().is_some_and(|snapshot|
                    snapshot.metadata == candidate_snapshot.metadata
                ) {
                    continue;
                }
                let server_config = match build_machine_server_config_from_snapshot(
                    &config.server_certificate_path,
                    &config.server_private_key_path,
                    &candidate_snapshot,
                ) {
                    Ok(config) => config,
                    Err(error) => {
                        tracing::warn!(error = %error, "trust bundle listener server configuration rejected");
                        continue;
                    }
                };
                let version = candidate.manifest.version;
                if let Err(error) = publish_trust_bundle_file_candidate(&runtime, &candidate) {
                    tracing::warn!(error = %error, "trust bundle file publication rejected for machine listener");
                    continue;
                }
                if let Err(error) = target.replace_server_config(server_config) {
                    match runtime.restore_snapshot_if_current(version, previous) {
                        Ok(true) => tracing::warn!(error = %error, "trust bundle snapshot apply rejected; previous runtime and listener state retained"),
                        Ok(false) => tracing::warn!(error = %error, "trust bundle snapshot apply rejected; runtime changed before rollback"),
                        Err(rollback_error) => tracing::warn!(error = %error, %rollback_error, "trust bundle snapshot apply rejected; runtime rollback failed"),
                    }
                } else {
                    tracing::info!(version, "machine trust bundle applied to listener");
                }
            }
        }
    }
}
