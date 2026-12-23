//! Tokio service loops for the private CA signer IPC boundary.
//!
//! This module adds process-lifecycle behavior around the metadata-only Unix
//! transport. It does not define a wire format or carry certificate material.

use std::sync::Arc;

use tokio::{net::UnixListener, sync::watch};

use crate::{
    private_ca_signer::RestrictedCertificateSigner,
    private_ca_signer_ipc::{peer_uid, serve_stream, SignerIpcError},
};

/// Serve signer requests until shutdown while enforcing a same-host UID allowlist.
///
/// The allowlist is checked before request bytes are read. A rejected peer or
/// malformed connection is isolated to that connection; listener failures are
/// returned because the service can no longer accept work safely.
pub async fn serve_until_shutdown_for_users(
    listener: &UnixListener,
    allowed_uids: &[u32],
    signer: Arc<dyn RestrictedCertificateSigner>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), SignerIpcError> {
    let expected_uid = allowed_uids
        .first()
        .copied()
        .ok_or(SignerIpcError::PeerIdentityAllowlistEmpty)?;
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(SignerIpcError::Accept)?;
                let actual_uid = match peer_uid(&stream) {
                    Ok(uid) => uid,
                    Err(error) => {
                        tracing::warn!(error = %error, "private CA signer peer identity failed");
                        continue;
                    }
                };
                if !allowed_uids.contains(&actual_uid) {
                    tracing::warn!(expected_uid, actual_uid, "private CA signer peer UID rejected");
                    continue;
                }
                if let Err(error) = serve_stream(stream, Arc::clone(&signer)).await {
                    tracing::warn!(error = %error, "private CA signer IPC connection failed");
                }
            }
        }
    }
}
