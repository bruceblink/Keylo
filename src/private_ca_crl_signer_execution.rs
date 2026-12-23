//! Unix-only execution adapter for the metadata-only private CA CRL signer.
//!
//! The adapter converts one validated metadata snapshot into the bounded CRL
//! signer IPC request, performs one protected client exchange, and returns the
//! public bytes and signer metadata accepted by the CRL refresh worker. It does
//! not read or persist private keys, certificates, PEM, CSR or credentials.

#![cfg(unix)]

use std::{error::Error, fmt};

use crate::{
    models::{CertificateRevocationListSnapshot, CertificateRevocationListSnapshotError},
    private_ca_crl_signer_client::{PrivateCaCrlSignerClient, PrivateCaCrlSignerClientError},
    private_ca_crl_signer_ipc::{CrlSignerIpcError, CrlSignerIpcRequest},
    private_ca_crl_worker::{CrlRefreshArtifactInput, CrlRefreshArtifactInputError},
};

/// Stable code for invalid snapshot metadata discovered before socket access.
pub const PRIVATE_CA_CRL_SIGNER_EXECUTION_SNAPSHOT_INVALID: &str =
    "private_ca_crl_signer_execution_snapshot_invalid";
/// Stable code for a request that cannot be represented by the signer IPC DTO.
pub const PRIVATE_CA_CRL_SIGNER_EXECUTION_REQUEST_INVALID: &str =
    "private_ca_crl_signer_execution_request_invalid";
/// Stable code for a client result that cannot become a refresh artifact input.
pub const PRIVATE_CA_CRL_SIGNER_EXECUTION_ARTIFACT_INVALID: &str =
    "private_ca_crl_signer_execution_artifact_invalid";

/// Errors returned by the CRL signer execution adapter.
#[derive(Debug)]
pub enum PrivateCaCrlSignerExecutionError {
    /// Snapshot validation failed before any IPC connection was attempted.
    Snapshot(CertificateRevocationListSnapshotError),
    /// The snapshot fields did not satisfy the bounded IPC request contract.
    Request(CrlSignerIpcError),
    /// The protected Unix client could not complete the exchange.
    Client(PrivateCaCrlSignerClientError),
    /// The bounded public response could not be converted to worker input.
    Artifact(CrlRefreshArtifactInputError),
}

impl PrivateCaCrlSignerExecutionError {
    /// Return the stable code used by logs and scheduler error metadata.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Snapshot(_) => PRIVATE_CA_CRL_SIGNER_EXECUTION_SNAPSHOT_INVALID,
            Self::Request(_) => PRIVATE_CA_CRL_SIGNER_EXECUTION_REQUEST_INVALID,
            Self::Client(error) => error.code(),
            Self::Artifact(_) => PRIVATE_CA_CRL_SIGNER_EXECUTION_ARTIFACT_INVALID,
        }
    }

    /// Only protected-client infrastructure failures are safe to retry.
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Client(error) => error.is_retryable(),
            Self::Snapshot(_) | Self::Request(_) | Self::Artifact(_) => false,
        }
    }
}

impl fmt::Display for PrivateCaCrlSignerExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlSignerExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Snapshot(error) => Some(error),
            Self::Request(error) => Some(error),
            Self::Client(error) => Some(error),
            Self::Artifact(error) => Some(error),
        }
    }
}

/// Build and execute one CRL signer request for a metadata-only snapshot.
///
/// Snapshot and request validation run before `client.sign`, so malformed
/// metadata never reaches the signer socket. The returned value owns only the
/// bounded public CRL DER, issuer certificate DER and signer result metadata.
pub async fn execute_private_ca_crl_signing(
    snapshot: &CertificateRevocationListSnapshot,
    client: &PrivateCaCrlSignerClient,
) -> Result<CrlRefreshArtifactInput, PrivateCaCrlSignerExecutionError> {
    let snapshot_sha256 = snapshot
        .canonical_sha256()
        .map_err(PrivateCaCrlSignerExecutionError::Snapshot)?;
    let request = CrlSignerIpcRequest::new(
        snapshot.trust_domain_id.clone(),
        snapshot_sha256,
        snapshot.entries.len(),
        snapshot
            .entries
            .iter()
            .map(|entry| entry.serial_number.clone())
            .collect(),
    )
    .map_err(PrivateCaCrlSignerExecutionError::Request)?;
    let response = client
        .sign(&request)
        .await
        .map_err(PrivateCaCrlSignerExecutionError::Client)?;
    CrlRefreshArtifactInput::new(
        response.der().to_vec(),
        response.issuer_der().to_vec(),
        response.signer_result().clone(),
    )
    .map_err(PrivateCaCrlSignerExecutionError::Artifact)
}

/// Descriptive alias for callers that use the CRL refresh terminology.
pub type PrivateCaCrlRefreshExecutionError = PrivateCaCrlSignerExecutionError;

/// Execute one CRL refresh signer call through the protected Unix client.
pub async fn execute_private_ca_crl_refresh(
    snapshot: &CertificateRevocationListSnapshot,
    client: &PrivateCaCrlSignerClient,
) -> Result<CrlRefreshArtifactInput, PrivateCaCrlSignerExecutionError> {
    execute_private_ca_crl_signing(snapshot, client).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_and_client_error_classes_have_stable_codes() {
        let snapshot = PrivateCaCrlSignerExecutionError::Snapshot(
            CertificateRevocationListSnapshotError::SnapshotDomainInvalid,
        );
        assert_eq!(
            snapshot.code(),
            PRIVATE_CA_CRL_SIGNER_EXECUTION_SNAPSHOT_INVALID
        );
        assert!(!snapshot.is_retryable());

        let client =
            PrivateCaCrlSignerExecutionError::Client(PrivateCaCrlSignerClientError::Timeout);
        assert_eq!(client.code(), "private_ca_crl_signer_client_timeout");
        assert!(client.is_retryable());
    }
}
