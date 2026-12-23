//! Prepare a CRL refresh artifact for a future scheduler executor.
//!
//! The preparation boundary revalidates the persisted metadata-only refresh
//! task and then binds the caller-supplied public DER to the current snapshot
//! and signer result. It does not claim or complete a scheduler task, write
//! database state, execute a signer, or persist certificate material.

use std::{error::Error, fmt};

use anyhow::Error as AnyhowError;
use serde_json::Value;
use sqlx::PgPool;

use crate::models::CertificateRevocationListSnapshot;
use crate::private_ca_crl_artifact::VerifiedCrlArtifact;
use crate::private_ca_crl_scheduler::{
    prepare_private_ca_crl_refresh_task, PrivateCaCrlRefreshTaskPreparationError,
    PRIVATE_CA_CRL_METADATA_INVALID, PRIVATE_CA_CRL_REVALIDATION_FAILED, PRIVATE_CA_CRL_TASK_STALE,
};
use crate::private_ca_crl_signer::{
    bind_verified_crl_signer_result, CrlSignerResult, CrlSignerResultError,
};

/// Owned public output accepted by a future executor boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedPrivateCaCrlRefreshArtifact {
    snapshot: CertificateRevocationListSnapshot,
    artifact: VerifiedCrlArtifact,
}

impl PreparedPrivateCaCrlRefreshArtifact {
    /// Return the live metadata snapshot used for artifact verification.
    pub fn snapshot(&self) -> &CertificateRevocationListSnapshot {
        &self.snapshot
    }

    /// Return the verified public CRL artifact.
    pub fn artifact(&self) -> &VerifiedCrlArtifact {
        &self.artifact
    }
}

/// Stable failures for task revalidation and signer result binding.
#[derive(Debug)]
pub enum PrivateCaCrlRefreshExecutionPreparationError {
    MetadataInvalid,
    Stale,
    RevalidationFailed(AnyhowError),
    SignerResult(CrlSignerResultError),
}

impl PrivateCaCrlRefreshExecutionPreparationError {
    /// Return the stable code used by a future scheduler executor.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MetadataInvalid => PRIVATE_CA_CRL_METADATA_INVALID,
            Self::Stale => PRIVATE_CA_CRL_TASK_STALE,
            Self::RevalidationFailed(_) => PRIVATE_CA_CRL_REVALIDATION_FAILED,
            Self::SignerResult(error) => error.code(),
        }
    }

    /// Only live database failures are retryable at this boundary.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RevalidationFailed(_))
    }
}

impl fmt::Display for PrivateCaCrlRefreshExecutionPreparationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlRefreshExecutionPreparationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RevalidationFailed(error) => Some(error.root_cause()),
            Self::SignerResult(error) => Some(error),
            Self::MetadataInvalid | Self::Stale => None,
        }
    }
}

/// Revalidate one refresh task and bind its public artifact in one read-only
/// operation. The caller remains responsible for scheduler claim fencing and
/// for deciding how an accepted artifact is delivered or persisted later.
pub async fn prepare_private_ca_crl_refresh_artifact(
    pool: &PgPool,
    input: &Value,
    der: &[u8],
    issuer_der: &[u8],
    signer_result: &CrlSignerResult,
) -> Result<PreparedPrivateCaCrlRefreshArtifact, PrivateCaCrlRefreshExecutionPreparationError> {
    let snapshot = prepare_private_ca_crl_refresh_task(pool, input)
        .await
        .map_err(map_task_preparation_error)?;
    let artifact = bind_verified_crl_signer_result(der, issuer_der, &snapshot, signer_result)
        .map_err(PrivateCaCrlRefreshExecutionPreparationError::SignerResult)?;
    Ok(PreparedPrivateCaCrlRefreshArtifact { snapshot, artifact })
}

fn map_task_preparation_error(
    error: PrivateCaCrlRefreshTaskPreparationError,
) -> PrivateCaCrlRefreshExecutionPreparationError {
    match error {
        PrivateCaCrlRefreshTaskPreparationError::MetadataInvalid => {
            PrivateCaCrlRefreshExecutionPreparationError::MetadataInvalid
        }
        PrivateCaCrlRefreshTaskPreparationError::Stale => {
            PrivateCaCrlRefreshExecutionPreparationError::Stale
        }
        PrivateCaCrlRefreshTaskPreparationError::RevalidationFailed(error) => {
            PrivateCaCrlRefreshExecutionPreparationError::RevalidationFailed(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn malformed_task_input_fails_before_database_access() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool must be constructible");
        let error = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &json!({"unexpected": true}),
            &[1],
            &[1],
            &invalid_signer_result(),
        )
        .await
        .expect_err("malformed task input must fail before database access");
        assert_eq!(error.code(), PRIVATE_CA_CRL_METADATA_INVALID);
        assert!(!error.is_retryable());
    }

    #[test]
    fn task_preparation_error_mapping_preserves_stable_classes() {
        assert_eq!(
            map_task_preparation_error(PrivateCaCrlRefreshTaskPreparationError::Stale).code(),
            PRIVATE_CA_CRL_TASK_STALE
        );
        assert_eq!(
            map_task_preparation_error(PrivateCaCrlRefreshTaskPreparationError::MetadataInvalid)
                .code(),
            PRIVATE_CA_CRL_METADATA_INVALID
        );
        let error = map_task_preparation_error(
            PrivateCaCrlRefreshTaskPreparationError::RevalidationFailed(anyhow::anyhow!(
                "database unavailable"
            )),
        );
        assert_eq!(error.code(), PRIVATE_CA_CRL_REVALIDATION_FAILED);
        assert!(error.is_retryable());
    }

    fn invalid_signer_result() -> CrlSignerResult {
        CrlSignerResult::new(
            &"0".repeat(64),
            &"1".repeat(64),
            &"2".repeat(64),
            0,
            crate::private_ca_crl_artifact::CrlArtifactMetadata {
                issuer: "issuer".to_owned(),
                this_update: 0,
                next_update: None,
            },
        )
        .expect("test signer result metadata must validate")
    }
}
