//! Adapt one verified CRL refresh task to the persistent scheduler worker.
//!
//! This module validates the task type, delegates metadata revalidation and
//! public artifact binding to the T5.20 preparation boundary, and returns only
//! public result metadata. It does not claim, complete or requeue a task, and
//! it does not execute a signer or persist certificate material.

use std::{error::Error, fmt};

use anyhow::Error as AnyhowError;
use serde_json::{json, Value};
use sqlx::PgPool;

use crate::models::SchedulerTaskExecution;
use crate::private_ca_crl_artifact::VerifiedCrlArtifact;
use crate::private_ca_crl_freshness::{
    validate_verified_crl_freshness, CrlFreshnessError, CrlFreshnessPolicy,
};
use crate::private_ca_crl_refresh_execution::{
    prepare_private_ca_crl_refresh_artifact, PrivateCaCrlRefreshExecutionPreparationError,
};
use crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_REFRESH_TASK_TYPE;
use crate::private_ca_crl_signer::CrlSignerResult;

/// Stable error for a scheduler task of another type.
pub const PRIVATE_CA_CRL_EXECUTOR_TASK_TYPE_INVALID: &str =
    "private_ca_crl_executor_task_type_invalid";

/// Stable failures returned by the CRL refresh executor adapter.
#[derive(Debug)]
pub enum PrivateCaCrlRefreshExecutorError {
    TaskTypeInvalid,
    MetadataInvalid,
    Stale,
    RevalidationFailed(AnyhowError),
    SignerResult(crate::private_ca_crl_signer::CrlSignerResultError),
    Freshness(CrlFreshnessError),
}

impl PrivateCaCrlRefreshExecutorError {
    /// Return the stable code persisted by a future scheduler worker.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TaskTypeInvalid => PRIVATE_CA_CRL_EXECUTOR_TASK_TYPE_INVALID,
            Self::MetadataInvalid => {
                crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_METADATA_INVALID
            }
            Self::Stale => crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_TASK_STALE,
            Self::RevalidationFailed(_) => {
                crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_REVALIDATION_FAILED
            }
            Self::SignerResult(error) => error.code(),
            Self::Freshness(error) => error.code(),
        }
    }

    /// Only an infrastructure failure during live database revalidation is
    /// safe to retry. Task metadata and signer result failures are permanent.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RevalidationFailed(_))
    }
}

impl fmt::Display for PrivateCaCrlRefreshExecutorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlRefreshExecutorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RevalidationFailed(error) => Some(error.root_cause()),
            Self::SignerResult(error) => Some(error),
            Self::Freshness(error) => Some(error),
            Self::TaskTypeInvalid | Self::MetadataInvalid | Self::Stale => None,
        }
    }
}

/// Build the public scheduler result for an accepted CRL artifact.
///
/// The result deliberately contains no DER, PEM, CSR, private key or signer
/// payload. The artifact and signer result have already been verified before
/// this function is called.
pub fn build_private_ca_crl_refresh_result(
    artifact: &VerifiedCrlArtifact,
    signer_result: &CrlSignerResult,
) -> Value {
    let metadata = artifact.metadata();
    json!({
        "artifact_sha256": artifact.artifact_sha256(),
        "snapshot_sha256": artifact.snapshot_sha256(),
        "issuer_certificate_sha256": signer_result.issuer_certificate_sha256(),
        "revoked_entry_count": artifact.snapshot_entry_count(),
        "issuer": metadata.issuer,
        "this_update": metadata.this_update,
        "next_update": metadata.next_update,
    })
}

/// Prepare one claimed CRL refresh task for a generic scheduler worker.
///
/// This adapter performs no scheduler state mutation. The caller remains
/// responsible for claim fencing and for passing the returned metadata to the
/// worker's completion path.
pub async fn execute_private_ca_crl_refresh_task(
    pool: &PgPool,
    task: &SchedulerTaskExecution,
    der: &[u8],
    issuer_der: &[u8],
    signer_result: &CrlSignerResult,
) -> Result<Value, PrivateCaCrlRefreshExecutorError> {
    if task.task_type != PRIVATE_CA_CRL_REFRESH_TASK_TYPE {
        return Err(PrivateCaCrlRefreshExecutorError::TaskTypeInvalid);
    }
    let prepared =
        prepare_private_ca_crl_refresh_artifact(pool, &task.input, der, issuer_der, signer_result)
            .await
            .map_err(map_preparation_error)?;
    Ok(build_private_ca_crl_refresh_result(
        prepared.artifact(),
        signer_result,
    ))
}

/// Execute one CRL refresh task and enforce the caller's fixed-time freshness
/// policy after the artifact and signer metadata pass all binding checks.
pub async fn execute_private_ca_crl_refresh_task_with_freshness(
    pool: &PgPool,
    task: &SchedulerTaskExecution,
    der: &[u8],
    issuer_der: &[u8],
    signer_result: &CrlSignerResult,
    as_of: i64,
    policy: CrlFreshnessPolicy,
) -> Result<Value, PrivateCaCrlRefreshExecutorError> {
    if task.task_type != PRIVATE_CA_CRL_REFRESH_TASK_TYPE {
        return Err(PrivateCaCrlRefreshExecutorError::TaskTypeInvalid);
    }
    let prepared =
        prepare_private_ca_crl_refresh_artifact(pool, &task.input, der, issuer_der, signer_result)
            .await
            .map_err(map_preparation_error)?;
    validate_verified_crl_freshness(prepared.artifact(), as_of, policy)
        .map_err(PrivateCaCrlRefreshExecutorError::Freshness)?;
    Ok(build_private_ca_crl_refresh_result(
        prepared.artifact(),
        signer_result,
    ))
}

fn map_preparation_error(
    error: PrivateCaCrlRefreshExecutionPreparationError,
) -> PrivateCaCrlRefreshExecutorError {
    match error {
        PrivateCaCrlRefreshExecutionPreparationError::MetadataInvalid => {
            PrivateCaCrlRefreshExecutorError::MetadataInvalid
        }
        PrivateCaCrlRefreshExecutionPreparationError::Stale => {
            PrivateCaCrlRefreshExecutorError::Stale
        }
        PrivateCaCrlRefreshExecutionPreparationError::RevalidationFailed(error) => {
            PrivateCaCrlRefreshExecutorError::RevalidationFailed(error)
        }
        PrivateCaCrlRefreshExecutionPreparationError::SignerResult(error) => {
            PrivateCaCrlRefreshExecutorError::SignerResult(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task(task_type: &str, input: Value) -> SchedulerTaskExecution {
        SchedulerTaskExecution {
            id: "crl-executor-task".to_owned(),
            task_type: task_type.to_owned(),
            task_version: 1,
            input,
            status: "running".to_owned(),
            attempts: 1,
            idempotency_key: Some("crl-executor-key".to_owned()),
            retry_limit: 3,
            timeout_seconds: 60,
            cancellation_policy: "cooperative".to_owned(),
        }
    }

    #[tokio::test]
    async fn wrong_task_type_fails_before_database_access() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool must be constructible");
        let error = execute_private_ca_crl_refresh_task(
            &pool,
            &task("other-task", json!({})),
            &[1],
            &[1],
            &invalid_signer_result(),
        )
        .await
        .expect_err("wrong task type must fail before database access");
        assert_eq!(error.code(), PRIVATE_CA_CRL_EXECUTOR_TASK_TYPE_INVALID);
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn malformed_task_metadata_is_permanent() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool must be constructible");
        let error = execute_private_ca_crl_refresh_task(
            &pool,
            &task(
                PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
                json!({"unexpected": true}),
            ),
            &[1],
            &[1],
            &invalid_signer_result(),
        )
        .await
        .expect_err("malformed task metadata must fail before database access");
        assert_eq!(
            error.code(),
            crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_METADATA_INVALID
        );
        assert!(!error.is_retryable());
    }

    #[test]
    fn freshness_failures_are_permanent_executor_errors() {
        let error = PrivateCaCrlRefreshExecutorError::Freshness(CrlFreshnessError::Stale);
        assert_eq!(
            error.code(),
            crate::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE
        );
        assert!(!error.is_retryable());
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
        .expect("test signer result must validate")
    }
}
