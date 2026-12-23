//! Adapt one certificate renewal task to the persistent scheduler worker.
//!
//! This boundary validates the task type, revalidates the current certificate
//! metadata and returns only public renewal metadata. It does not claim,
//! complete or requeue a task, and it never invokes a signer or CA.

use std::{error::Error, fmt};

use anyhow::Error as AnyhowError;
use chrono::NaiveDateTime;
use serde_json::{json, Value};
use sqlx::PgPool;

use crate::models::{CertificateRenewalCandidate, SchedulerTaskExecution};
use crate::private_ca_renewal_scheduler::{
    prepare_certificate_renewal_task, CertificateRenewalTaskPreparationError,
    PRIVATE_CA_RENEWAL_METADATA_INVALID, PRIVATE_CA_RENEWAL_REVALIDATION_FAILED,
    PRIVATE_CA_RENEWAL_TASK_STALE, PRIVATE_CA_RENEWAL_TASK_TYPE,
};

/// Stable error for a scheduler task of another type.
pub const PRIVATE_CA_RENEWAL_EXECUTOR_TASK_TYPE_INVALID: &str =
    "private_ca_renewal_executor_task_type_invalid";

/// Stable failures returned by the renewal executor adapter.
#[derive(Debug)]
pub enum PrivateCaRenewalExecutorError {
    TaskTypeInvalid,
    MetadataInvalid,
    Stale,
    RevalidationFailed(AnyhowError),
}

impl PrivateCaRenewalExecutorError {
    /// Return the stable code persisted by a future scheduler worker.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TaskTypeInvalid => PRIVATE_CA_RENEWAL_EXECUTOR_TASK_TYPE_INVALID,
            Self::MetadataInvalid => PRIVATE_CA_RENEWAL_METADATA_INVALID,
            Self::Stale => PRIVATE_CA_RENEWAL_TASK_STALE,
            Self::RevalidationFailed(_) => PRIVATE_CA_RENEWAL_REVALIDATION_FAILED,
        }
    }

    /// Only live database failures are safe to retry.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RevalidationFailed(_))
    }
}

impl fmt::Display for PrivateCaRenewalExecutorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaRenewalExecutorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RevalidationFailed(error) => Some(error.root_cause()),
            Self::TaskTypeInvalid | Self::MetadataInvalid | Self::Stale => None,
        }
    }
}

/// Build the public result for an accepted renewal candidate.
///
/// The result is deliberately restricted to candidate metadata. Certificate
/// bytes, PEM, CSR, private key and signer data are not accepted here.
pub fn build_private_ca_renewal_result(candidate: &CertificateRenewalCandidate) -> Value {
    json!({
        "certificate_id": candidate.id,
        "tenant_id": candidate.tenant_id,
        "organization_id": candidate.organization_id,
        "order_id": candidate.order_id,
        "trust_domain_id": candidate.trust_domain_id,
        "profile_id": candidate.profile_id,
        "serial_number": candidate.serial_number,
        "certificate_sha256": candidate.certificate_sha256,
        "subject": candidate.subject,
        "status": "issued",
        "not_before": format_timestamp(candidate.not_before),
        "not_after": format_timestamp(candidate.not_after),
    })
}

/// Prepare one claimed renewal task for a generic scheduler worker.
///
/// This adapter performs no scheduler state mutation. The caller remains
/// responsible for claim fencing and for passing the returned metadata to the
/// worker completion path.
pub async fn execute_private_ca_renewal_task(
    pool: &PgPool,
    task: &SchedulerTaskExecution,
    as_of: NaiveDateTime,
) -> Result<Value, PrivateCaRenewalExecutorError> {
    if task.task_type != PRIVATE_CA_RENEWAL_TASK_TYPE {
        return Err(PrivateCaRenewalExecutorError::TaskTypeInvalid);
    }
    let candidate = prepare_certificate_renewal_task(pool, &task.input, as_of)
        .await
        .map_err(map_preparation_error)?;
    Ok(build_private_ca_renewal_result(&candidate))
}

fn map_preparation_error(
    error: CertificateRenewalTaskPreparationError,
) -> PrivateCaRenewalExecutorError {
    match error {
        CertificateRenewalTaskPreparationError::MetadataInvalid(_) => {
            PrivateCaRenewalExecutorError::MetadataInvalid
        }
        CertificateRenewalTaskPreparationError::Stale => PrivateCaRenewalExecutorError::Stale,
        CertificateRenewalTaskPreparationError::RevalidationFailed(error) => {
            PrivateCaRenewalExecutorError::RevalidationFailed(error)
        }
    }
}

fn format_timestamp(value: NaiveDateTime) -> String {
    value.format("%Y-%m-%dT%H:%M:%S%.f").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task(task_type: &str, input: Value) -> SchedulerTaskExecution {
        SchedulerTaskExecution {
            id: "renewal-executor-task".to_owned(),
            task_type: task_type.to_owned(),
            task_version: 1,
            input,
            status: "running".to_owned(),
            attempts: 1,
            idempotency_key: Some("renewal-executor-key".to_owned()),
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
        let error = execute_private_ca_renewal_task(
            &pool,
            &task("other-task", json!({})),
            NaiveDateTime::MIN,
        )
        .await
        .expect_err("wrong task type must fail before database access");
        assert_eq!(error.code(), PRIVATE_CA_RENEWAL_EXECUTOR_TASK_TYPE_INVALID);
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn malformed_task_metadata_is_permanent() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool must be constructible");
        let error = execute_private_ca_renewal_task(
            &pool,
            &task(PRIVATE_CA_RENEWAL_TASK_TYPE, json!({"unexpected": true})),
            NaiveDateTime::MIN,
        )
        .await
        .expect_err("malformed task metadata must fail before database access");
        assert_eq!(error.code(), PRIVATE_CA_RENEWAL_METADATA_INVALID);
        assert!(!error.is_retryable());
    }
}
