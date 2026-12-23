//! Run one certificate renewal task through the persistent Tokio scheduler.
//!
//! The generic scheduler owns claiming, lease renewal, fencing, completion and
//! retry persistence. This adapter only maps the metadata-only renewal executor
//! into that callback shape and never calls scheduler state functions directly.

use chrono::NaiveDateTime;
use serde_json::{json, Value};
use sqlx::PgPool;

use crate::models::IssuedCertificate;
use crate::private_ca_certificate_delivery::VerifiedCertificateArtifact;
use crate::private_ca_csr::{CsrRequestedExtensions, VerifiedCertificateRequest};
use crate::private_ca_policy::CertificateRequestPolicy;
use crate::private_ca_renewal_executor::execute_private_ca_renewal_task;
use crate::private_ca_renewal_scheduler::PRIVATE_CA_RENEWAL_TASK_TYPE;
use crate::scheduler_worker::{ExecutionFailure, SchedulerWorker, SchedulerWorkerReport};

/// Owned metadata required to issue one certificate for a renewal order.
///
/// The context contains only already verified request metadata and a public
/// certificate artifact. It never owns CSR, PEM, certificate private-key or
/// signer credential bytes.
#[derive(Clone, Debug)]
pub struct RenewalSignerRequestContext {
    source_certificate_id: String,
    idempotency_key: String,
    verified_request: VerifiedCertificateRequest,
    policy: CertificateRequestPolicy,
    requested_extensions: CsrRequestedExtensions,
    expected_spiffe_uri: Option<String>,
    artifact: VerifiedCertificateArtifact,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
}

impl RenewalSignerRequestContext {
    /// Construct one owned signer context from verified metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source_certificate_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        verified_request: VerifiedCertificateRequest,
        policy: CertificateRequestPolicy,
        requested_extensions: CsrRequestedExtensions,
        expected_spiffe_uri: Option<String>,
        artifact: VerifiedCertificateArtifact,
        not_before: NaiveDateTime,
        not_after: NaiveDateTime,
    ) -> Self {
        Self {
            source_certificate_id: source_certificate_id.into(),
            idempotency_key: idempotency_key.into(),
            verified_request,
            policy,
            requested_extensions,
            expected_spiffe_uri,
            artifact,
            not_before,
            not_after,
        }
    }

    pub fn source_certificate_id(&self) -> &str {
        &self.source_certificate_id
    }

    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    pub fn verified_request(&self) -> &VerifiedCertificateRequest {
        &self.verified_request
    }

    pub fn policy(&self) -> &CertificateRequestPolicy {
        &self.policy
    }

    pub fn requested_extensions(&self) -> &CsrRequestedExtensions {
        &self.requested_extensions
    }

    pub fn expected_spiffe_uri(&self) -> Option<&str> {
        self.expected_spiffe_uri.as_deref()
    }

    pub fn artifact(&self) -> &VerifiedCertificateArtifact {
        &self.artifact
    }

    pub fn not_before(&self) -> NaiveDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> NaiveDateTime {
        self.not_after
    }
}

/// Build the public scheduler result for an issued renewal certificate.
///
/// The result deliberately contains only the same metadata allowlist used by
/// the metadata-only renewal executor. Status and audit timestamps remain in
/// the database, while certificate bytes, CSR, private key and signer payload
/// never cross the scheduler result boundary.
pub fn build_renewal_issued_result(certificate: &IssuedCertificate) -> Value {
    json!({
        "certificate_id": certificate.id,
        "tenant_id": certificate.tenant_id,
        "organization_id": certificate.organization_id,
        "order_id": certificate.order_id,
        "trust_domain_id": certificate.trust_domain_id,
        "profile_id": certificate.profile_id,
        "serial_number": certificate.serial_number,
        "certificate_sha256": certificate.certificate_sha256,
        "subject": certificate.subject,
        "status": certificate.status,
        "not_before": certificate.not_before.format("%Y-%m-%dT%H:%M:%S%.f").to_string(),
        "not_after": certificate.not_after.format("%Y-%m-%dT%H:%M:%S%.f").to_string(),
    })
}

/// Claim and execute one renewal task through the generic scheduler worker.
///
/// The callback accepts only the task metadata and returns the public result
/// produced by `execute_private_ca_renewal_task`. The worker performs all
/// claim, lease, fencing and completion/requeue writes.
pub async fn run_private_ca_renewal_once(
    worker: &SchedulerWorker,
    pool: &PgPool,
    as_of: NaiveDateTime,
) -> anyhow::Result<Option<SchedulerWorkerReport>> {
    let pool = pool.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_RENEWAL_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                async move {
                    execute_private_ca_renewal_task(&pool, &task, as_of)
                        .await
                        .map_err(|error| {
                            if error.is_retryable() {
                                ExecutionFailure::retryable(error.code(), error.to_string())
                            } else {
                                ExecutionFailure::permanent(error.code(), error.to_string())
                            }
                        })
                }
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_ca_renewal_executor::PrivateCaRenewalExecutorError;

    #[test]
    fn executor_failure_mapping_preserves_retry_classification() {
        let permanent = PrivateCaRenewalExecutorError::Stale;
        let permanent_failure = map_failure(permanent);
        assert!(!permanent_failure.retryable);
        assert_eq!(permanent_failure.code, "private_ca_renewal_task_stale");

        let retryable = PrivateCaRenewalExecutorError::RevalidationFailed(anyhow::anyhow!(
            "database unavailable"
        ));
        let retryable_failure = map_failure(retryable);
        assert!(retryable_failure.retryable);
        assert_eq!(
            retryable_failure.code,
            "private_ca_renewal_revalidation_failed"
        );
    }

    fn map_failure(error: PrivateCaRenewalExecutorError) -> ExecutionFailure {
        if error.is_retryable() {
            ExecutionFailure::retryable(error.code(), error.to_string())
        } else {
            ExecutionFailure::permanent(error.code(), error.to_string())
        }
    }
}
