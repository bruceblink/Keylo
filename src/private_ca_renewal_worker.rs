//! Run one certificate renewal task through the persistent Tokio scheduler.
//!
//! The generic scheduler owns claiming, lease renewal, fencing, completion and
//! retry persistence. This adapter only maps the metadata-only renewal executor
//! into that callback shape and never calls scheduler state functions directly.

use std::future::Future;

use chrono::NaiveDateTime;
use serde_json::{json, Value};
use sqlx::PgPool;

#[cfg(unix)]
use crate::db;
use crate::models::IssuedCertificate;
use crate::private_ca_certificate_delivery::VerifiedCertificateArtifact;
use crate::private_ca_csr::{CsrRequestedExtensions, VerifiedCertificateRequest};
#[cfg(unix)]
use crate::private_ca_issuance::submit_verified_certificate_issuance;
#[cfg(unix)]
use crate::private_ca_issuance::CertificateIssuanceError;
use crate::private_ca_policy::CertificateRequestPolicy;
use crate::private_ca_renewal_executor::execute_private_ca_renewal_task;
use crate::private_ca_renewal_scheduler::PRIVATE_CA_RENEWAL_TASK_TYPE;
#[cfg(unix)]
use crate::private_ca_renewal_scheduler::{
    prepare_certificate_renewal_task, CertificateRenewalTaskPreparationError,
};
#[cfg(unix)]
use crate::private_ca_renewal_signer::{
    PrivateCaRenewalSignerInput, PrivateCaRenewalSignerInputParts,
};
#[cfg(unix)]
use crate::private_ca_signer::CertificateSignRequest;
#[cfg(unix)]
use crate::private_ca_signer_client::PrivateCaSignerClient;
#[cfg(unix)]
use crate::private_ca_signer_execution::execute_private_ca_signing;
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

/// Claim and execute one renewal task through the protected Unix signer
/// client.
///
/// The context source supplies already verified request metadata and a public
/// certificate artifact. The callback revalidates the queued task, creates a
/// pending renewal order, signs the restricted request, submits the verified
/// issuance metadata, and returns only the public certificate result.
#[cfg(unix)]
pub async fn run_private_ca_renewal_once_with_signer_client<F, Fut>(
    worker: &SchedulerWorker,
    pool: &PgPool,
    client: &PrivateCaSignerClient,
    source: F,
    as_of: NaiveDateTime,
) -> anyhow::Result<Option<SchedulerWorkerReport>>
where
    F: Fn(Value) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<RenewalSignerRequestContext, ExecutionFailure>> + Send + 'static,
{
    let pool = pool.clone();
    let client = client.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_RENEWAL_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                let client = client.clone();
                let source = source.clone();
                async move {
                    let candidate = prepare_certificate_renewal_task(&pool, &task.input, as_of)
                        .await
                        .map_err(map_renewal_preparation_failure)?;
                    let context = source(task.input.clone()).await?;
                    if context.source_certificate_id() != candidate.id {
                        return Err(ExecutionFailure::permanent(
                            "private_ca_renewal_source_certificate_mismatch",
                            "private_ca_renewal_source_certificate_mismatch",
                        ));
                    }

                    verify_renewal_issuer_binding(&pool, &candidate, &context, as_of).await?;

                    let order = db::create_renewal_order(
                        &pool,
                        db::CreateRenewalOrderParams {
                            source_certificate_id: context.source_certificate_id(),
                            request_digest: context.verified_request().request_sha256(),
                            idempotency_key: context.idempotency_key(),
                            as_of,
                        },
                    )
                    .await
                    .map_err(|error| {
                        map_renewal_database_failure(
                            "private_ca_renewal_order_creation_failed",
                            error,
                        )
                    })?;
                    let sign_request = CertificateSignRequest::new(
                        &order.trust_domain,
                        context.policy().profile_id.as_str(),
                        &order.order.id,
                        context.verified_request().subject(),
                        context.verified_request().public_key_sha256(),
                    )
                    .map_err(|error| {
                        ExecutionFailure::permanent(
                            "private_ca_renewal_sign_request_invalid",
                            error.to_string(),
                        )
                    })?;
                    let signed = execute_private_ca_signing(
                        &sign_request,
                        context.verified_request(),
                        &client,
                    )
                    .await
                    .map_err(|error| {
                        if error.is_retryable() {
                            ExecutionFailure::retryable(error.code(), error.to_string())
                        } else {
                            ExecutionFailure::permanent(error.code(), error.to_string())
                        }
                    })?;
                    let input =
                        PrivateCaRenewalSignerInput::new(PrivateCaRenewalSignerInputParts {
                            sign_request,
                            verified_request: context.verified_request().clone(),
                            policy: context.policy().clone(),
                            requested_extensions: context.requested_extensions().clone(),
                            expected_spiffe_uri: context.expected_spiffe_uri().map(str::to_owned),
                            signed,
                            artifact: context.artifact().clone(),
                            not_before: context.not_before(),
                            not_after: context.not_after(),
                        })
                        .map_err(|error| {
                            ExecutionFailure::permanent(error.code(), error.to_string())
                        })?;
                    let issued =
                        submit_verified_certificate_issuance(&pool, &input.as_verified_issuance())
                            .await
                            .map_err(map_renewal_issuance_failure)?;
                    Ok(build_renewal_issued_result(&issued))
                }
            },
        )
        .await
}

#[cfg(unix)]
async fn verify_renewal_issuer_binding(
    pool: &PgPool,
    candidate: &crate::models::CertificateRenewalCandidate,
    context: &RenewalSignerRequestContext,
    as_of: NaiveDateTime,
) -> Result<(), ExecutionFailure> {
    let root = db::private_ca_renewal::renewal_issuer_trusted_root(
        pool,
        candidate,
        &context.policy().trust_domain,
        &context.policy().profile_id,
        context.policy().profile_type.as_str(),
    )
    .await
    .map_err(|error| {
        map_renewal_database_failure("private_ca_renewal_issuer_scope_mismatch", error)
    })?
    .ok_or_else(|| {
        ExecutionFailure::permanent(
            "private_ca_renewal_issuer_root_missing",
            "private_ca_renewal_issuer_root_missing",
        )
    })?;
    if context.artifact().metadata().root_sha256() != root {
        return Err(ExecutionFailure::permanent(
            "private_ca_renewal_issuer_root_mismatch",
            "private_ca_renewal_issuer_root_mismatch",
        ));
    }
    if context.verified_request().subject() != candidate.subject {
        return Err(ExecutionFailure::permanent(
            "private_ca_renewal_source_subject_mismatch",
            "private_ca_renewal_source_subject_mismatch",
        ));
    }
    context
        .policy()
        .validate_csr_extensions_with_expected_spiffe_uri(
            context.requested_extensions(),
            context.expected_spiffe_uri(),
        )
        .map_err(|_| {
            ExecutionFailure::permanent(
                "private_ca_renewal_policy_invalid",
                "private_ca_renewal_policy_invalid",
            )
        })?;
    let at = x509_parser::prelude::ASN1Time::from_timestamp(as_of.and_utc().timestamp()).map_err(
        |_| {
            ExecutionFailure::permanent(
                "private_ca_renewal_time_invalid",
                "private_ca_renewal_time_invalid",
            )
        },
    )?;
    let chain: Vec<&[u8]> = context
        .artifact()
        .chain_der()
        .iter()
        .map(Vec::as_slice)
        .collect();
    crate::private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at(
        &chain, context.artifact().metadata().leaf_sha256(), context.verified_request(),
        context.requested_extensions(), at,
    ).map_err(|_| ExecutionFailure::permanent(
        "private_ca_renewal_artifact_invalid", "private_ca_renewal_artifact_invalid",
    ))?;
    Ok(())
}

#[cfg(unix)]
fn map_renewal_preparation_failure(
    error: CertificateRenewalTaskPreparationError,
) -> ExecutionFailure {
    if error.is_retryable() {
        ExecutionFailure::retryable(error.code(), error.to_string())
    } else {
        ExecutionFailure::permanent(error.code(), error.to_string())
    }
}

#[cfg(unix)]
pub(crate) fn map_renewal_issuance_failure(error: CertificateIssuanceError) -> ExecutionFailure {
    let retryable = match &error {
        CertificateIssuanceError::Database(error) => is_retryable_database_error(error),
        CertificateIssuanceError::SubjectMismatch
        | CertificateIssuanceError::PublicKeyDigestMismatch
        | CertificateIssuanceError::SignerBoundary(_)
        | CertificateIssuanceError::OrderBindingMismatch(_)
        | CertificateIssuanceError::InvalidValidity
        | CertificateIssuanceError::SyntheticResultMismatch
        | CertificateIssuanceError::CertificateArtifactMismatch(_)
        | CertificateIssuanceError::Policy(_)
        | CertificateIssuanceError::PolicyContextMismatch(_) => false,
    };
    if retryable {
        ExecutionFailure::retryable(
            "private_ca_renewal_issuance_submission_failed",
            error.to_string(),
        )
    } else {
        ExecutionFailure::permanent(
            "private_ca_renewal_issuance_submission_failed",
            error.to_string(),
        )
    }
}

#[cfg(unix)]
pub(crate) fn map_renewal_database_failure(
    code: &'static str,
    error: anyhow::Error,
) -> ExecutionFailure {
    if is_retryable_database_error(&error) {
        ExecutionFailure::retryable(code, error.to_string())
    } else {
        ExecutionFailure::permanent(code, error.to_string())
    }
}

#[cfg(unix)]
fn is_retryable_database_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<sqlx::Error>()
            .is_some_and(is_retryable_sqlx_error)
    })
}

#[cfg(unix)]
fn is_retryable_sqlx_error(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::Protocol(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(error) => error
            .code()
            .is_some_and(|code| is_retryable_sqlstate(&code)),
        _ => false,
    }
}

#[cfg(unix)]
fn is_retryable_sqlstate(code: &str) -> bool {
    code.starts_with("08") || matches!(code, "40001" | "40P01")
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

    #[cfg(unix)]
    #[test]
    fn renewal_database_failures_keep_transient_errors_retryable() {
        let transient = map_renewal_database_failure(
            "private_ca_renewal_order_creation_failed",
            anyhow::Error::new(sqlx::Error::PoolTimedOut),
        );
        assert!(transient.retryable);

        let stable = map_renewal_database_failure(
            "private_ca_renewal_order_creation_failed",
            anyhow::anyhow!("private_ca_renewal_source_revoked"),
        );
        assert!(!stable.retryable);
    }

    #[cfg(unix)]
    #[test]
    fn renewal_database_sqlstates_classify_transaction_retries() {
        for code in ["40001", "40P01", "08006"] {
            assert!(is_retryable_sqlstate(code), "{code}");
        }
        for code in ["23505", "55000", "42501"] {
            assert!(!is_retryable_sqlstate(code), "{code}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn issuance_scope_failures_remain_permanent() {
        let failure = map_renewal_issuance_failure(CertificateIssuanceError::OrderBindingMismatch(
            "trust_domain",
        ));
        assert!(!failure.retryable);
        assert_eq!(
            failure.code,
            "private_ca_renewal_issuance_submission_failed"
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
