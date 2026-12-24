//! Recover an existing renewal by querying its original issuer claim only.

use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    db, failure, lookup_receipt, map_renewal_database_failure, persist_receipt,
    CertificateRequestPolicy, ExecutionFailure, PreparedRenewal, ProfileType,
    RenewalCsrSourceClient, RenewalIssuerClient, RenewalIssuerPolicy, RenewalRuntimePolicy,
};
use crate::{
    models::SchedulerTaskExecution,
    private_ca_renewal_csr_source::{RenewalCsrSourceBinding, RenewalCsrSourceError},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryInput {
    original_task_id: String,
    renewal: Value,
}

/// This path never opens an issue session or creates a signing claim.
pub(super) async fn run(
    pool: &PgPool,
    source: &RenewalCsrSourceClient,
    issuer: &RenewalIssuerClient,
    policies: &[RenewalRuntimePolicy],
    task: &SchedulerTaskExecution,
) -> Result<Value, ExecutionFailure> {
    let input: RecoveryInput = serde_json::from_value(task.input.clone())
        .map_err(|_| failure("private_ca_renewal_recovery_invalid", false))?;
    let prefix = format!("private-ca-renewal-recovery:{}:", input.original_task_id);
    let request_id = task
        .idempotency_key
        .as_deref()
        .and_then(|key| key.strip_prefix(&prefix))
        .and_then(|id| Uuid::parse_str(id).ok());
    if request_id.is_none() {
        return Err(failure("private_ca_renewal_recovery_invalid", false));
    }
    let context =
        db::private_ca_renewal_operations::recovery_context(pool, &input.original_task_id)
            .await
            .map_err(|error| {
                if error.to_string() == "private_ca_renewal_recovery_unavailable" {
                    failure("private_ca_renewal_recovery_unavailable", false)
                } else {
                    map_renewal_database_failure("private_ca_renewal_recovery_read_failed", error)
                }
            })?;
    if input.renewal != context.input {
        return Err(failure("private_ca_renewal_recovery_invalid", false));
    }
    let approved = policies
        .iter()
        .find(|policy| {
            policy.issuer_provider_id == context.identity.issuer_provider_id
                && policy.profile_id == context.identity.profile_id
                && policy.subject == context.metadata.subject
        })
        .ok_or_else(|| failure("private_ca_renewal_runtime_policy_missing", false))?;
    let profile_type = context
        .profile_type
        .parse::<ProfileType>()
        .map_err(|_| failure("private_ca_renewal_runtime_profile_invalid", false))?;
    let policy = CertificateRequestPolicy::for_profile(
        &context.trust_domain,
        &context.identity.profile_id,
        profile_type,
        approved.max_validity_seconds,
    );
    let issuer_policy = RenewalIssuerPolicy::new(
        context.identity,
        policy.clone(),
        approved.expected_spiffe_uri.clone(),
        approved.validity_seconds,
    )
    .map_err(|_| failure("private_ca_renewal_issuer_policy_invalid", false))?;
    let receipt = lookup_receipt(issuer, &issuer_policy).await?;

    // The CSR source must see the original task ID, never the recovery task ID.
    let identity = issuer_policy.identity();
    let binding = RenewalCsrSourceBinding {
        task_id: input.original_task_id,
        source_certificate_id: identity.source_certificate_id.clone(),
        tenant_id: identity.tenant_id.clone(),
        organization_id: identity.organization_id.clone(),
        trust_domain_id: identity.trust_domain_id.clone(),
        issuer_provider_id: identity.issuer_provider_id.clone(),
        profile_id: identity.profile_id.clone(),
        subject: context.metadata.subject,
    };
    let csr = source
        .fetch(
            &binding,
            &policy,
            &approved.approved_extensions,
            approved.expected_spiffe_uri.as_deref(),
        )
        .await
        .map_err(|error| {
            let retryable = matches!(
                error,
                RenewalCsrSourceError::Timeout | RenewalCsrSourceError::Transport
            );
            failure(&error.to_string(), retryable)
        })?;
    if csr.request.request_sha256() != identity.request_sha256 {
        return Err(failure("private_ca_renewal_recovery_csr_mismatch", false));
    }
    persist_receipt(
        pool,
        issuer,
        PreparedRenewal { csr, issuer_policy },
        receipt,
    )
    .await
}
