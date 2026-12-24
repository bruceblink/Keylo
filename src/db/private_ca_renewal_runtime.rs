//! Read the live issuer and profile binding for a renewal candidate.

use anyhow::{ensure, Result};
use chrono::{Duration, NaiveDateTime};
use sqlx::{FromRow, PgPool};

use crate::models::CertificateRenewalCandidate;

use super::private_ca::global_transaction;
use super::private_ca_renewal_signer_call::RenewalSignerCallIdentity;

#[derive(Debug, FromRow)]
pub struct RenewalRuntimeBinding {
    pub issuer_provider_id: String,
    pub trust_domain: String,
    pub profile_type: String,
    pub trusted_root_sha256: String,
}

/// Resolve policy inputs from the source certificate's actual issuer and scope.
pub async fn renewal_runtime_binding(
    pool: &PgPool,
    candidate: &CertificateRenewalCandidate,
) -> Result<RenewalRuntimeBinding> {
    let mut transaction = global_transaction(pool).await?;
    let binding = sqlx::query_as(
        "SELECT provider.id AS issuer_provider_id, domain.name AS trust_domain,
                profile.profile_type, provider.trusted_root_sha256
         FROM issued_certificates AS cert
         JOIN certificate_orders AS original ON original.id = cert.order_id
         JOIN issuer_providers AS provider ON provider.id = original.issuer_provider_id
         JOIN certificate_profiles AS profile ON profile.id = original.profile_id
         JOIN trust_domains AS domain ON domain.id = original.trust_domain_id
         WHERE cert.id = $1 AND original.id = $2 AND cert.trust_domain_id = $3
           AND cert.profile_id = $4 AND cert.tenant_id IS NOT DISTINCT FROM $5
           AND cert.organization_id IS NOT DISTINCT FROM $6
           AND original.trust_domain_id = cert.trust_domain_id AND original.profile_id = cert.profile_id
           AND original.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND original.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND provider.trust_domain_id = cert.trust_domain_id
           AND provider.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND provider.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND provider.provider_type = 'external' AND provider.status IN ('registered', 'enabled')
           AND provider.trusted_root_sha256 IS NOT NULL
           AND profile.trust_domain_id = domain.id AND domain.id = cert.trust_domain_id
           AND profile.status = 'active' AND domain.status = 'active'",
    )
    .bind(&candidate.id)
    .bind(&candidate.order_id)
    .bind(&candidate.trust_domain_id)
    .bind(&candidate.profile_id)
    .bind(&candidate.tenant_id)
    .bind(&candidate.organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    ensure!(
        binding.is_some(),
        "private_ca_renewal_runtime_binding_missing"
    );
    Ok(binding.expect("checked binding"))
}

/// Check a previously committed claim before recovering an issued order.
pub async fn renewal_claim_matches(
    pool: &PgPool,
    identity: &RenewalSignerCallIdentity,
) -> Result<bool> {
    let mut transaction = global_transaction(pool).await?;
    let stored: Option<RenewalSignerCallIdentity> = sqlx::query_as(
        "SELECT order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
                profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256
         FROM private_ca_renewal_signer_calls WHERE order_id = $1",
    )
    .bind(&identity.order_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(stored.as_ref() == Some(identity))
}

/// Select due certificates only for configured issuer/profile pairs. Existing
/// tasks are excluded so completed or failed work cannot starve later rows.
pub async fn due_configured_renewals(
    pool: &PgPool,
    as_of: NaiveDateTime,
    window: Duration,
    limit: i64,
    issuers: &[String],
    profiles: &[String],
    subjects: &[String],
) -> Result<Vec<CertificateRenewalCandidate>> {
    ensure!(
        window > Duration::zero()
            && (1..=1000).contains(&limit)
            && issuers.len() == profiles.len()
            && issuers.len() == subjects.len(),
        "private_ca_renewal_scan_invalid"
    );
    let cutoff = as_of
        .checked_add_signed(window)
        .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_scan_invalid"))?;
    let mut transaction = global_transaction(pool).await?;
    let candidates = sqlx::query_as(
        "SELECT cert.id, cert.tenant_id, cert.organization_id, cert.order_id,
                cert.trust_domain_id, cert.profile_id, cert.serial_number, cert.certificate_sha256,
                cert.subject, cert.not_before, cert.not_after
         FROM issued_certificates AS cert
         JOIN certificate_orders AS original ON original.id = cert.order_id
         JOIN issuer_providers AS provider ON provider.id = original.issuer_provider_id
         JOIN certificate_profiles AS profile ON profile.id = cert.profile_id
         JOIN trust_domains AS domain ON domain.id = cert.trust_domain_id
         WHERE cert.status = 'issued' AND original.status = 'issued'
           AND cert.not_before <= $1 AND cert.not_after > $1 AND cert.not_after <= $2
           AND original.trust_domain_id = cert.trust_domain_id AND original.profile_id = cert.profile_id
           AND original.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND original.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND provider.trust_domain_id = cert.trust_domain_id
           AND provider.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND provider.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND provider.provider_type = 'external' AND provider.status IN ('registered', 'enabled')
           AND provider.trusted_root_sha256 IS NOT NULL
           AND profile.trust_domain_id = domain.id AND profile.status = 'active' AND domain.status = 'active'
           AND EXISTS (SELECT 1 FROM unnest($4::text[], $5::text[], $6::text[]) AS approved(issuer, profile, subject)
                       WHERE approved.issuer = provider.id AND approved.profile = cert.profile_id AND approved.subject = cert.subject)
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations AS r WHERE r.certificate_id = cert.id)
           AND NOT EXISTS (SELECT 1 FROM scheduler_tasks AS task
               WHERE task.task_type = 'private-ca-certificate-renewal'
                 AND task.input ->> 'certificate_id' = cert.id)
         ORDER BY cert.not_after, cert.id LIMIT $3",
    )
    .bind(as_of).bind(cutoff).bind(limit).bind(issuers).bind(profiles).bind(subjects)
    .fetch_all(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(candidates)
}
