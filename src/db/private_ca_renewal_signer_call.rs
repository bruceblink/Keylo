//! Immutable claim for one renewal signing attempt. Commit before calling a signer.
//! An existing claim cannot authorize another signing call.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{FromRow, PgPool, Postgres, Transaction};

use crate::{
    models::{CertificateOrder, CertificateRenewalCandidate},
    private_ca_renewal_scheduler::certificate_renewal_idempotency_key,
};

use super::private_ca::global_transaction;

/// Public metadata binding the request and independently configured policy.
#[derive(Clone, Debug, Eq, PartialEq, FromRow, serde::Serialize)]
pub struct RenewalSignerCallIdentity {
    pub order_id: String,
    pub source_certificate_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub issuer_provider_id: String,
    pub trusted_root_sha256: String,
    pub request_sha256: String,
    pub policy_sha256: String,
}

/// Only Start grants permission to send a new signing request.
#[derive(Debug, Eq, PartialEq)]
pub enum RenewalSignerCallClaim {
    Start,
    Existing,
}

/// Claim a pending renewal order once, or return its exact existing identity.
pub async fn claim_renewal_signer_call(
    pool: &PgPool,
    identity: &RenewalSignerCallIdentity,
    as_of: NaiveDateTime,
) -> Result<RenewalSignerCallClaim> {
    for digest in [
        &identity.request_sha256,
        &identity.policy_sha256,
        &identity.trusted_root_sha256,
    ] {
        ensure!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "private_ca_renewal_signer_digest_invalid"
        );
    }
    let mut transaction = global_transaction(pool).await?;
    validate_live_binding(&mut transaction, identity, as_of).await?;
    let existing = read_identity(&mut transaction, &identity.order_id).await?;
    let claim = if let Some(existing) = existing {
        ensure!(
            existing == *identity,
            "private_ca_renewal_signer_identity_mismatch"
        );
        RenewalSignerCallClaim::Existing
    } else {
        sqlx::query(
            "INSERT INTO private_ca_renewal_signer_calls
             (order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
              profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(&identity.order_id)
        .bind(&identity.source_certificate_id)
        .bind(&identity.tenant_id)
        .bind(&identity.organization_id)
        .bind(&identity.trust_domain_id)
        .bind(&identity.profile_id)
        .bind(&identity.issuer_provider_id)
        .bind(&identity.trusted_root_sha256)
        .bind(&identity.request_sha256)
        .bind(&identity.policy_sha256)
        .execute(&mut *transaction)
        .await?;
        RenewalSignerCallClaim::Start
    };
    transaction.commit().await?;
    Ok(claim)
}

async fn read_identity(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<Option<RenewalSignerCallIdentity>> {
    Ok(sqlx::query_as(
        "SELECT order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
                profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256
         FROM private_ca_renewal_signer_calls WHERE order_id = $1",
    )
    .bind(order_id)
    .fetch_optional(&mut **transaction)
    .await?)
}

async fn validate_live_binding(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &RenewalSignerCallIdentity,
    as_of: NaiveDateTime,
) -> Result<()> {
    // Read the target first, then lock source rows in the same order as
    // create_renewal_order before locking the target.
    let order = sqlx::query_as::<_, CertificateOrder>(
        "SELECT id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id,
                issuer_provider_id, request_digest, idempotency_key, status, created_at, updated_at
         FROM certificate_orders WHERE id = $1",
    )
    .bind(&identity.order_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(order) = order else {
        anyhow::bail!("private_ca_renewal_signer_binding_invalid");
    };
    ensure!(
        order.status == "pending"
            && order.tenant_id == identity.tenant_id
            && order.organization_id == identity.organization_id
            && order.trust_domain_id == identity.trust_domain_id
            && order.profile_id == identity.profile_id
            && order.issuer_provider_id.as_deref() == Some(&identity.issuer_provider_id)
            && order.request_digest == identity.request_sha256,
        "private_ca_renewal_signer_binding_invalid"
    );
    validate_source(transaction, identity, &order, as_of).await?;
    let locked = sqlx::query_as::<_, CertificateOrder>(
        "SELECT id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id,
                issuer_provider_id, request_digest, idempotency_key, status, created_at, updated_at
         FROM certificate_orders WHERE id = $1 FOR UPDATE",
    )
    .bind(&identity.order_id)
    .fetch_one(&mut **transaction)
    .await?;
    ensure!(locked == order, "private_ca_renewal_signer_binding_invalid");
    Ok(())
}

async fn validate_source(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &RenewalSignerCallIdentity,
    order: &CertificateOrder,
    as_of: NaiveDateTime,
) -> Result<()> {
    let source = sqlx::query_as::<_, CertificateRenewalCandidate>(
        "SELECT cert.id, cert.tenant_id, cert.organization_id, cert.order_id,
                cert.trust_domain_id, cert.profile_id, cert.serial_number, cert.certificate_sha256,
                cert.subject, cert.not_before, cert.not_after
         FROM issued_certificates AS cert
         JOIN certificate_orders AS original ON original.id = cert.order_id
         JOIN certificate_enrollments AS enrollment ON enrollment.id = original.enrollment_id
         JOIN certificate_profiles AS profile ON profile.id = original.profile_id
         JOIN trust_domains AS domain ON domain.id = original.trust_domain_id
         WHERE cert.id = $1 AND cert.status = 'issued' AND original.status = 'issued'
           AND cert.not_before <= $2 AND cert.not_after > $2
           AND original.id <> $3 AND original.enrollment_id = $4
           AND cert.trust_domain_id = $5 AND cert.profile_id = $6
           AND cert.tenant_id IS NOT DISTINCT FROM $7 AND cert.organization_id IS NOT DISTINCT FROM $8
           AND original.trust_domain_id = cert.trust_domain_id AND original.profile_id = cert.profile_id
           AND original.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND original.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND original.issuer_provider_id = $9
           AND profile.trust_domain_id = domain.id AND domain.id = cert.trust_domain_id
           AND profile.status = 'active' AND domain.status = 'active'
           AND enrollment.status IN ('pending', 'approved')
           AND enrollment.trust_domain_id = cert.trust_domain_id AND enrollment.profile_id = cert.profile_id
           AND enrollment.issuer_provider_id = $9
           AND enrollment.tenant_id IS NOT DISTINCT FROM cert.tenant_id
           AND enrollment.organization_id IS NOT DISTINCT FROM cert.organization_id
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations WHERE certificate_id = cert.id)
         FOR UPDATE OF cert, original, enrollment, profile, domain",
    )
    .bind(&identity.source_certificate_id)
    .bind(as_of)
    .bind(&order.id)
    .bind(&order.enrollment_id)
    .bind(&identity.trust_domain_id)
    .bind(&identity.profile_id)
    .bind(&identity.tenant_id)
    .bind(&identity.organization_id)
    .bind(&identity.issuer_provider_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(source) = source else {
        anyhow::bail!("private_ca_renewal_signer_binding_invalid");
    };
    // Issuance locks enrollment, profile and domain before the provider.
    // Lock and recheck the provider after those shared rows in the same order.
    let provider: Option<String> = sqlx::query_scalar(
        "SELECT id FROM issuer_providers
         WHERE id = $1 AND trusted_root_sha256 = $2 AND trust_domain_id = $3
           AND tenant_id IS NOT DISTINCT FROM $4
           AND organization_id IS NOT DISTINCT FROM $5
           AND provider_type = 'external' AND status IN ('registered', 'enabled')
         FOR UPDATE",
    )
    .bind(&identity.issuer_provider_id)
    .bind(&identity.trusted_root_sha256)
    .bind(&identity.trust_domain_id)
    .bind(&identity.tenant_id)
    .bind(&identity.organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    ensure!(
        provider.is_some(),
        "private_ca_renewal_signer_binding_invalid"
    );
    ensure!(
        order.idempotency_key == certificate_renewal_idempotency_key(&source),
        "private_ca_renewal_signer_binding_invalid"
    );
    Ok(())
}
