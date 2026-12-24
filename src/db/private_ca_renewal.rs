//! Persistence for one private CA certificate renewal order.
//!
//! Renewal orders reuse the existing `certificate_orders` table. The source
//! certificate is locked and rechecked in the same transaction that inserts
//! the new pending order, so a caller cannot create an order from a revoked,
//! expired or otherwise stale certificate snapshot.

use anyhow::{bail, Result};
use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::models::CertificateOrder;

use super::private_ca::{global_transaction, required};

const ORDER_COLUMNS: &str =
    "id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id, issuer_provider_id, request_digest, idempotency_key, status, created_at, updated_at";

/// Read the independently registered root for the exact source certificate scope.
pub async fn renewal_issuer_trusted_root(
    pool: &PgPool,
    candidate: &crate::models::CertificateRenewalCandidate,
    policy_domain: &str,
    policy_profile: &str,
    policy_profile_type: &str,
) -> Result<Option<String>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query(
        "SELECT provider.trusted_root_sha256
         FROM issued_certificates AS certificate
         JOIN certificate_orders AS source_order ON source_order.id = certificate.order_id
         JOIN issuer_providers AS provider ON provider.id = source_order.issuer_provider_id
         JOIN trust_domains AS domain ON domain.id = source_order.trust_domain_id
         JOIN certificate_profiles AS profile ON profile.id = source_order.profile_id
         WHERE certificate.id = $1 AND source_order.id = $2
           AND certificate.trust_domain_id = $3 AND certificate.profile_id = $4
           AND certificate.tenant_id IS NOT DISTINCT FROM $5
           AND certificate.organization_id IS NOT DISTINCT FROM $6
           AND source_order.trust_domain_id = certificate.trust_domain_id
           AND source_order.profile_id = certificate.profile_id
           AND source_order.tenant_id IS NOT DISTINCT FROM certificate.tenant_id
           AND source_order.organization_id IS NOT DISTINCT FROM certificate.organization_id
           AND provider.trust_domain_id = source_order.trust_domain_id
           AND provider.tenant_id IS NOT DISTINCT FROM source_order.tenant_id
           AND provider.organization_id IS NOT DISTINCT FROM source_order.organization_id
           AND provider.provider_type = 'external' AND provider.status IN ('registered', 'enabled')
           AND domain.name = $7 AND domain.status = 'active'
           AND profile.id = $8 AND profile.trust_domain_id = domain.id
           AND profile.profile_type = $9 AND profile.status = 'active'",
    )
    .bind(&candidate.id)
    .bind(&candidate.order_id)
    .bind(&candidate.trust_domain_id)
    .bind(&candidate.profile_id)
    .bind(&candidate.tenant_id)
    .bind(&candidate.organization_id)
    .bind(policy_domain)
    .bind(policy_profile)
    .bind(policy_profile_type)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    let row = row.ok_or_else(|| anyhow::anyhow!("private_ca_renewal_issuer_scope_mismatch"))?;
    Ok(row.get("trusted_root_sha256"))
}

/// Inputs needed to create one renewal order from an issued certificate.
#[derive(Clone, Copy, Debug)]
pub struct CreateRenewalOrderParams<'a> {
    pub source_certificate_id: &'a str,
    pub request_digest: &'a str,
    pub idempotency_key: &'a str,
    pub as_of: NaiveDateTime,
}

/// The order and source metadata needed by the renewal signer boundary.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RenewalOrderContext {
    pub source_certificate_id: String,
    pub order: CertificateOrder,
    pub trust_domain: String,
    pub subject: String,
}

/// Create a pending renewal order while revalidating its source certificate.
///
/// The source certificate, its issued order, enrollment and trust domain are
/// locked before the insert. Repeating an idempotency key returns the existing
/// order only when its request and parent context are identical.
pub async fn create_renewal_order(
    pool: &PgPool,
    params: CreateRenewalOrderParams<'_>,
) -> Result<RenewalOrderContext> {
    let source_certificate_id = required(
        params.source_certificate_id,
        "renewal_source_certificate_id",
        255,
    )?;
    let request_digest = digest(params.request_digest)?;
    let idempotency_key = required(params.idempotency_key, "renewal_order_idempotency_key", 255)?;

    let mut transaction = global_transaction(pool).await?;
    let source = sqlx::query(
        "SELECT certificate.id AS source_certificate_id,
                certificate.tenant_id,
                certificate.organization_id,
                certificate.subject,
                source_order.enrollment_id,
                source_order.trust_domain_id,
                source_order.profile_id,
                source_order.issuer_provider_id,
                domain.name AS trust_domain
         FROM issued_certificates AS certificate
         INNER JOIN certificate_orders AS source_order
             ON source_order.id = certificate.order_id
            AND source_order.trust_domain_id = certificate.trust_domain_id
            AND source_order.profile_id = certificate.profile_id
            AND source_order.tenant_id IS NOT DISTINCT FROM certificate.tenant_id
            AND source_order.organization_id IS NOT DISTINCT FROM certificate.organization_id
         INNER JOIN certificate_enrollments AS enrollment
             ON enrollment.id = source_order.enrollment_id
            AND enrollment.trust_domain_id = source_order.trust_domain_id
            AND enrollment.profile_id = source_order.profile_id
            AND enrollment.tenant_id IS NOT DISTINCT FROM source_order.tenant_id
            AND enrollment.organization_id IS NOT DISTINCT FROM source_order.organization_id
         INNER JOIN certificate_profiles AS profile
             ON profile.id = source_order.profile_id
            AND profile.trust_domain_id = source_order.trust_domain_id
            AND profile.status = 'active'
         INNER JOIN issuer_providers AS provider
             ON provider.id = source_order.issuer_provider_id
            AND provider.trust_domain_id = source_order.trust_domain_id
            AND provider.tenant_id IS NOT DISTINCT FROM source_order.tenant_id
            AND provider.organization_id IS NOT DISTINCT FROM source_order.organization_id
            AND provider.provider_type = 'external'
            AND provider.status IN ('registered', 'enabled')
         INNER JOIN trust_domains AS domain
             ON domain.id = source_order.trust_domain_id
            AND domain.status = 'active'
         WHERE certificate.id = $1
           AND certificate.status = 'issued'
           AND certificate.not_before <= $2
           AND certificate.not_after > $2
           AND source_order.status = 'issued'
           AND enrollment.status IN ('pending', 'approved')
           AND NOT EXISTS (
               SELECT 1
               FROM certificate_revocations AS revocation
               WHERE revocation.certificate_id = certificate.id
           )
         FOR UPDATE OF certificate, source_order, enrollment, profile, domain",
    )
    .bind(&source_certificate_id)
    .bind(params.as_of)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_source_certificate_not_eligible"))?;

    let tenant_id: Option<String> = source.get("tenant_id");
    let organization_id: Option<String> = source.get("organization_id");
    let enrollment_id: String = source.get("enrollment_id");
    let trust_domain_id: String = source.get("trust_domain_id");
    let profile_id: String = source.get("profile_id");
    let issuer_provider_id: Option<String> = source.get("issuer_provider_id");
    let trust_domain: String = source.get("trust_domain");
    let subject: String = source.get("subject");

    let inserted = sqlx::query_as::<_, CertificateOrder>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_orders
             (id, tenant_id, organization_id, enrollment_id, trust_domain_id,
              profile_id, issuer_provider_id, request_digest, idempotency_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT DO NOTHING RETURNING {ORDER_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(&organization_id)
    .bind(&enrollment_id)
    .bind(&trust_domain_id)
    .bind(&profile_id)
    .bind(&issuer_provider_id)
    .bind(&request_digest)
    .bind(&idempotency_key)
    .fetch_optional(&mut *transaction)
    .await?;

    let order = if let Some(inserted) = inserted {
        inserted
    } else {
        let existing = sqlx::query_as::<_, CertificateOrder>(sqlx::AssertSqlSafe(format!(
            "SELECT {ORDER_COLUMNS}
             FROM certificate_orders
             WHERE tenant_id IS NOT DISTINCT FROM $1
               AND organization_id IS NOT DISTINCT FROM $2
               AND idempotency_key = $3
             FOR UPDATE"
        )))
        .bind(&tenant_id)
        .bind(&organization_id)
        .bind(&idempotency_key)
        .fetch_one(&mut *transaction)
        .await?;
        if existing.request_digest != request_digest
            || existing.enrollment_id != enrollment_id
            || existing.trust_domain_id != trust_domain_id
            || existing.profile_id != profile_id
            || existing.issuer_provider_id != issuer_provider_id
        {
            bail!("private_ca_renewal_order_idempotency_mismatch");
        }
        existing
    };

    transaction.commit().await?;
    Ok(RenewalOrderContext {
        source_certificate_id,
        order,
        trust_domain,
        subject,
    })
}

fn digest(value: &str) -> Result<String> {
    let value = required(value, "request_digest", 64)?.to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("private_ca_request_digest_invalid");
    }
    Ok(value)
}
