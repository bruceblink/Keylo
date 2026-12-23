use anyhow::{bail, Result};
use chrono::{Duration, NaiveDateTime};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    CertificateEnrollment, CertificateOrder, CertificateProfile, CertificateRenewalCandidate,
    CertificateRevocation, CreateCertificateOrderParams, CreateCertificateProfileParams,
    CreateEnrollmentParams, CreateTrustDomainParams, IssuedCertificate, IssuerProvider,
    RecordCertificateParams, RegisterIssuerProviderParams, RevokeCertificateParams, TrustDomain,
    CERTIFICATE_ORDER_STATUS_ISSUED, CERTIFICATE_PROFILE_STATUS_ACTIVE, CERTIFICATE_STATUS_REVOKED,
    TRUST_DOMAIN_STATUS_DISABLED,
};

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn required(value: &str, field: &'static str, max_len: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_len {
        bail!("private_ca_{field}_invalid");
    }
    Ok(value.to_owned())
}

fn digest(value: &str, field: &'static str) -> Result<String> {
    let value = required(value, field, 64)?.to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("private_ca_{field}_invalid");
    }
    Ok(value)
}

fn trust_domain(value: &str) -> Result<String> {
    let value = required(value, "trust_domain", 253)?.to_ascii_lowercase();
    if !value.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
    }) || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
    {
        bail!("private_ca_trust_domain_invalid");
    }
    Ok(value)
}

const TRUST_DOMAIN_COLUMNS: &str =
    "id, tenant_id, organization_id, name, status, created_at, updated_at";
const PROFILE_COLUMNS: &str = "id, tenant_id, organization_id, trust_domain_id, name, version, profile_type, status, created_at, updated_at";
const ISSUER_COLUMNS: &str = "id, tenant_id, organization_id, trust_domain_id, name, provider_type, status, endpoint, created_at, updated_at";
const ENROLLMENT_COLUMNS: &str = "id, tenant_id, organization_id, trust_domain_id, profile_id, issuer_provider_id, subject, idempotency_key, status, created_at, updated_at";
const ORDER_COLUMNS: &str = "id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id, issuer_provider_id, request_digest, idempotency_key, status, created_at, updated_at";
const CERTIFICATE_COLUMNS: &str = "id, tenant_id, organization_id, order_id, trust_domain_id, profile_id, serial_number, certificate_sha256, subject, status, not_before, not_after, created_at, updated_at";
const RENEWAL_CANDIDATE_COLUMNS: &str = "certificate.id, certificate.tenant_id, certificate.organization_id, certificate.order_id, certificate.trust_domain_id, certificate.profile_id, certificate.serial_number, certificate.certificate_sha256, certificate.subject, certificate.not_before, certificate.not_after";
const REVOCATION_COLUMNS: &str =
    "id, tenant_id, organization_id, certificate_id, reason, revoked_at, created_at";

/// Metadata used to revalidate one parsed certificate renewal task.
///
/// The scheduler owns the parsed task type. This database-only view keeps the
/// query boundary independent from that module while preserving every field
/// that must match the live certificate graph.
#[derive(Clone, Copy)]
pub(crate) struct CertificateRenewalRevalidationParams<'a> {
    pub certificate_id: &'a str,
    pub order_id: &'a str,
    pub profile_id: &'a str,
    pub trust_domain_id: &'a str,
    pub tenant_id: Option<&'a str>,
    pub organization_id: Option<&'a str>,
    pub subject: &'a str,
    pub serial_number: &'a str,
    pub certificate_sha256: &'a str,
    pub not_after: NaiveDateTime,
}

pub async fn create_trust_domain(
    pool: &PgPool,
    params: CreateTrustDomainParams<'_>,
) -> Result<TrustDomain> {
    let name = trust_domain(params.name)?;
    let organization_id = params
        .organization_id
        .map(|value| required(value, "organization_id", 255))
        .transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let tenant_id = if let Some(organization_id) = organization_id.as_deref() {
        sqlx::query_scalar::<_, String>(
            "SELECT organization.tenant_id
             FROM organizations AS organization
             INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
             WHERE organization.id = $1
               AND organization.status = 'active'
               AND tenant.status = 'active'",
        )
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_ca_organization_not_active"))?
        .into()
    } else {
        None
    };
    let row = sqlx::query_as::<_, TrustDomain>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO trust_domains (id, tenant_id, organization_id, name)\
         VALUES ($1, $2, $3, $4) RETURNING {TRUST_DOMAIN_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(organization_id)
    .bind(name)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_trust_domain(pool: &PgPool, id: &str) -> Result<Option<TrustDomain>> {
    let id = required(id, "trust_domain_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TrustDomain>(sqlx::AssertSqlSafe(format!(
        "SELECT {TRUST_DOMAIN_COLUMNS} FROM trust_domains WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn disable_trust_domain(pool: &PgPool, id: &str) -> Result<Option<TrustDomain>> {
    let id = required(id, "trust_domain_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TrustDomain>(sqlx::AssertSqlSafe(format!(
        "UPDATE trust_domains SET status = $2 WHERE id = $1 RETURNING {TRUST_DOMAIN_COLUMNS}"
    )))
    .bind(id)
    .bind(TRUST_DOMAIN_STATUS_DISABLED)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn create_certificate_profile(
    pool: &PgPool,
    params: CreateCertificateProfileParams<'_>,
) -> Result<CertificateProfile> {
    let name = required(params.name, "profile_name", 255)?;
    let profile_type = required(params.profile_type, "profile_type", 32)?;
    if params.version <= 0 {
        bail!("private_ca_profile_version_invalid");
    }
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let scope = sqlx::query(
        "SELECT tenant_id, organization_id FROM trust_domains
         WHERE id = $1 AND status = 'active'",
    )
    .bind(&trust_domain_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_trust_domain_not_active"))?;
    let row = sqlx::query_as::<_, CertificateProfile>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_profiles
            (id, tenant_id, organization_id, trust_domain_id, name, version, profile_type)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {PROFILE_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(scope.get::<Option<String>, _>("tenant_id"))
    .bind(scope.get::<Option<String>, _>("organization_id"))
    .bind(trust_domain_id)
    .bind(name)
    .bind(params.version)
    .bind(profile_type)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn activate_certificate_profile(
    pool: &PgPool,
    id: &str,
) -> Result<Option<CertificateProfile>> {
    update_profile_status(pool, id, CERTIFICATE_PROFILE_STATUS_ACTIVE).await
}

pub async fn get_certificate_profile(
    pool: &PgPool,
    id: &str,
) -> Result<Option<CertificateProfile>> {
    let id = required(id, "profile_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateProfile>(sqlx::AssertSqlSafe(format!(
        "SELECT {PROFILE_COLUMNS} FROM certificate_profiles WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

async fn update_profile_status(
    pool: &PgPool,
    id: &str,
    status: &str,
) -> Result<Option<CertificateProfile>> {
    let id = required(id, "profile_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateProfile>(sqlx::AssertSqlSafe(format!(
        "UPDATE certificate_profiles SET status = $2 WHERE id = $1 RETURNING {PROFILE_COLUMNS}"
    )))
    .bind(id)
    .bind(status)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn register_issuer_provider(
    pool: &PgPool,
    params: RegisterIssuerProviderParams<'_>,
) -> Result<IssuerProvider> {
    let name = required(params.name, "issuer_provider_name", 255)?;
    let provider_type = required(params.provider_type, "issuer_provider_type", 32)?;
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let endpoint = params
        .endpoint
        .map(|value| required(value, "issuer_provider_endpoint", 2048))
        .transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let scope = sqlx::query(
        "SELECT tenant_id, organization_id FROM trust_domains
         WHERE id = $1 AND status = 'active'",
    )
    .bind(&trust_domain_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_trust_domain_not_active"))?;
    let row = sqlx::query_as::<_, IssuerProvider>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO issuer_providers
            (id, tenant_id, organization_id, trust_domain_id, name, provider_type, endpoint)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {ISSUER_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(scope.get::<Option<String>, _>("tenant_id"))
    .bind(scope.get::<Option<String>, _>("organization_id"))
    .bind(trust_domain_id)
    .bind(name)
    .bind(provider_type)
    .bind(endpoint)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_issuer_provider(pool: &PgPool, id: &str) -> Result<Option<IssuerProvider>> {
    let id = required(id, "issuer_provider_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, IssuerProvider>(sqlx::AssertSqlSafe(format!(
        "SELECT {ISSUER_COLUMNS} FROM issuer_providers WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

async fn enrollment_scope(
    transaction: &mut Transaction<'_, Postgres>,
    profile_id: &str,
    trust_domain_id: &str,
) -> Result<(Option<String>, Option<String>)> {
    let row = sqlx::query(
        "SELECT profile.tenant_id, profile.organization_id
         FROM certificate_profiles AS profile
         INNER JOIN trust_domains AS domain ON domain.id = profile.trust_domain_id
         WHERE profile.id = $1 AND profile.trust_domain_id = $2
           AND profile.status = 'active' AND domain.status = 'active'",
    )
    .bind(profile_id)
    .bind(trust_domain_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_profile_not_active"))?;
    Ok((row.get("tenant_id"), row.get("organization_id")))
}

pub async fn create_enrollment(
    pool: &PgPool,
    params: CreateEnrollmentParams<'_>,
) -> Result<CertificateEnrollment> {
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let profile_id = required(params.profile_id, "profile_id", 255)?;
    let subject = required(params.subject, "enrollment_subject", 512)?;
    let idempotency_key = required(params.idempotency_key, "enrollment_idempotency_key", 255)?;
    let issuer_provider_id = params
        .issuer_provider_id
        .map(|value| required(value, "issuer_provider_id", 255))
        .transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let (tenant_id, organization_id) =
        enrollment_scope(&mut transaction, &profile_id, &trust_domain_id).await?;
    let inserted = sqlx::query_as::<_, CertificateEnrollment>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_enrollments
            (id, tenant_id, organization_id, trust_domain_id, profile_id, issuer_provider_id, subject, idempotency_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT DO NOTHING RETURNING {ENROLLMENT_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(&organization_id)
    .bind(&trust_domain_id)
    .bind(&profile_id)
    .bind(&issuer_provider_id)
    .bind(&subject)
    .bind(&idempotency_key)
    .fetch_optional(&mut *transaction)
    .await?;
    let row = if let Some(inserted) = inserted {
        inserted
    } else {
        let existing = sqlx::query_as::<_, CertificateEnrollment>(sqlx::AssertSqlSafe(format!(
            "SELECT {ENROLLMENT_COLUMNS} FROM certificate_enrollments
             WHERE tenant_id IS NOT DISTINCT FROM $1 AND organization_id IS NOT DISTINCT FROM $2
               AND idempotency_key = $3"
        )))
        .bind(&tenant_id)
        .bind(&organization_id)
        .bind(&idempotency_key)
        .fetch_one(&mut *transaction)
        .await?;
        if existing.subject != subject
            || existing.profile_id != profile_id
            || existing.trust_domain_id != trust_domain_id
        {
            bail!("private_ca_enrollment_idempotency_mismatch");
        }
        existing
    };
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_enrollment(pool: &PgPool, id: &str) -> Result<Option<CertificateEnrollment>> {
    let id = required(id, "enrollment_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateEnrollment>(sqlx::AssertSqlSafe(format!(
        "SELECT {ENROLLMENT_COLUMNS} FROM certificate_enrollments WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn create_certificate_order(
    pool: &PgPool,
    params: CreateCertificateOrderParams<'_>,
) -> Result<CertificateOrder> {
    let enrollment_id = required(params.enrollment_id, "enrollment_id", 255)?;
    let request_digest = digest(params.request_digest, "request_digest")?;
    let idempotency_key = required(params.idempotency_key, "order_idempotency_key", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let parent = sqlx::query(
        "SELECT tenant_id, organization_id, trust_domain_id, profile_id, issuer_provider_id
         FROM certificate_enrollments
         WHERE id = $1 AND status IN ('pending', 'approved')",
    )
    .bind(&enrollment_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_enrollment_not_eligible"))?;
    let tenant_id: Option<String> = parent.get("tenant_id");
    let organization_id: Option<String> = parent.get("organization_id");
    let trust_domain_id: String = parent.get("trust_domain_id");
    let profile_id: String = parent.get("profile_id");
    let issuer_provider_id: Option<String> = parent.get("issuer_provider_id");
    let inserted = sqlx::query_as::<_, CertificateOrder>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_orders
            (id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id, issuer_provider_id, request_digest, idempotency_key)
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
    let row = if let Some(inserted) = inserted {
        inserted
    } else {
        let existing = sqlx::query_as::<_, CertificateOrder>(sqlx::AssertSqlSafe(format!(
            "SELECT {ORDER_COLUMNS} FROM certificate_orders
             WHERE tenant_id IS NOT DISTINCT FROM $1 AND organization_id IS NOT DISTINCT FROM $2
               AND idempotency_key = $3"
        )))
        .bind(&tenant_id)
        .bind(&organization_id)
        .bind(&idempotency_key)
        .fetch_one(&mut *transaction)
        .await?;
        if existing.request_digest != request_digest || existing.enrollment_id != enrollment_id {
            bail!("private_ca_order_idempotency_mismatch");
        }
        existing
    };
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_certificate_order(pool: &PgPool, id: &str) -> Result<Option<CertificateOrder>> {
    let id = required(id, "order_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateOrder>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORDER_COLUMNS} FROM certificate_orders WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn record_issued_certificate(
    pool: &PgPool,
    params: RecordCertificateParams<'_>,
) -> Result<IssuedCertificate> {
    let order_id = required(params.order_id, "order_id", 255)?;
    let serial_number = required(params.serial_number, "serial_number", 255)?;
    let certificate_sha256 = digest(params.certificate_sha256, "certificate_sha256")?;
    let subject = required(params.subject, "certificate_subject", 512)?;
    if params.not_after <= params.not_before {
        bail!("private_ca_certificate_validity_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let order = sqlx::query(
        "UPDATE certificate_orders
         SET status = $2
         WHERE id = $1 AND status IN ('pending', 'processing')
         RETURNING tenant_id, organization_id, trust_domain_id, profile_id",
    )
    .bind(&order_id)
    .bind(CERTIFICATE_ORDER_STATUS_ISSUED)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_order_not_issuable"))?;
    let row = sqlx::query_as::<_, IssuedCertificate>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO issued_certificates
            (id, tenant_id, organization_id, order_id, trust_domain_id, profile_id,
             serial_number, certificate_sha256, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING {CERTIFICATE_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(order.get::<Option<String>, _>("tenant_id"))
    .bind(order.get::<Option<String>, _>("organization_id"))
    .bind(&order_id)
    .bind(order.get::<String, _>("trust_domain_id"))
    .bind(order.get::<String, _>("profile_id"))
    .bind(serial_number)
    .bind(certificate_sha256)
    .bind(subject)
    .bind(params.not_before)
    .bind(params.not_after)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_issued_certificate(pool: &PgPool, id: &str) -> Result<Option<IssuedCertificate>> {
    let id = required(id, "certificate_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, IssuedCertificate>(sqlx::AssertSqlSafe(format!(
        "SELECT {CERTIFICATE_COLUMNS} FROM issued_certificates WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// List issued certificates that are within a bounded renewal window.
///
/// The query runs in explicit Global scope because a background renewal task
/// must inspect all tenant rows. It returns only currently issued, currently
/// valid and not-revoked metadata, in stable expiry order, with an upper
/// result limit. It does not enqueue work or contact a signer.
pub async fn list_certificates_due_for_renewal(
    pool: &PgPool,
    as_of: NaiveDateTime,
    renew_before: Duration,
    limit: i64,
) -> Result<Vec<CertificateRenewalCandidate>> {
    if renew_before < Duration::zero() {
        bail!("private_ca_renewal_window_invalid");
    }
    if !(1..=1000).contains(&limit) {
        bail!("private_ca_renewal_limit_invalid");
    }
    let cutoff = as_of
        .checked_add_signed(renew_before)
        .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_window_invalid"))?;
    let mut transaction = global_transaction(pool).await?;
    let rows = sqlx::query_as::<_, CertificateRenewalCandidate>(sqlx::AssertSqlSafe(format!(
        "SELECT {RENEWAL_CANDIDATE_COLUMNS}
         FROM issued_certificates AS certificate
         WHERE certificate.status = 'issued'
           AND certificate.not_before <= $1
           AND certificate.not_after > $1
           AND certificate.not_after <= $2
           AND NOT EXISTS (
               SELECT 1
               FROM certificate_revocations AS revocation
               WHERE revocation.certificate_id = certificate.id
           )
         ORDER BY certificate.not_after ASC, certificate.id ASC
         LIMIT $3"
    )))
    .bind(as_of)
    .bind(cutoff)
    .bind(limit)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

/// Revalidate renewal metadata against the live private CA graph.
///
/// The caller supplies only parsed metadata. This query deliberately selects
/// metadata columns and never reads certificate bytes, CSRs, private keys or
/// signer/provider credentials. `None` means the task is stale because its
/// certificate, parent graph, validity window or revocation state no longer
/// matches the task payload.
pub(crate) async fn revalidate_certificate_renewal_candidate(
    pool: &PgPool,
    params: CertificateRenewalRevalidationParams<'_>,
    as_of: NaiveDateTime,
) -> Result<Option<CertificateRenewalCandidate>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateRenewalCandidate>(sqlx::AssertSqlSafe(format!(
        "SELECT {RENEWAL_CANDIDATE_COLUMNS}
         FROM issued_certificates AS certificate
         INNER JOIN certificate_orders AS order_row
             ON order_row.id = certificate.order_id
         INNER JOIN certificate_enrollments AS enrollment
             ON enrollment.id = order_row.enrollment_id
         INNER JOIN certificate_profiles AS profile
             ON profile.id = order_row.profile_id
         INNER JOIN trust_domains AS domain
             ON domain.id = order_row.trust_domain_id
         WHERE certificate.id = $1
           AND certificate.status = 'issued'
           AND certificate.not_before <= $2
           AND certificate.not_after > $2
           AND certificate.order_id = $3
           AND certificate.profile_id = $4
           AND certificate.trust_domain_id = $5
           AND certificate.tenant_id IS NOT DISTINCT FROM $6
           AND certificate.organization_id IS NOT DISTINCT FROM $7
           AND certificate.subject = $8
           AND certificate.serial_number = $9
           AND certificate.certificate_sha256 = $10
           AND certificate.not_after = $11
           AND order_row.status = 'issued'
           AND order_row.id = $3
           AND order_row.tenant_id IS NOT DISTINCT FROM $6
           AND order_row.organization_id IS NOT DISTINCT FROM $7
           AND order_row.profile_id = profile.id
           AND order_row.trust_domain_id = domain.id
           AND enrollment.tenant_id IS NOT DISTINCT FROM $6
           AND enrollment.organization_id IS NOT DISTINCT FROM $7
           AND enrollment.profile_id = profile.id
           AND enrollment.trust_domain_id = domain.id
           AND enrollment.subject = $8
           AND profile.id = $4
           AND profile.tenant_id IS NOT DISTINCT FROM $6
           AND profile.organization_id IS NOT DISTINCT FROM $7
           AND profile.trust_domain_id = domain.id
           AND domain.id = $5
           AND domain.tenant_id IS NOT DISTINCT FROM $6
           AND domain.organization_id IS NOT DISTINCT FROM $7
           AND NOT EXISTS (
               SELECT 1
               FROM certificate_revocations AS revocation
               WHERE revocation.certificate_id = certificate.id
           )"
    )))
    .bind(params.certificate_id)
    .bind(as_of)
    .bind(params.order_id)
    .bind(params.profile_id)
    .bind(params.trust_domain_id)
    .bind(params.tenant_id)
    .bind(params.organization_id)
    .bind(params.subject)
    .bind(params.serial_number)
    .bind(params.certificate_sha256)
    .bind(params.not_after)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn revoke_certificate(
    pool: &PgPool,
    params: RevokeCertificateParams<'_>,
) -> Result<Option<CertificateRevocation>> {
    let certificate_id = required(params.certificate_id, "certificate_id", 255)?;
    let reason = required(params.reason, "revocation_reason", 2048)?;
    let mut transaction = global_transaction(pool).await?;
    let certificate = sqlx::query(
        "SELECT tenant_id, organization_id, status FROM issued_certificates
         WHERE id = $1 FOR UPDATE",
    )
    .bind(&certificate_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(certificate) = certificate else {
        transaction.commit().await?;
        return Ok(None);
    };
    if let Some(existing) =
        sqlx::query_as::<_, CertificateRevocation>(sqlx::AssertSqlSafe(format!(
            "SELECT {REVOCATION_COLUMNS} FROM certificate_revocations WHERE certificate_id = $1"
        )))
        .bind(&certificate_id)
        .fetch_optional(&mut *transaction)
        .await?
    {
        transaction.commit().await?;
        return Ok(Some(existing));
    }
    if certificate.get::<String, _>("status") == CERTIFICATE_STATUS_REVOKED {
        transaction.commit().await?;
        return Ok(None);
    }
    let row = sqlx::query_as::<_, CertificateRevocation>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_revocations
            (id, tenant_id, organization_id, certificate_id, reason)
         VALUES ($1, $2, $3, $4, $5) RETURNING {REVOCATION_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(certificate.get::<Option<String>, _>("tenant_id"))
    .bind(certificate.get::<Option<String>, _>("organization_id"))
    .bind(&certificate_id)
    .bind(reason)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query("UPDATE issued_certificates SET status = $2 WHERE id = $1")
        .bind(&certificate_id)
        .bind(CERTIFICATE_STATUS_REVOKED)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(Some(row))
}
