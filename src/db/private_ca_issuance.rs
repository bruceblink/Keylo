//! Atomic persistence for metadata-only private CA issuance boundaries.
//!
//! The caller has already checked the CSR proof of possession and the signer
//! result. This module re-checks the order's canonical database context while
//! holding the order row lock, then advances the order and inserts the issued
//! metadata in the same transaction. No certificate bytes or private key
//! material are accepted here. Synthetic and verified external provider paths
//! remain separate at the public API boundary.

use anyhow::{bail, Result};
use chrono::NaiveDateTime;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    models::{CertificateOrder, IssuedCertificate},
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_signer::CertificateSignRequest,
};

#[path = "private_ca_issuance_renewal.rs"]
mod renewal;

const CERTIFICATE_COLUMNS: &str = "id, tenant_id, organization_id, order_id, trust_domain_id, profile_id, serial_number, certificate_sha256, subject, status, not_before, not_after, created_at, updated_at";
const EXTERNAL_ISSUANCE_AUDIT_EVENT: &str = "private_ca.certificate.issued";
const EXTERNAL_ISSUANCE_AUDIT_ACTOR: &str = "private_ca.external_issuer";

/// Atomically validate and persist one synthetic issuance result.
///
/// The order is locked before any parent context is checked. The order,
/// enrollment, profile, trust-domain, issuer-provider, request digest, subject
/// and synthetic provider status must all match. A terminal order is never
/// inserted twice; an exact replay returns the existing immutable metadata
/// row, while a changed result fails closed.
pub async fn record_synthetic_issued_certificate(
    pool: &PgPool,
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    serial_number: &str,
    certificate_sha256: &str,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
) -> Result<IssuedCertificate> {
    record_issued_certificate_for_provider(
        pool,
        sign_request,
        verified_request,
        IssuanceValues {
            serial_number,
            certificate_sha256,
            not_before,
            not_after,
            expected_profile_type: None,
            root_sha256: None,
            issuing_ca_sha256: None,
        },
        "synthetic",
        None,
    )
    .await
}

/// Atomically validate and persist one verified real-signer result.
///
/// The caller must validate the public certificate artifact and bind its
/// serial/digest to the signer result before entering this metadata-only
/// transaction. This function only accepts an external provider row; the
/// synthetic path remains separate and explicit.
pub(crate) async fn record_verified_issued_certificate(
    pool: &PgPool,
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    values: IssuanceValues<'_>,
) -> Result<IssuedCertificate> {
    record_issued_certificate_for_provider(
        pool,
        sign_request,
        verified_request,
        values,
        "external",
        None,
    )
    .await
}

pub(crate) async fn record_verified_renewal_issued_certificate(
    pool: &PgPool,
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    values: IssuanceValues<'_>,
    source_certificate_id: &str,
    as_of: NaiveDateTime,
) -> Result<IssuedCertificate> {
    record_issued_certificate_for_provider(
        pool,
        sign_request,
        verified_request,
        values,
        "external",
        Some((source_certificate_id, as_of)),
    )
    .await
}

async fn record_issued_certificate_for_provider(
    pool: &PgPool,
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    values: IssuanceValues<'_>,
    expected_provider_type: &str,
    renewal_source: Option<(&str, NaiveDateTime)>,
) -> Result<IssuedCertificate> {
    let mut input = IssuanceInput::new(
        sign_request,
        verified_request,
        values.serial_number,
        values.certificate_sha256,
        values.not_before,
        values.not_after,
    )?;
    input.root_sha256 = values.root_sha256.map(str::to_owned);
    input.issuing_ca_sha256 = values.issuing_ca_sha256.map(str::to_owned);
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;

    let source = match renewal_source {
        Some((id, at)) => Some(renewal::lock_source(&mut transaction, id, at).await?),
        None => None,
    };
    let order = load_order(&mut transaction, &input.order_id).await?;
    if let Some(source) = &source {
        renewal::validate_target(&mut transaction, source, &order, &input.subject).await?;
    }
    validate_order_request(&order, &input)?;
    if order.status == "issued" {
        validate_issued_replay_context(
            &mut transaction,
            &order,
            &input,
            expected_provider_type,
            values.expected_profile_type,
        )
        .await?;
        let existing = exact_replay(&mut transaction, &order, &input).await?;
        transaction.commit().await?;
        return Ok(existing);
    }
    ensure_open_order(&order)?;
    ensure_no_pending_certificate(&mut transaction, &order.id).await?;
    let parent = load_parent(&mut transaction, &order.enrollment_id).await?;
    validate_parent(&order, &parent, &input, values.expected_profile_type)?;
    let provider_id = order
        .issuer_provider_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_order_binding_mismatch:provider"))?;
    let provider = load_provider(&mut transaction, provider_id).await?;
    validate_provider(&order, &provider, expected_provider_type)?;
    validate_issuing_ca(&provider, &input)?;
    let row = insert_issued(&mut transaction, &order, &input).await?;
    if expected_provider_type == "external" {
        insert_external_issuance_audit(&mut transaction, &order, &row).await?;
    }
    transaction.commit().await?;
    Ok(row)
}

pub(crate) struct IssuanceValues<'a> {
    pub(crate) serial_number: &'a str,
    pub(crate) certificate_sha256: &'a str,
    pub(crate) not_before: NaiveDateTime,
    pub(crate) not_after: NaiveDateTime,
    pub(crate) expected_profile_type: Option<&'a str>,
    pub(crate) root_sha256: Option<&'a str>,
    pub(crate) issuing_ca_sha256: Option<&'a str>,
}

struct IssuanceInput {
    order_id: String,
    profile_id: String,
    trust_domain: String,
    subject: String,
    request_digest: String,
    serial_number: String,
    certificate_sha256: String,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
    root_sha256: Option<String>,
    issuing_ca_sha256: Option<String>,
}

impl IssuanceInput {
    fn new(
        sign_request: &CertificateSignRequest,
        verified_request: &VerifiedCertificateRequest,
        serial_number: &str,
        certificate_sha256: &str,
        not_before: NaiveDateTime,
        not_after: NaiveDateTime,
    ) -> Result<Self> {
        if not_after <= not_before {
            bail!("private_ca_certificate_validity_invalid");
        }
        Ok(Self {
            order_id: required(sign_request.order_id(), "order_id", 255)?,
            profile_id: required(sign_request.profile_id(), "profile_id", 255)?,
            trust_domain: required(sign_request.trust_domain(), "trust_domain", 253)?,
            subject: required(sign_request.subject(), "certificate_subject", 512)?,
            request_digest: digest(verified_request.request_sha256(), "request_digest")?,
            serial_number: required(serial_number, "serial_number", 255)?,
            certificate_sha256: digest(certificate_sha256, "certificate_sha256")?,
            not_before,
            not_after,
            root_sha256: None,
            issuing_ca_sha256: None,
        })
    }
}

fn validate_order_request(order: &CertificateOrder, input: &IssuanceInput) -> Result<()> {
    if order.request_digest != input.request_digest || order.profile_id != input.profile_id {
        bail!("private_ca_issuance_order_binding_mismatch:request_digest_or_profile_id");
    }
    Ok(())
}

fn ensure_open_order(order: &CertificateOrder) -> Result<()> {
    if !matches!(order.status.as_str(), "pending" | "processing") {
        bail!("private_ca_order_not_issuable");
    }
    Ok(())
}

async fn load_order(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<CertificateOrder> {
    sqlx::query_as::<_, CertificateOrder>(
        "SELECT id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id,
                issuer_provider_id, request_digest, idempotency_key, status, created_at, updated_at
         FROM certificate_orders
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(order_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_order_not_found"))
}

async fn exact_replay(
    transaction: &mut Transaction<'_, Postgres>,
    order: &CertificateOrder,
    input: &IssuanceInput,
) -> Result<IssuedCertificate> {
    let issuing_ca: Option<String> = sqlx::query_scalar(
        "SELECT issuing_ca_sha256 FROM issued_certificates WHERE order_id = $1 FOR UPDATE",
    )
    .bind(&order.id)
    .fetch_optional(&mut **transaction)
    .await?
    .flatten();
    if issuing_ca != input.issuing_ca_sha256 {
        bail!("private_ca_issuance_replay_mismatch");
    }
    let existing = sqlx::query_as::<_, IssuedCertificate>(
        "SELECT id, tenant_id, organization_id, order_id, trust_domain_id, profile_id,
                serial_number, certificate_sha256, subject, status, not_before, not_after,
                created_at, updated_at
         FROM issued_certificates
         WHERE order_id = $1
         FOR UPDATE",
    )
    .bind(&order.id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_issued_record_missing"))?;
    if existing.tenant_id == order.tenant_id
        && existing.organization_id == order.organization_id
        && existing.order_id == order.id
        && existing.trust_domain_id == order.trust_domain_id
        && existing.profile_id == order.profile_id
        && existing.status == "issued"
        && existing.serial_number == input.serial_number
        && existing.certificate_sha256 == input.certificate_sha256
        && existing.subject == input.subject
        && existing.not_before == input.not_before
        && existing.not_after == input.not_after
    {
        return Ok(existing);
    }
    bail!("private_ca_issuance_replay_mismatch");
}

async fn ensure_no_pending_certificate(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<()> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM issued_certificates WHERE order_id = $1 FOR UPDATE")
            .bind(order_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if existing.is_some() {
        bail!("private_ca_issuance_existing_record_for_pending_order");
    }
    Ok(())
}

struct ParentContext {
    enrollment_subject: String,
    enrollment_status: String,
    enrollment_tenant_id: Option<String>,
    enrollment_organization_id: Option<String>,
    enrollment_trust_domain_id: String,
    enrollment_profile_id: String,
    enrollment_provider_id: Option<String>,
    profile_status: String,
    profile_type: String,
    profile_tenant_id: Option<String>,
    profile_organization_id: Option<String>,
    profile_trust_domain_id: String,
    domain_name: String,
    domain_status: String,
    domain_tenant_id: Option<String>,
    domain_organization_id: Option<String>,
}

async fn load_parent(
    transaction: &mut Transaction<'_, Postgres>,
    enrollment_id: &str,
) -> Result<ParentContext> {
    let row = sqlx::query(
        "SELECT enrollment.subject AS enrollment_subject,
                enrollment.status AS enrollment_status,
                enrollment.tenant_id AS enrollment_tenant_id,
                enrollment.organization_id AS enrollment_organization_id,
                enrollment.trust_domain_id AS enrollment_trust_domain_id,
                enrollment.profile_id AS enrollment_profile_id,
                enrollment.issuer_provider_id AS enrollment_provider_id,
                profile.status AS profile_status,
                profile.profile_type AS profile_type,
                profile.tenant_id AS profile_tenant_id,
                profile.organization_id AS profile_organization_id,
                profile.trust_domain_id AS profile_trust_domain_id,
                domain.name AS domain_name,
                domain.status AS domain_status,
                domain.tenant_id AS domain_tenant_id,
                domain.organization_id AS domain_organization_id
         FROM certificate_enrollments AS enrollment
         INNER JOIN certificate_profiles AS profile ON profile.id = enrollment.profile_id
         INNER JOIN trust_domains AS domain ON domain.id = enrollment.trust_domain_id
         WHERE enrollment.id = $1
         FOR UPDATE OF enrollment, profile, domain",
    )
    .bind(enrollment_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_parent_not_found"))?;
    Ok(ParentContext {
        enrollment_subject: row.get("enrollment_subject"),
        enrollment_status: row.get("enrollment_status"),
        enrollment_tenant_id: row.get("enrollment_tenant_id"),
        enrollment_organization_id: row.get("enrollment_organization_id"),
        enrollment_trust_domain_id: row.get("enrollment_trust_domain_id"),
        enrollment_profile_id: row.get("enrollment_profile_id"),
        enrollment_provider_id: row.get("enrollment_provider_id"),
        profile_status: row.get("profile_status"),
        profile_type: row.get("profile_type"),
        profile_tenant_id: row.get("profile_tenant_id"),
        profile_organization_id: row.get("profile_organization_id"),
        profile_trust_domain_id: row.get("profile_trust_domain_id"),
        domain_name: row.get("domain_name"),
        domain_status: row.get("domain_status"),
        domain_tenant_id: row.get("domain_tenant_id"),
        domain_organization_id: row.get("domain_organization_id"),
    })
}

fn validate_parent(
    order: &CertificateOrder,
    parent: &ParentContext,
    input: &IssuanceInput,
    expected_profile_type: Option<&str>,
) -> Result<()> {
    validate_parent_identity(order, parent, input, expected_profile_type)?;
    if !matches!(parent.enrollment_status.as_str(), "pending" | "approved")
        || parent.profile_status != "active"
        || parent.domain_status != "active"
    {
        bail!("private_ca_issuance_order_binding_mismatch:parent_context");
    }
    Ok(())
}

fn validate_parent_identity(
    order: &CertificateOrder,
    parent: &ParentContext,
    input: &IssuanceInput,
    expected_profile_type: Option<&str>,
) -> Result<()> {
    if order.tenant_id != parent.enrollment_tenant_id
        || order.organization_id != parent.enrollment_organization_id
        || order.trust_domain_id != parent.enrollment_trust_domain_id
        || order.profile_id != parent.enrollment_profile_id
        || order.issuer_provider_id != parent.enrollment_provider_id
        || parent.enrollment_subject != input.subject
        || parent.profile_tenant_id != order.tenant_id
        || parent.profile_organization_id != order.organization_id
        || parent.profile_trust_domain_id != order.trust_domain_id
        || parent.domain_name != input.trust_domain
        || parent.domain_tenant_id != order.tenant_id
        || parent.domain_organization_id != order.organization_id
    {
        bail!("private_ca_issuance_order_binding_mismatch:parent_context");
    }
    if let Some(expected_profile_type) = expected_profile_type {
        if !parent
            .profile_type
            .eq_ignore_ascii_case(expected_profile_type)
        {
            bail!("private_ca_issuance_order_binding_mismatch:profile_type");
        }
    }
    Ok(())
}

async fn validate_issued_replay_context(
    transaction: &mut Transaction<'_, Postgres>,
    order: &CertificateOrder,
    input: &IssuanceInput,
    expected_provider_type: &str,
    expected_profile_type: Option<&str>,
) -> Result<()> {
    let parent = load_parent(transaction, &order.enrollment_id).await?;
    validate_parent_identity(order, &parent, input, expected_profile_type)?;
    let provider_id = order
        .issuer_provider_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_order_binding_mismatch:provider"))?;
    let provider = load_provider(transaction, provider_id).await?;
    validate_provider_identity(order, &provider, expected_provider_type)?;
    validate_issuing_ca(&provider, input)
}

struct ProviderContext {
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    provider_type: String,
    status: String,
    root_sha256: Option<String>,
    issuing_ca_sha256: Option<String>,
}

async fn load_provider(
    transaction: &mut Transaction<'_, Postgres>,
    provider_id: &str,
) -> Result<ProviderContext> {
    let row = sqlx::query(
        "SELECT tenant_id, organization_id, trust_domain_id, provider_type, status,
                trusted_root_sha256, issuing_ca_sha256
         FROM issuer_providers
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(provider_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_issuance_issuer_provider_not_found"))?;
    Ok(ProviderContext {
        tenant_id: row.get("tenant_id"),
        organization_id: row.get("organization_id"),
        trust_domain_id: row.get("trust_domain_id"),
        provider_type: row.get("provider_type"),
        status: row.get("status"),
        root_sha256: row.get("trusted_root_sha256"),
        issuing_ca_sha256: row.get("issuing_ca_sha256"),
    })
}

fn validate_issuing_ca(provider: &ProviderContext, input: &IssuanceInput) -> Result<()> {
    if (provider.issuing_ca_sha256.is_some()
        && provider.issuing_ca_sha256 != input.issuing_ca_sha256)
        || (provider.root_sha256.is_some() && provider.root_sha256 != input.root_sha256)
    {
        bail!("private_ca_issuance_issuing_ca_mismatch");
    }
    Ok(())
}

fn validate_provider(
    order: &CertificateOrder,
    provider: &ProviderContext,
    expected_provider_type: &str,
) -> Result<()> {
    validate_provider_identity(order, provider, expected_provider_type)?;
    if !matches!(provider.status.as_str(), "registered" | "enabled") {
        bail!("private_ca_issuance_order_binding_mismatch:issuer_provider");
    }
    Ok(())
}

fn validate_provider_identity(
    order: &CertificateOrder,
    provider: &ProviderContext,
    expected_provider_type: &str,
) -> Result<()> {
    if provider.tenant_id != order.tenant_id
        || provider.organization_id != order.organization_id
        || provider.trust_domain_id != order.trust_domain_id
        || provider.provider_type != expected_provider_type
    {
        bail!("private_ca_issuance_order_binding_mismatch:issuer_provider");
    }
    Ok(())
}

async fn insert_issued(
    transaction: &mut Transaction<'_, Postgres>,
    order: &CertificateOrder,
    input: &IssuanceInput,
) -> Result<IssuedCertificate> {
    sqlx::query("UPDATE certificate_orders SET status = 'issued' WHERE id = $1")
        .bind(&order.id)
        .execute(&mut **transaction)
        .await?;
    sqlx::query_as::<_, IssuedCertificate>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO issued_certificates
            (id, tenant_id, organization_id, order_id, trust_domain_id, profile_id,
             serial_number, certificate_sha256, subject, not_before, not_after, issuing_ca_sha256)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING {CERTIFICATE_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(&order.tenant_id)
    .bind(&order.organization_id)
    .bind(&order.id)
    .bind(&order.trust_domain_id)
    .bind(&order.profile_id)
    .bind(&input.serial_number)
    .bind(&input.certificate_sha256)
    .bind(&input.subject)
    .bind(input.not_before)
    .bind(input.not_after)
    .bind(&input.issuing_ca_sha256)
    .fetch_one(&mut **transaction)
    .await
    .map_err(Into::into)
}

async fn insert_external_issuance_audit(
    transaction: &mut Transaction<'_, Postgres>,
    order: &CertificateOrder,
    certificate: &IssuedCertificate,
) -> Result<()> {
    let detail = format!(
        "order_id={};certificate_id={};profile_id={}",
        order.id, certificate.id, order.profile_id
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(EXTERNAL_ISSUANCE_AUDIT_EVENT)
    .bind(EXTERNAL_ISSUANCE_AUDIT_ACTOR)
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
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
