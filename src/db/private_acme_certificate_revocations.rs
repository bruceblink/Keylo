//! Durable revocation state for verified ACME certificate artifacts.

use anyhow::{ensure, Result};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::models::{
    PrivateAcmeCertificateRevocation, RecordPrivateAcmeCertificateRevocationParams,
};

use crate::db::private_ca::{global_transaction, required};

const REVOCATION_COLUMNS: &str = "id, tenant_id, organization_id, trust_domain_id, account_id,
    order_id, admission_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
    serial_number, reason, revoked_at, created_at";

const ALLOWED_REASONS: &[&str] = &[
    "unspecified",
    "keyCompromise",
    "cACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
    "privilegeWithdrawn",
    "aACompromise",
];

#[derive(Debug, FromRow)]
struct RevocationSource {
    admission_id: String,
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    issuer_provider_id: String,
    issuer_root_sha256: String,
    certificate_sha256: String,
    serial_number: String,
}

/// Record one revocation only for the exact immutable ACME certificate row.
/// The caller supplies the leaf digest and serial from the received DER. The
/// transaction locks order, certificate and revocation in that fixed order.
pub async fn record_private_acme_certificate_revocation(
    pool: &PgPool,
    params: RecordPrivateAcmeCertificateRevocationParams<'_>,
) -> Result<Option<PrivateAcmeCertificateRevocation>> {
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required(params.account_id, "account_id", 255)?;
    let certificate_sha256 = required(params.certificate_sha256, "certificate_sha256", 64)?;
    let serial_number = required(params.serial_number, "serial_number", 255)?;
    let reason = required(params.reason, "revocation_reason", 64)?;
    validate_digest(&certificate_sha256)?;
    validate_reason(&reason)?;

    let mut transaction = global_transaction(pool).await?;
    let order_ids = find_order_ids(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &certificate_sha256,
        &serial_number,
    )
    .await?;
    let Some(order_id) = unique_order_id(order_ids)? else {
        transaction.commit().await?;
        return Ok(None);
    };
    let source = lock_bound_source(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &order_id,
        &certificate_sha256,
        &serial_number,
    )
    .await?;
    if let Some(existing) = find_existing(&mut transaction, &source.order_id).await? {
        validate_replay(&existing, &source, &reason)?;
        transaction.commit().await?;
        return Ok(Some(existing));
    }

    let revocation = insert_revocation(&mut transaction, &source, &reason).await?;
    transaction.commit().await?;
    Ok(Some(revocation))
}

async fn find_order_ids(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    certificate_sha256: &str,
    serial_number: &str,
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT order_id FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND account_id = $2
           AND certificate_sha256 = $3 AND serial_number = $4
         ORDER BY order_id LIMIT 2",
    )
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(certificate_sha256)
    .bind(serial_number)
    .fetch_all(&mut **transaction)
    .await?)
}

fn unique_order_id(mut order_ids: Vec<String>) -> Result<Option<String>> {
    ensure!(
        order_ids.len() <= 1,
        "private_acme_certificate_revocation_certificate_ambiguous"
    );
    Ok(order_ids.pop())
}

async fn lock_bound_source(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    certificate_sha256: &str,
    serial_number: &str,
) -> Result<RevocationSource> {
    let order_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM private_acme_orders
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3 FOR UPDATE",
    )
    .bind(order_id)
    .bind(trust_domain_id)
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await?;
    ensure!(
        order_status.as_deref() == Some("valid"),
        "private_acme_certificate_revocation_order_not_valid"
    );
    let source = sqlx::query_as::<_, RevocationSource>(
        "SELECT admission_id, tenant_id, organization_id, trust_domain_id, account_id,
                order_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
                serial_number
         FROM private_acme_certificates
         WHERE order_id = $1 AND trust_domain_id = $2 AND account_id = $3
           AND certificate_sha256 = $4 AND serial_number = $5 FOR UPDATE",
    )
    .bind(order_id)
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(certificate_sha256)
    .bind(serial_number)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(source)
}

async fn find_existing(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    order_id: &str,
) -> Result<Option<PrivateAcmeCertificateRevocation>> {
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificateRevocation>(sqlx::AssertSqlSafe(format!(
            "SELECT {REVOCATION_COLUMNS} FROM private_acme_certificate_revocations
             WHERE order_id = $1 FOR UPDATE"
        )))
        .bind(order_id)
        .fetch_optional(&mut **transaction)
        .await?,
    )
}

fn validate_replay(
    existing: &PrivateAcmeCertificateRevocation,
    source: &RevocationSource,
    reason: &str,
) -> Result<()> {
    ensure!(
        existing.admission_id == source.admission_id
            && existing.tenant_id == source.tenant_id
            && existing.organization_id == source.organization_id
            && existing.trust_domain_id == source.trust_domain_id
            && existing.account_id == source.account_id
            && existing.order_id == source.order_id
            && existing.issuer_provider_id == source.issuer_provider_id
            && existing.issuer_root_sha256 == source.issuer_root_sha256
            && existing.certificate_sha256 == source.certificate_sha256
            && existing.serial_number == source.serial_number
            && existing.reason == reason,
        "private_acme_certificate_revocation_replay_mismatch"
    );
    Ok(())
}

async fn insert_revocation(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source: &RevocationSource,
    reason: &str,
) -> Result<PrivateAcmeCertificateRevocation> {
    let query = format!(
        "INSERT INTO private_acme_certificate_revocations
         (id, tenant_id, organization_id, trust_domain_id, account_id, order_id,
          admission_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
          serial_number, reason)
         SELECT $1, certificate.tenant_id, certificate.organization_id,
                certificate.trust_domain_id, certificate.account_id, certificate.order_id,
                certificate.admission_id, certificate.issuer_provider_id,
                certificate.issuer_root_sha256, certificate.certificate_sha256,
                certificate.serial_number, $2
         FROM private_acme_certificates AS certificate
         WHERE certificate.admission_id = $3 AND certificate.order_id = $4
           AND certificate.trust_domain_id = $5 AND certificate.account_id = $6
           AND certificate.issuer_provider_id = $7
           AND certificate.issuer_root_sha256 = $8
           AND certificate.certificate_sha256 = $9 AND certificate.serial_number = $10
         RETURNING {REVOCATION_COLUMNS}"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificateRevocation>(sqlx::AssertSqlSafe(query))
            .bind(Uuid::new_v4().to_string())
            .bind(reason)
            .bind(&source.admission_id)
            .bind(&source.order_id)
            .bind(&source.trust_domain_id)
            .bind(&source.account_id)
            .bind(&source.issuer_provider_id)
            .bind(&source.issuer_root_sha256)
            .bind(&source.certificate_sha256)
            .bind(&source.serial_number)
            .fetch_one(&mut **transaction)
            .await?,
    )
}

fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "private_acme_certificate_revocation_digest_invalid"
    );
    Ok(())
}

fn validate_reason(reason: &str) -> Result<()> {
    ensure!(
        ALLOWED_REASONS.contains(&reason),
        "private_acme_certificate_revocation_reason_invalid"
    );
    Ok(())
}
