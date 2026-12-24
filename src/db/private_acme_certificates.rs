//! Atomic persistence and scoped retrieval for verified ACME certificate chains.

use anyhow::{ensure, Result};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    models::{PrivateAcmeCertificate, RecordPrivateAcmeCertificateParams},
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
};

const COLUMNS: &str = "admission_id, tenant_id, organization_id, trust_domain_id, account_id,
    order_id, issuer_provider_id, attempt, request_sha256, public_key_sha256, policy_sha256,
    issuer_root_sha256, certificate_sha256, serial_number, chain_pem, not_before,
    not_after, created_at";

#[derive(Debug, FromRow)]
struct ExistingArtifact {
    admission_id: String,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    issuer_provider_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
    issuer_root_sha256: String,
    certificate_sha256: String,
    serial_number: String,
    chain_pem: String,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
}

/// Commit certificate bytes, valid order state and one issuance audit atomically.
pub async fn record_private_acme_certificate(
    pool: &PgPool,
    params: RecordPrivateAcmeCertificateParams<'_>,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeCertificate> {
    validate_params(&params)?;
    let mut transaction = crate::db::private_ca::global_transaction(pool).await?;
    let order_status = match lock_issuance_context(&mut transaction, &params, csr).await {
        Ok(status) => status,
        Err(error) => {
            transaction.rollback().await?;
            if let Some(existing) = get_private_acme_certificate(
                pool,
                params.trust_domain_id,
                params.account_id,
                params.order_id,
            )
            .await?
            {
                validate_exact_replay_row(&existing, &params)?;
                return Ok(existing);
            }
            return Err(error);
        }
    };
    let existing = load_existing(&mut transaction, params.admission_id).await?;
    if let Some(existing) = existing {
        ensure!(
            order_status == "valid",
            "private_acme_certificate_order_state_mismatch"
        );
        validate_exact_replay(&existing, &params)?;
        let row = load_row(&mut transaction, params.order_id).await?;
        ensure!(
            row.chain_pem == params.chain_pem,
            "private_acme_certificate_replay_mismatch"
        );
        transaction.commit().await?;
        return Ok(row);
    }
    ensure!(
        order_status == "ready",
        "private_acme_certificate_order_state_mismatch"
    );

    let row = insert_certificate(&mut transaction, &params).await?;
    let updated = sqlx::query(
        "UPDATE private_acme_orders SET status = 'valid'
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3 AND status = 'ready'",
    )
    .bind(params.order_id)
    .bind(params.trust_domain_id)
    .bind(params.account_id)
    .execute(&mut *transaction)
    .await?;
    ensure!(
        updated.rows_affected() == 1 && row.order_id == params.order_id,
        "private_acme_certificate_order_mismatch"
    );
    insert_issuance_audit(&mut transaction, &params).await?;
    transaction.commit().await?;
    Ok(row)
}

/// Read the immutable public chain for the exact ACME account and order.
pub async fn get_private_acme_certificate(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<Option<PrivateAcmeCertificate>> {
    let mut transaction = crate::db::private_ca::global_transaction(pool).await?;
    let query = format!(
        "SELECT {COLUMNS} FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND account_id = $2 AND order_id = $3"
    );
    let row = sqlx::query_as::<_, PrivateAcmeCertificate>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(account_id)
        .bind(order_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(row)
}

async fn lock_issuance_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    params: &RecordPrivateAcmeCertificateParams<'_>,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<String> {
    let preflight = crate::db::private_acme_finalize::validate_live_preflight_in_transaction(
        transaction,
        params.trust_domain_id,
        params.account_id,
        params.order_id,
        csr,
    )
    .await?;
    ensure!(
        preflight.order.status == "ready"
            && preflight.order.issuer_provider_id == params.issuer_provider_id
            && csr.request().request_sha256() == params.request_sha256
            && csr.request().public_key_sha256() == params.public_key_sha256,
        "private_acme_certificate_admission_binding_mismatch"
    );
    let admission =
        crate::db::private_acme_finalize::find_admission(transaction, &preflight.order.id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("private_acme_finalize_admission_not_found"))?;
    crate::db::private_acme_finalize::validate_replay(&admission, &preflight)?;
    ensure!(
        admission.id == params.admission_id
            && admission.request_sha256 == params.request_sha256
            && admission.public_key_sha256 == params.public_key_sha256
            && admission.issuer_provider_id == params.issuer_provider_id,
        "private_acme_certificate_admission_binding_mismatch"
    );
    let call: (String, String, i64, String, String) = sqlx::query_as(
        "SELECT status, order_id, attempt, serial_number, certificate_sha256
         FROM private_acme_signer_calls WHERE admission_id = $1 FOR SHARE",
    )
    .bind(params.admission_id)
    .fetch_one(&mut **transaction)
    .await?;
    ensure!(
        call.0 == "completed"
            && call.1 == params.order_id
            && call.2 == params.attempt
            && call.3 == params.serial_number
            && call.4 == params.certificate_sha256,
        "private_acme_certificate_admission_binding_mismatch"
    );
    Ok(preflight.order.status)
}

async fn load_existing(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    admission_id: &str,
) -> Result<Option<ExistingArtifact>> {
    Ok(sqlx::query_as::<_, ExistingArtifact>(
        "SELECT admission_id, trust_domain_id, account_id,
                order_id, issuer_provider_id, attempt, request_sha256, public_key_sha256, policy_sha256,
                issuer_root_sha256, certificate_sha256, serial_number, chain_pem, not_before,
                not_after
         FROM private_acme_certificates WHERE admission_id = $1 FOR UPDATE",
    )
    .bind(admission_id)
    .fetch_optional(&mut **transaction)
    .await?)
}

fn validate_exact_replay(
    existing: &ExistingArtifact,
    params: &RecordPrivateAcmeCertificateParams<'_>,
) -> Result<()> {
    ensure!(
        existing.admission_id == params.admission_id
            && existing.trust_domain_id == params.trust_domain_id
            && existing.account_id == params.account_id
            && existing.order_id == params.order_id
            && existing.issuer_provider_id == params.issuer_provider_id
            && existing.attempt == params.attempt
            && existing.request_sha256 == params.request_sha256
            && existing.public_key_sha256 == params.public_key_sha256
            && existing.policy_sha256 == params.policy_sha256
            && existing.issuer_root_sha256 == params.issuer_root_sha256
            && existing.certificate_sha256 == params.certificate_sha256
            && existing.serial_number == params.serial_number
            && existing.chain_pem == params.chain_pem
            && existing.not_before == params.not_before
            && existing.not_after == params.not_after,
        "private_acme_certificate_replay_mismatch"
    );
    Ok(())
}

fn validate_exact_replay_row(
    existing: &PrivateAcmeCertificate,
    params: &RecordPrivateAcmeCertificateParams<'_>,
) -> Result<()> {
    ensure!(
        existing.admission_id == params.admission_id
            && existing.trust_domain_id == params.trust_domain_id
            && existing.account_id == params.account_id
            && existing.order_id == params.order_id
            && existing.issuer_provider_id == params.issuer_provider_id
            && existing.attempt == params.attempt
            && existing.request_sha256 == params.request_sha256
            && existing.public_key_sha256 == params.public_key_sha256
            && existing.policy_sha256 == params.policy_sha256
            && existing.issuer_root_sha256 == params.issuer_root_sha256
            && existing.certificate_sha256 == params.certificate_sha256
            && existing.serial_number == params.serial_number
            && existing.chain_pem == params.chain_pem
            && existing.not_before == params.not_before
            && existing.not_after == params.not_after,
        "private_acme_certificate_replay_mismatch"
    );
    Ok(())
}

async fn insert_certificate(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    params: &RecordPrivateAcmeCertificateParams<'_>,
) -> Result<PrivateAcmeCertificate> {
    let query = format!(
        "INSERT INTO private_acme_certificates
         (admission_id, tenant_id, organization_id, trust_domain_id, account_id, order_id,
          issuer_provider_id, attempt, request_sha256, public_key_sha256, policy_sha256, issuer_root_sha256,
          certificate_sha256, serial_number, chain_pem, not_before, not_after)
         SELECT $1, admission.tenant_id, admission.organization_id, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12, $13, $14, $15
         FROM private_acme_finalize_admissions AS admission WHERE admission.id = $1
         RETURNING {COLUMNS}"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificate>(sqlx::AssertSqlSafe(query))
            .bind(params.admission_id)
            .bind(params.trust_domain_id)
            .bind(params.account_id)
            .bind(params.order_id)
            .bind(params.issuer_provider_id)
            .bind(params.attempt)
            .bind(params.request_sha256)
            .bind(params.public_key_sha256)
            .bind(params.policy_sha256)
            .bind(params.issuer_root_sha256)
            .bind(params.certificate_sha256)
            .bind(params.serial_number)
            .bind(params.chain_pem)
            .bind(params.not_before)
            .bind(params.not_after)
            .fetch_one(&mut **transaction)
            .await?,
    )
}

async fn load_row(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    order_id: &str,
) -> Result<PrivateAcmeCertificate> {
    let query = format!("SELECT {COLUMNS} FROM private_acme_certificates WHERE order_id = $1");
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificate>(sqlx::AssertSqlSafe(query))
            .bind(order_id)
            .fetch_one(&mut **transaction)
            .await?,
    )
}

async fn insert_issuance_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    params: &RecordPrivateAcmeCertificateParams<'_>,
) -> Result<()> {
    let detail = format!(
        "order_id={};admission_id={};issuer_provider_id={};certificate_sha256={}",
        params.order_id, params.admission_id, params.issuer_provider_id, params.certificate_sha256
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'private_acme.certificate.issued', 'private_acme.external_issuer', $2)",
    )
    .bind(Uuid::new_v4().simple().to_string())
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

fn validate_params(params: &RecordPrivateAcmeCertificateParams<'_>) -> Result<()> {
    ensure!(
        params.attempt > 0,
        "private_acme_certificate_attempt_invalid"
    );
    for digest in [
        params.request_sha256,
        params.public_key_sha256,
        params.policy_sha256,
        params.issuer_root_sha256,
        params.certificate_sha256,
    ] {
        ensure!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "private_acme_certificate_digest_invalid"
        );
    }
    ensure!(
        !params.chain_pem.is_empty()
            && params.chain_pem.len() <= 262_144
            && params.chain_pem.starts_with("-----BEGIN CERTIFICATE-----")
            && !params.chain_pem.contains("PRIVATE KEY"),
        "private_acme_certificate_pem_invalid"
    );
    ensure!(
        params.not_after > params.not_before,
        "private_acme_certificate_validity_invalid"
    );
    Ok(())
}
