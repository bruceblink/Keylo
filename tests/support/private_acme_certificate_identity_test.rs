//! Database checks for unique ACME certificate identity indexes.

use anyhow::{ensure, Result};
use sqlx::PgPool;
use uuid::Uuid;

use super::PrivateAcmeCertificateMetadata;

pub(super) async fn verify(
    pool: &PgPool,
    first: &PrivateAcmeCertificateMetadata,
    second: &PrivateAcmeCertificateMetadata,
) -> Result<()> {
    verify_unique_indexes(pool).await?;
    reject_duplicate_certificate_indexes(pool, first).await?;
    ensure!(
        first.certificate_sha256 != second.certificate_sha256
            && first.serial_number != second.serial_number,
        "distinct real ACME issuances must retain distinct identity fields"
    );
    Ok(())
}

pub(super) fn different_digest(value: &str) -> String {
    if value == "0".repeat(64) {
        "1".repeat(64)
    } else {
        "0".repeat(64)
    }
}

async fn verify_unique_indexes(pool: &PgPool) -> Result<()> {
    for (name, columns) in [
        (
            "private_acme_certificates_domain_digest_unique",
            "(trust_domain_id, certificate_sha256)",
        ),
        (
            "private_acme_certificates_issuer_serial_unique",
            "(issuer_provider_id, issuer_root_sha256, serial_number)",
        ),
    ] {
        let definition: String = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes
             WHERE schemaname = 'public' AND indexname = $1",
        )
        .bind(name)
        .fetch_one(pool)
        .await?;
        ensure!(definition.contains("UNIQUE") && definition.contains(columns));
    }
    Ok(())
}

async fn reject_duplicate_certificate_indexes(
    pool: &PgPool,
    certificate: &PrivateAcmeCertificateMetadata,
) -> Result<()> {
    reject_duplicate_certificate_key(
        pool,
        certificate,
        &certificate.certificate_sha256,
        "unique-serial-for-digest-probe",
        "private_acme_certificates_domain_digest_unique",
    )
    .await?;
    reject_duplicate_certificate_key(
        pool,
        certificate,
        &different_digest(&certificate.certificate_sha256),
        &certificate.serial_number,
        "private_acme_certificates_issuer_serial_unique",
    )
    .await
}

async fn reject_duplicate_certificate_key(
    pool: &PgPool,
    certificate: &PrivateAcmeCertificateMetadata,
    digest: &str,
    serial_number: &str,
    expected_index: &str,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    // Disable row-binding triggers only inside this rollback-only index test.
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *transaction)
        .await?;
    let duplicate_admission = Uuid::new_v4().to_string();
    let duplicate_order = Uuid::new_v4().to_string();
    let result = sqlx::query(
        "INSERT INTO private_acme_certificates
         (admission_id, tenant_id, organization_id, trust_domain_id, account_id,
          order_id, issuer_provider_id, attempt, request_sha256, public_key_sha256,
          policy_sha256, issuer_root_sha256, certificate_sha256, serial_number,
          chain_pem, not_before, not_after)
         SELECT $2, tenant_id, organization_id, trust_domain_id, account_id,
                $3, issuer_provider_id, attempt, request_sha256, public_key_sha256,
                policy_sha256, issuer_root_sha256, $4, $5,
                '-----BEGIN CERTIFICATE-----' || chr(10) || 'index-test' || chr(10)
                    || '-----END CERTIFICATE-----' || chr(10),
                not_before, not_after
         FROM private_acme_certificates WHERE admission_id = $1",
    )
    .bind(&certificate.admission_id)
    .bind(duplicate_admission)
    .bind(duplicate_order)
    .bind(digest)
    .bind(serial_number)
    .execute(&mut *transaction)
    .await;
    let error = result.expect_err("duplicate ACME certificate identity must be rejected");
    let constraint = error
        .as_database_error()
        .and_then(|database_error| database_error.constraint());
    ensure!(constraint == Some(expected_index));
    transaction.rollback().await?;
    Ok(())
}
