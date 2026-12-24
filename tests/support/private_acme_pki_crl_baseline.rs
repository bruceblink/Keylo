//! Compare the extended snapshot to the pre-ACME PKI-only source query.

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CertificateRevocationListEntry, CertificateRevocationListSnapshot,
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        RecordCertificateParams, RegisterIssuerProviderParams, RevokeCertificateParams,
    },
};
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

pub(super) async fn create_and_read(
    pool: &PgPool,
    trust_domain_id: &str,
) -> Result<CertificateRevocationListSnapshot> {
    create_pki_revocation(pool, trust_domain_id, "t62b-pki-crl-baseline", None, None).await?;
    pki_only_snapshot_baseline(pool, trust_domain_id).await
}

pub(super) async fn create_conflicting_pki_revocation(
    pool: &PgPool,
    trust_domain_id: &str,
    issuer_provider_id: &str,
    serial_number: &str,
) -> Result<()> {
    create_pki_revocation(
        pool,
        trust_domain_id,
        "t62b-pki-acme-collision",
        Some(issuer_provider_id),
        Some(serial_number),
    )
    .await
}

async fn create_pki_revocation(
    pool: &PgPool,
    trust_domain_id: &str,
    profile_name: &str,
    existing_provider_id: Option<&str>,
    existing_serial_number: Option<&str>,
) -> Result<()> {
    let domain = db::get_trust_domain(pool, trust_domain_id)
        .await?
        .context("test trust domain is missing")?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id,
            name: profile_name,
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("test PKI profile did not activate")?;
    let issuer_provider_id = if let Some(issuer_provider_id) = existing_provider_id {
        issuer_provider_id.to_owned()
    } else {
        db::register_issuer_provider(
            pool,
            RegisterIssuerProviderParams {
                trust_domain_id,
                name: profile_name,
                provider_type: "synthetic",
                endpoint: None,
            },
        )
        .await?
        .id
    };
    let suffix = Uuid::new_v4().simple().to_string();
    let subject = format!("spiffe://{}/workload/t62b-crl-{suffix}", domain.name);
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&issuer_provider_id),
            subject: &subject,
            idempotency_key: &format!("t62b-crl-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("t62b-crl-order-{suffix}"),
        },
    )
    .await?;
    let serial_number = existing_serial_number
        .map(str::to_owned)
        .unwrap_or_else(|| format!("t62b-crl-serial-{suffix}"));
    let now = Utc::now().naive_utc();
    let issued = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &serial_number,
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("t62b-crl-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: now - Duration::minutes(5),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &issued.id,
            reason: "keyCompromise",
        },
    )
    .await?
    .context("test PKI certificate was not revoked")?;
    Ok(())
}

async fn pki_only_snapshot_baseline(
    pool: &PgPool,
    trust_domain_id: &str,
) -> Result<CertificateRevocationListSnapshot> {
    let domain = db::get_trust_domain(pool, trust_domain_id)
        .await?
        .context("test trust domain is missing")?;
    let entries = sqlx::query_as::<_, CertificateRevocationListEntry>(
        "SELECT revocation.id,
                revocation.tenant_id,
                revocation.organization_id,
                domain.id AS trust_domain_id,
                domain.name AS trust_domain,
                certificate.id AS certificate_id,
                certificate.serial_number,
                certificate.certificate_sha256,
                revocation.revoked_at,
                revocation.reason
         FROM certificate_revocations AS revocation
         INNER JOIN issued_certificates AS certificate
             ON certificate.id = revocation.certificate_id
         INNER JOIN trust_domains AS domain
             ON domain.id = certificate.trust_domain_id
         WHERE domain.id = $1
           AND domain.status = 'active'
           AND certificate.status = 'revoked'
           AND certificate.trust_domain_id = domain.id
           AND certificate.tenant_id IS NOT DISTINCT FROM domain.tenant_id
           AND certificate.organization_id IS NOT DISTINCT FROM domain.organization_id
           AND revocation.tenant_id IS NOT DISTINCT FROM certificate.tenant_id
           AND revocation.organization_id IS NOT DISTINCT FROM certificate.organization_id
         ORDER BY revocation.revoked_at ASC, revocation.id ASC",
    )
    .bind(trust_domain_id)
    .fetch_all(pool)
    .await?;
    Ok(CertificateRevocationListSnapshot::new(
        domain.id,
        domain.name,
        domain.tenant_id,
        domain.organization_id,
        entries,
    ))
}
