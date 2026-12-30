use super::*;

pub(crate) async fn process_fixture(
    pool: &PgPool,
) -> Result<(
    keylo::models::CertificateRevocationListSnapshot,
    CrlSignerIpcResponse,
)> {
    let ca = ca_fixture::CaFixture::new()?;
    let leaf = ca.bytes("leaf.der")?;
    let (_, certificate) =
        x509_parser::parse_x509_certificate(&leaf).context("test leaf certificate must parse")?;
    let suffix = Uuid::new_v4().simple().to_string();
    let (domain_id, profile_id, provider_id) = ca_context(pool, &suffix).await?;
    let issued = issue(
        pool,
        &domain_id,
        &profile_id,
        &provider_id,
        &suffix,
        &certificate.raw_serial_as_string(),
        &hex::encode(Sha256::digest(&leaf)),
    )
    .await?;
    db::revoke_certificate(
        pool,
        keylo::models::RevokeCertificateParams {
            certificate_id: &issued.id,
            reason: "keyCompromise",
        },
    )
    .await?
    .context("CRL process acceptance certificate must be revoked")?;
    let snapshot = db::list_certificate_revocation_list_snapshot(pool, &domain_id).await?;
    ca.openssl(&["ca", "-config", "a.cnf", "-revoke", "leaf.pem", "-batch"])?;
    let response = signer_response(&snapshot, ca.crl("a")?, ca.bytes("a.der")?)?;
    Ok((snapshot, response))
}

#[cfg(unix)]
async fn ca_context(pool: &PgPool, suffix: &str) -> Result<(String, String, String)> {
    let tenant_id = format!("crl-process-tenant-{suffix}");
    let organization_id = format!("crl-process-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL worker process tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL worker process organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-process-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-worker-process-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("worker process profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-worker-process-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    Ok((domain.id, profile.id, provider.id))
}

#[cfg(unix)]
async fn issue(
    pool: &PgPool,
    domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    suffix: &str,
    serial: &str,
    certificate_sha256: &str,
) -> Result<keylo::models::IssuedCertificate> {
    let subject = format!("spiffe://{suffix}.test/workload/crl-worker");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-process-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-process-order-{suffix}"),
        },
    )
    .await?;
    let as_of = chrono::Utc::now().naive_utc();
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: serial,
            certificate_sha256,
            subject: &subject,
            not_before: as_of - ChronoDuration::hours(1),
            not_after: as_of + ChronoDuration::hours(1),
        },
    )
    .await
}
