//! Synthetic tenant-scoped inputs for the real renewal worker acceptance.

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    db,
    db::private_ca_renewal_signer_call::RenewalSignerCallIdentity,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, IssuedCertificate, RecordCertificateParams,
        RegisterIssuerProviderParams,
    },
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_issuer::{renewal_issuer_policy_sha256, RenewalIssuerPolicy},
    private_ca_renewal_scheduler::certificate_renewal_idempotency_key,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use super::runtime_fixture;

pub(super) struct Scope {
    pub(super) tenant: String,
    pub(super) organization: String,
    pub(super) domain: String,
    pub(super) profile: String,
    pub(super) issuer: String,
    pub(super) root: String,
    pub(super) source: String,
    pub(super) csr: Vec<u8>,
    pub(super) policy: RenewalIssuerPolicy,
    pub(super) policy_json: Value,
}

async fn organization(pool: &PgPool) -> Result<(String, String)> {
    let tenant = Uuid::new_v4().to_string();
    let organization = Uuid::new_v4().to_string();
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Renewal tenant')")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, tenant_id)
         VALUES ($1, $1, 'Renewal organization', 'customer', $2)",
    )
    .bind(&organization)
    .bind(&tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((tenant, organization))
}

async fn record_source(
    pool: &PgPool,
    name: &str,
    domain: &str,
    profile: &str,
    issuer: &str,
    subject: &str,
    digest: &str,
) -> Result<IssuedCertificate> {
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain,
            profile_id: profile,
            issuer_provider_id: Some(issuer),
            subject,
            idempotency_key: &format!("{name}-enrollment"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: digest,
            idempotency_key: &format!("{name}-original"),
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("{name}-source"),
            certificate_sha256: digest,
            subject,
            not_before: now - Duration::hours(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await
}

pub(super) async fn seed_scope(pool: &PgPool, name: &str, root: &str) -> Result<Scope> {
    let (tenant, organization) = organization(pool).await?;
    let domain_name = format!("{name}.renewal.test");
    let csr = runtime_fixture::generate_csr_for_domain(&domain_name)?;
    let (request, extensions) = verify_csr_and_extract_extensions(&csr)?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization),
            name: &domain_name,
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "workload",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("profile")?;
    let issuer = db::register_issuer_provider_with_ca_pins(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "test-issuer",
            provider_type: "external",
            endpoint: None,
        },
        Some(root),
        None,
    )
    .await?;
    let source = record_source(
        pool,
        name,
        &domain.id,
        &profile.id,
        &issuer.id,
        request.subject(),
        request.request_sha256(),
    )
    .await?;
    let now = Utc::now().naive_utc();
    let candidate = db::list_certificates_due_for_renewal(pool, now, Duration::hours(2), 100)
        .await?
        .into_iter()
        .find(|candidate| candidate.id == source.id)
        .context("source candidate")?;
    let order = db::create_renewal_order(
        pool,
        db::CreateRenewalOrderParams {
            source_certificate_id: &source.id,
            request_digest: request.request_sha256(),
            idempotency_key: &certificate_renewal_idempotency_key(&candidate),
            as_of: now,
        },
    )
    .await?
    .order;
    let policy = CertificateRequestPolicy::for_profile(
        &domain_name,
        &profile.id,
        ProfileType::Machine,
        86400,
    );
    let spiffe = format!("spiffe://{domain_name}/workload/one");
    let identity = RenewalSignerCallIdentity {
        order_id: order.id,
        source_certificate_id: source.id.clone(),
        tenant_id: Some(tenant.clone()),
        organization_id: Some(organization.clone()),
        trust_domain_id: domain.id.clone(),
        profile_id: profile.id.clone(),
        issuer_provider_id: issuer.id.clone(),
        trusted_root_sha256: root.to_owned(),
        request_sha256: request.request_sha256().to_owned(),
        policy_sha256: renewal_issuer_policy_sha256(&policy, Some(&spiffe), 86400),
    };
    let issuer_policy = RenewalIssuerPolicy::new(identity, policy, Some(spiffe.clone()), 86400)?;
    let policy_json = json!([{
        "issuer_provider_id": issuer.id, "profile_id": profile.id,
        "subject": request.subject(), "max_validity_seconds": 86400, "validity_seconds": 86400,
        "expected_spiffe_uri": spiffe, "approved_extensions": extensions,
    }]);
    Ok(Scope {
        tenant,
        organization,
        domain: domain.id,
        profile: profile.id,
        issuer: issuer.id,
        root: root.to_owned(),
        source: source.id,
        csr,
        policy: issuer_policy,
        policy_json,
    })
}

/// Add an unapproved subject under the same issuer and profile as an approved source.
pub(super) async fn seed_control(pool: &PgPool, scope: &Scope, name: &str) -> Result<String> {
    let digest = hex::encode(Sha256::digest(name.as_bytes()));
    let certificate = record_source(
        pool,
        name,
        &scope.domain,
        &scope.profile,
        &scope.issuer,
        "CN=Unconfigured Workload",
        &digest,
    )
    .await?;
    Ok(certificate.id)
}
