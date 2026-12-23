#![cfg(unix)]

//! PostgreSQL acceptance for real OpenSSL signer scope binding.
//!
//! The signer produces a valid public certificate for one order.  Submission
//! is then attempted with a request carrying another trust domain or profile.
//! The database boundary must reject both requests before changing the order.

use std::{fs, path::PathBuf, time::Duration};

use keylo::{
    db,
    models::{
        CertificateOrder, CertificateProfile, CreateCertificateOrderParams,
        CreateCertificateProfileParams, CreateEnrollmentParams, CreateTrustDomainParams,
        RegisterIssuerProviderParams, TrustDomain,
    },
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_for_request_extensions_at, VerifiedCertificateArtifact,
    },
    private_ca_csr::{
        verify_csr_and_extract_extensions, CsrRequestedExtensions, VerifiedCertificateRequest,
    },
    private_ca_issuance::{
        submit_verified_certificate_issuance, CertificateIssuanceError, VerifiedCertificateIssuance,
    },
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
    private_ca_signer_ipc::sign_once_with_timeout,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::time::timeout;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

#[path = "support/private_ca_openssl_scope.rs"]
mod private_ca_openssl_scope;

use private_ca_openssl_scope::{OpenSslFixture, SpawnedSigner};

const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for OpenSSL scope acceptance");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect PostgreSQL 17 acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("private CA migration must be rerunnable");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn real_openssl_external_submission_rejects_cross_scope_context() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let fixture = OpenSslFixture::new();
    let (material, verified, requested_extensions) = prepare_openssl_material(&fixture)?;
    let scope = create_scope_objects(&pool, &verified).await?;
    let (signed, leaf_der) = sign_with_openssl(&fixture, &material, &scope.sign_request).await?;
    let artifact = verify_artifact(
        &material,
        &leaf_der,
        &signed,
        &verified,
        &requested_extensions,
    )?;
    let not_before = artifact.leaf_not_before();
    let not_after = artifact.leaf_not_after();
    let evidence = SubmissionEvidence {
        verified: &verified,
        requested_extensions: &requested_extensions,
        signed: &signed,
        artifact: &artifact,
        not_before,
        not_after,
    };
    let wrong_domain_request = CertificateSignRequest::new(
        &scope.wrong_domain.name,
        &scope.profile.id,
        &scope.order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    assert_scope_rejected(
        &pool,
        &scope.order,
        &wrong_domain_request,
        &scope.wrong_domain_policy,
        &evidence,
        "cross trust-domain external submission",
        None,
    )
    .await?;
    let wrong_profile_request = CertificateSignRequest::new(
        &scope.domain.name,
        &scope.wrong_profile.id,
        &scope.order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    assert_scope_rejected(
        &pool,
        &scope.order,
        &wrong_profile_request,
        &scope.wrong_profile_policy,
        &evidence,
        "cross-profile external submission",
        None,
    )
    .await?;
    assert_scope_rejected(
        &pool,
        &scope.profile_type_mismatch_order,
        &scope.profile_type_mismatch_request,
        &scope.profile_type_mismatch_policy,
        &evidence,
        "profile type policy mismatch",
        Some("profile_type"),
    )
    .await?;
    let issued = submit_valid(&pool, &scope, &evidence).await?;
    assert_eq!(issued.status, "issued");
    assert_eq!(issued.order_id, scope.order.id);
    assert_order_issued_once(&pool, &scope.order.id).await?;
    assert_external_issuance_audit_count(&pool, &scope.order.id, 1).await?;
    let replay = submit_valid(&pool, &scope, &evidence).await?;
    assert_eq!(replay.id, issued.id);
    assert_external_issuance_audit_count(&pool, &scope.order.id, 1).await?;
    Ok(())
}

struct ScopeObjects {
    domain: TrustDomain,
    wrong_domain: TrustDomain,
    profile: CertificateProfile,
    wrong_profile: CertificateProfile,
    order: CertificateOrder,
    sign_request: CertificateSignRequest,
    policy: CertificateRequestPolicy,
    wrong_domain_policy: CertificateRequestPolicy,
    wrong_profile_policy: CertificateRequestPolicy,
    profile_type_mismatch_order: CertificateOrder,
    profile_type_mismatch_request: CertificateSignRequest,
    profile_type_mismatch_policy: CertificateRequestPolicy,
}

struct OpenSslMaterial {
    csr_path: PathBuf,
    intermediate_certificate: PathBuf,
    intermediate_key: PathBuf,
    root_der_path: PathBuf,
    intermediate_der_path: PathBuf,
    output_der: PathBuf,
}

struct SubmissionEvidence<'a> {
    verified: &'a VerifiedCertificateRequest,
    requested_extensions: &'a CsrRequestedExtensions,
    signed: &'a CertificateSignResult,
    artifact: &'a VerifiedCertificateArtifact,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
}

fn prepare_openssl_material(
    fixture: &OpenSslFixture,
) -> anyhow::Result<(
    OpenSslMaterial,
    VerifiedCertificateRequest,
    CsrRequestedExtensions,
)> {
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("intermediate.key.pem");
    let csr_path = fixture.generate_leaf_csr_der();
    let csr_der = fs::read(&csr_path)?;
    let (verified, requested_extensions) = verify_csr_and_extract_extensions(&csr_der)?;
    let root_der_path = fixture.convert_to_der("root.crt.der", &root_certificate, false);
    let intermediate_der_path =
        fixture.convert_to_der("intermediate.crt.der", &intermediate_certificate, false);
    Ok((
        OpenSslMaterial {
            csr_path,
            intermediate_certificate,
            intermediate_key,
            root_der_path,
            intermediate_der_path,
            output_der: fixture.path("issued-leaf.der"),
        },
        verified,
        requested_extensions,
    ))
}

async fn create_scope_objects(
    pool: &PgPool,
    verified: &VerifiedCertificateRequest,
) -> anyhow::Result<ScopeObjects> {
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("openssl-scope-{suffix}.test"),
        },
    )
    .await?;
    let wrong_domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("openssl-wrong-scope-{suffix}.test"),
        },
    )
    .await?;
    let profile = create_active_profile(pool, &domain.id, "openssl-scope-leaf", "server").await?;
    let wrong_profile =
        create_active_profile(pool, &wrong_domain.id, "openssl-wrong-scope-leaf", "server").await?;
    let profile_type_mismatch =
        create_active_profile(pool, &domain.id, "openssl-profile-type-mismatch", "machine").await?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "openssl-scope-provider",
            provider_type: "external",
            endpoint: None,
        },
    )
    .await?;
    let order = create_order(
        pool,
        &domain.id,
        &profile.id,
        &provider.id,
        verified,
        &suffix,
        "scope",
    )
    .await?;
    let profile_type_mismatch_order = create_order(
        pool,
        &domain.id,
        &profile_type_mismatch.id,
        &provider.id,
        verified,
        &suffix,
        "profile-type",
    )
    .await?;
    let sign_request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    let profile_type_mismatch_request = CertificateSignRequest::new(
        &domain.name,
        &profile_type_mismatch.id,
        &profile_type_mismatch_order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    let profile_type_mismatch_policy = policy(&domain.name, &profile_type_mismatch.id);
    Ok(ScopeObjects {
        policy: policy(&domain.name, &profile.id),
        wrong_domain_policy: policy(&wrong_domain.name, &profile.id),
        wrong_profile_policy: policy(&domain.name, &wrong_profile.id),
        domain,
        wrong_domain,
        profile,
        wrong_profile,
        order,
        sign_request,
        profile_type_mismatch_order,
        profile_type_mismatch_request,
        profile_type_mismatch_policy,
    })
}

async fn create_active_profile(
    pool: &PgPool,
    trust_domain_id: &str,
    name: &str,
    profile_type: &str,
) -> anyhow::Result<CertificateProfile> {
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id,
            name,
            version: 1,
            profile_type,
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("profile must activate");
    Ok(profile)
}

async fn create_order(
    pool: &PgPool,
    trust_domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    verified: &VerifiedCertificateRequest,
    suffix: &str,
    label: &str,
) -> anyhow::Result<CertificateOrder> {
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: verified.subject(),
            idempotency_key: &format!("openssl-{label}-enrollment-{suffix}"),
        },
    )
    .await?;
    db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("openssl-{label}-order-{suffix}"),
        },
    )
    .await
}

fn policy(trust_domain: &str, profile_id: &str) -> CertificateRequestPolicy {
    CertificateRequestPolicy::for_profile(trust_domain, profile_id, ProfileType::Server, 604_800)
}

async fn sign_with_openssl(
    fixture: &OpenSslFixture,
    material: &OpenSslMaterial,
    request: &CertificateSignRequest,
) -> anyhow::Result<(CertificateSignResult, Vec<u8>)> {
    let mut signer = SpawnedSigner::start(
        &fixture.path("signer.sock"),
        &material.csr_path,
        &material.intermediate_certificate,
        &material.intermediate_key,
        request,
        &material.output_der,
    )
    .await?;
    let signed =
        sign_once_with_timeout(&signer.socket_path, request, Duration::from_secs(5)).await?;
    let process = signer
        .process
        .take()
        .expect("OpenSSL signer process must exist before waiting");
    let output = timeout(Duration::from_secs(5), process.wait_with_output())
        .await
        .expect("signer process must exit promptly")?;
    if !output.status.success() {
        anyhow::bail!(
            "OpenSSL signer failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok((signed, fs::read(&material.output_der)?))
}

fn verify_artifact(
    material: &OpenSslMaterial,
    leaf_der: &[u8],
    signed: &CertificateSignResult,
    verified: &VerifiedCertificateRequest,
    requested_extensions: &CsrRequestedExtensions,
) -> anyhow::Result<VerifiedCertificateArtifact> {
    let root_der = fs::read(&material.root_der_path)?;
    let intermediate_der = fs::read(&material.intermediate_der_path)?;
    let (remaining, leaf) = X509Certificate::from_der(leaf_der)?;
    anyhow::ensure!(remaining.is_empty(), "leaf DER must be complete");
    let chain = [root_der.as_slice(), intermediate_der.as_slice(), leaf_der];
    Ok(
        verify_certificate_delivery_artifact_for_request_extensions_at(
            &chain,
            signed.certificate_sha256(),
            verified,
            requested_extensions,
            leaf.validity.not_before,
        )?,
    )
}

async fn assert_scope_rejected(
    pool: &PgPool,
    order: &CertificateOrder,
    sign_request: &CertificateSignRequest,
    policy: &CertificateRequestPolicy,
    evidence: &SubmissionEvidence<'_>,
    description: &str,
    expected_reason: Option<&str>,
) -> anyhow::Result<()> {
    let error = submit_verified_certificate_issuance(
        pool,
        &VerifiedCertificateIssuance {
            sign_request,
            verified_request: evidence.verified,
            policy,
            requested_extensions: evidence.requested_extensions,
            expected_spiffe_uri: None,
            signed: evidence.signed,
            artifact: evidence.artifact,
            not_before: evidence.not_before,
            not_after: evidence.not_after,
        },
    )
    .await
    .expect_err(description);
    assert_database_scope_error(error, expected_reason);
    assert_order_pending(pool, &order.id).await?;
    assert_external_issuance_audit_count(pool, &order.id, 0).await
}

async fn submit_valid(
    pool: &PgPool,
    scope: &ScopeObjects,
    evidence: &SubmissionEvidence<'_>,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    Ok(submit_verified_certificate_issuance(
        pool,
        &VerifiedCertificateIssuance {
            sign_request: &scope.sign_request,
            verified_request: evidence.verified,
            policy: &scope.policy,
            requested_extensions: evidence.requested_extensions,
            expected_spiffe_uri: None,
            signed: evidence.signed,
            artifact: evidence.artifact,
            not_before: evidence.not_before,
            not_after: evidence.not_after,
        },
    )
    .await?)
}

fn assert_database_scope_error(error: CertificateIssuanceError, expected_reason: Option<&str>) {
    let CertificateIssuanceError::Database(error) = error else {
        panic!("expected database scope error, got {error:?}");
    };
    let message = error.to_string();
    assert!(message.contains("private_ca_issuance_order_binding_mismatch"));
    if let Some(expected_reason) = expected_reason {
        assert!(
            message.ends_with(expected_reason),
            "unexpected scope error: {message}"
        );
    }
}

async fn assert_order_pending(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "pending");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, 0);
    Ok(())
}

async fn assert_order_issued_once(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "issued");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, 1);
    Ok(())
}

async fn assert_external_issuance_audit_count(
    pool: &PgPool,
    order_id: &str,
    expected: i64,
) -> anyhow::Result<()> {
    let detail_pattern = format!("%order_id={order_id};%");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE event_type = 'private_ca.certificate.issued'
           AND detail LIKE $1",
    )
    .bind(detail_pattern)
    .fetch_one(pool)
    .await?;
    assert_eq!(count, expected);
    Ok(())
}
