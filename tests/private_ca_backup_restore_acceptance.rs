//! Private CA state in a same-cluster PostgreSQL template snapshot.
//!
//! This exercises the repository's local restore rehearsal. Changes committed
//! after the snapshot are outside the recovery boundary.
#![cfg(unix)]

use anyhow::{Context, Result};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams, RevokeCertificateParams,
    },
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_issuance::{submit_verified_certificate_issuance, VerifiedCertificateIssuance},
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use x509_parser::prelude::ASN1Time;

#[path = "support/private_ca_crl_publication_ca.rs"]
mod ca_fixture;
#[path = "support/test_database.rs"]
mod database;
use ca_fixture::CaFixture;

const PREFIX: &str = "keylo_ca_restore";

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17 and OpenSSL"]
async fn private_ca_snapshot_preserves_bindings_and_allows_safe_writes() -> Result<()> {
    let ca = CaFixture::new()?;
    let (maintenance_url, source_name, source_url, source) =
        database::fresh_database(PREFIX).await?;
    let restored_name = format!("{PREFIX}_{}", Uuid::new_v4().simple());
    let result = rehearse(
        &ca,
        &source,
        &maintenance_url,
        &source_name,
        &source_url,
        &restored_name,
    )
    .await;
    source.close().await;
    let restored_cleanup = database::drop_database(&maintenance_url, PREFIX, &restored_name).await;
    let source_cleanup = database::drop_database(&maintenance_url, PREFIX, &source_name).await;
    result?;
    restored_cleanup?;
    source_cleanup?;
    Ok(())
}

async fn rehearse(
    ca: &CaFixture,
    source: &PgPool,
    maintenance_url: &str,
    source_name: &str,
    source_url: &str,
    restored_name: &str,
) -> Result<()> {
    db::run_migrations(source).await?;
    let domain = db::create_trust_domain(
        source,
        CreateTrustDomainParams {
            organization_id: None,
            name: "keylo.test",
        },
    )
    .await?;
    let root_hash = hex::encode(Sha256::digest(ca.bytes("root.der")?));
    let mut providers = Vec::new();
    for name in ["a", "b"] {
        let issuer_hash = hex::encode(Sha256::digest(ca.bytes(&format!("{name}.der"))?));
        let provider = db::register_issuer_provider_with_ca_pins(
            source,
            RegisterIssuerProviderParams {
                trust_domain_id: &domain.id,
                name,
                provider_type: "external",
                endpoint: None,
            },
            Some(&root_hash),
            Some(&issuer_hash),
        )
        .await?;
        providers.push(provider);
    }
    let a = &providers[0];
    let b = &providers[1];
    let revoked = issue(
        source,
        ca,
        &domain,
        IssueSpec {
            provider: &a.id,
            issuer: "a",
            leaf: "leaf.der",
            case: "before-a",
        },
    )
    .await?;
    let revocation = db::revoke_certificate(
        source,
        RevokeCertificateParams {
            certificate_id: &revoked.id,
            reason: "keyCompromise",
        },
    )
    .await?
    .context("revocation must exist")?;
    ca.openssl(&["ca", "-config", "a.cnf", "-revoke", "leaf.pem", "-batch"])
        .context("revoke the source leaf in the test CA")?;
    let crl = ca.crl("a")?;
    assert!(!crl.is_empty());
    ca.openssl(&[
        "crl", "-inform", "DER", "-in", "crl.der", "-noout", "-verify", "-CAfile", "a.pem",
    ])?;
    sign_b(ca, "leaf-b")?;
    let active = issue(
        source,
        ca,
        &domain,
        IssueSpec {
            provider: &b.id,
            issuer: "b",
            leaf: "leaf-b.der",
            case: "before-b",
        },
    )
    .await?;
    sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
        .bind(&a.id)
        .execute(source)
        .await?;
    let disabled = db::get_issuer_provider(source, &a.id)
        .await?
        .context("issuer A")?;
    let revoked = db::get_issued_certificate(source, &revoked.id)
        .await?
        .context("revoked certificate")?;
    let snapshot = db::list_certificate_revocation_list_snapshot(source, &domain.id).await?;
    assert_eq!(snapshot.entries.len(), 1);

    // PostgreSQL requires no connections to the template database while copying.
    source.close().await;
    let maintenance = db::init_db_pool(maintenance_url).await?;
    let copy = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{restored_name}\" TEMPLATE \"{source_name}\""
    )))
    .execute(&maintenance)
    .await;
    maintenance.close().await;
    copy?;
    let mut url = url::Url::parse(source_url)?;
    url.set_path(&format!("/{restored_name}"));
    let restored = db::init_db_pool(url.as_str()).await?;
    let expected = SavedState {
        domain,
        disabled,
        replacement: b.clone(),
        revoked,
        active,
        revocation,
        snapshot,
    };
    let result = verify_and_write(&restored, ca, &expected).await;
    restored.close().await;
    result
}

struct SavedState {
    domain: keylo::models::TrustDomain,
    disabled: keylo::models::IssuerProvider,
    replacement: keylo::models::IssuerProvider,
    revoked: keylo::models::IssuedCertificate,
    active: keylo::models::IssuedCertificate,
    revocation: keylo::models::CertificateRevocation,
    snapshot: keylo::models::CertificateRevocationListSnapshot,
}

async fn verify_and_write(pool: &PgPool, ca: &CaFixture, expected: &SavedState) -> Result<()> {
    assert!(db::migration_status(pool).await?.current);
    assert_eq!(
        db::get_trust_domain(pool, &expected.domain.id)
            .await?
            .as_ref(),
        Some(&expected.domain)
    );
    for provider in [&expected.disabled, &expected.replacement] {
        assert_eq!(
            db::get_issuer_provider(pool, &provider.id).await?.as_ref(),
            Some(provider)
        );
    }
    for certificate in [&expected.revoked, &expected.active] {
        assert_eq!(
            db::get_issued_certificate(pool, &certificate.id)
                .await?
                .as_ref(),
            Some(certificate)
        );
    }
    assert_eq!(
        db::list_certificate_revocation_list_snapshot(pool, &expected.domain.id).await?,
        expected.snapshot
    );
    let original_revocation = db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &expected.revoked.id,
            reason: "keyCompromise",
        },
    )
    .await?
    .context("restored revocation")?;
    assert_eq!(original_revocation, expected.revocation);
    verify_issuer_bindings(pool, expected).await?;

    // A disabled issuer remains disabled after restore, including at enrollment.
    let rejected = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &expected.domain.id,
            profile_id: &expected.revoked.profile_id,
            issuer_provider_id: Some(&expected.disabled.id),
            subject: &expected.revoked.subject,
            idempotency_key: "restored-disabled-issuer",
        },
    )
    .await;
    assert!(
        rejected.is_err(),
        "disabled issuer must not accept new enrollment"
    );

    // The replacement issuer remains usable and revocation writes remain durable.
    sign_b(ca, "leaf-b-next")?;
    let new = issue(
        pool,
        ca,
        &expected.domain,
        IssueSpec {
            provider: &expected.replacement.id,
            issuer: "b",
            leaf: "leaf-b-next.der",
            case: "after-b",
        },
    )
    .await?;
    assert_eq!(new.status, "issued");
    let revoked = db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &new.id,
            reason: "superseded",
        },
    )
    .await?
    .context("new revocation")?;
    let updated = db::list_certificate_revocation_list_snapshot(pool, &expected.domain.id).await?;
    assert_eq!(updated.entries.len(), 2);
    assert!(updated
        .entries
        .iter()
        .any(|entry| entry.id == revoked.id && entry.certificate_id == new.id));
    assert_eq!(
        db::get_issued_certificate(pool, &new.id)
            .await?
            .context("new certificate")?
            .status,
        "revoked"
    );
    Ok(())
}

async fn verify_issuer_bindings(pool: &PgPool, expected: &SavedState) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    for (certificate, provider) in [
        (&expected.revoked, &expected.disabled),
        (&expected.active, &expected.replacement),
    ] {
        let (order_provider, issuing_ca): (String, Option<String>) = sqlx::query_as(
            "SELECT orders.issuer_provider_id, certificates.issuing_ca_sha256
             FROM issued_certificates certificates
             JOIN certificate_orders orders ON orders.id = certificates.order_id
             WHERE certificates.id = $1 AND orders.status = 'issued'",
        )
        .bind(&certificate.id)
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(order_provider, provider.id);
        assert_eq!(issuing_ca, provider.issuing_ca_sha256);
    }
    tx.commit().await?;
    Ok(())
}

struct IssueSpec<'a> {
    provider: &'a str,
    issuer: &'a str,
    leaf: &'a str,
    case: &'a str,
}

async fn issue(
    pool: &PgPool,
    ca: &CaFixture,
    domain: &keylo::models::TrustDomain,
    spec: IssueSpec<'_>,
) -> Result<keylo::models::IssuedCertificate> {
    let (verified, extensions) = verify_csr_and_extract_extensions(&ca.bytes("leaf.csr.der")?)?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: spec.case,
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id).await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(spec.provider),
            subject: verified.subject(),
            idempotency_key: &format!("enroll-{}", spec.case),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-{}", spec.case),
        },
    )
    .await?;
    let root = ca.bytes("root.der")?;
    let issuer = ca.bytes(&format!("{}.der", spec.issuer))?;
    let leaf = ca.bytes(spec.leaf)?;
    let digest = hex::encode(Sha256::digest(&leaf));
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &[&root, &issuer, &leaf],
        &digest,
        &verified,
        &extensions,
        ASN1Time::now(),
    )?;
    let signed = CertificateSignResult::new(artifact.leaf_serial_number(), &digest)?;
    let request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    let policy = CertificateRequestPolicy::for_profile(
        &domain.name,
        &profile.id,
        ProfileType::Server,
        604_800,
    );
    let issuance = VerifiedCertificateIssuance {
        sign_request: &request,
        verified_request: &verified,
        policy: &policy,
        requested_extensions: &extensions,
        expected_spiffe_uri: None,
        signed: &signed,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
    };
    Ok(submit_verified_certificate_issuance(pool, &issuance).await?)
}

fn sign_b(ca: &CaFixture, name: &str) -> Result<()> {
    // The test issues two certificates for the same subject after recovery.
    std::fs::write(ca.0.join("b-index.attr"), "unique_subject = no\n")?;
    let pem = format!("{name}.pem");
    let der = format!("{name}.der");
    ca.openssl(&[
        "ca", "-config", "b.cnf", "-batch", "-in", "leaf.csr", "-out", &pem,
    ])
    .context("sign the replacement leaf")?;
    ca.openssl(&["x509", "-in", &pem, "-outform", "DER", "-out", &der])
}
