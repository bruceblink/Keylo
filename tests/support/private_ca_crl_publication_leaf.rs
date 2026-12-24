use super::CaFixture;
use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
    },
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_issuance::{submit_verified_certificate_issuance, VerifiedCertificateIssuance},
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::ASN1Time;

pub(super) async fn issue_leaf(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    domain: &keylo::models::TrustDomain,
    provider: &str,
    issuer_name: &str,
    expect_rejection: bool,
) -> Result<Option<keylo::models::IssuedCertificate>> {
    let csr = ca.bytes("leaf.csr.der")?;
    let (verified, extensions) = verify_csr_and_extract_extensions(&csr)?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: &format!("profile-{provider}-{issuer_name}"),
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
            issuer_provider_id: Some(provider),
            subject: verified.subject(),
            idempotency_key: &format!("enroll-{provider}-{issuer_name}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-{provider}-{issuer_name}"),
        },
    )
    .await?;
    let root = ca.bytes("root.der")?;
    let issuer = ca.bytes(&format!("{issuer_name}.der"))?;
    let leaf = ca.bytes(if issuer_name == "a" {
        "leaf.der"
    } else {
        "leaf-b.der"
    })?;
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
    let result = submit_verified_certificate_issuance(pool, &issuance).await;
    if expect_rejection {
        let error = result.err().context("wrong issuing CA must be rejected")?;
        ensure!(error
            .to_string()
            .contains("private_ca_issuance_issuing_ca_mismatch"));
        return Ok(None);
    }
    Ok(Some(result?))
}
