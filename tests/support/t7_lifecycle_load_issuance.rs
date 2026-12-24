//! Real test-CA signing and Keylo persistence for the bounded load test.

use std::{fs, sync::Arc, time::Instant};

use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams, RevokeCertificateParams,
    },
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_publication::prepare_issuer_crl_snapshot,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_issuance::{submit_verified_certificate_issuance, VerifiedCertificateIssuance},
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use x509_parser::prelude::ASN1Time;

use super::ca::CaFixture;

pub struct Issuer {
    ca: Arc<CaFixture>,
    domain: keylo::models::TrustDomain,
    provider: String,
    profile: String,
}

pub struct Timing {
    pub sign_ms: f64,
    pub issue_ms: f64,
    pub ca_revoke_ms: f64,
    pub revoke_ms: f64,
}

impl Issuer {
    pub async fn new(pool: &PgPool, ca: Arc<CaFixture>) -> Result<Self> {
        let domain = db::create_trust_domain(
            pool,
            CreateTrustDomainParams {
                organization_id: None,
                name: "keylo.test",
            },
        )
        .await?;
        let root = hex::encode(Sha256::digest(ca.bytes("root.der")?));
        let issuer = hex::encode(Sha256::digest(ca.bytes("a.der")?));
        let provider = db::register_issuer_provider_with_ca_pins(
            pool,
            RegisterIssuerProviderParams {
                trust_domain_id: &domain.id,
                name: "load-test-ca",
                provider_type: "external",
                endpoint: None,
            },
            Some(&root),
            Some(&issuer),
        )
        .await?
        .id;
        let profile = db::create_certificate_profile(
            pool,
            CreateCertificateProfileParams {
                trust_domain_id: &domain.id,
                name: "load-test-server",
                version: 1,
                profile_type: "server",
            },
        )
        .await?
        .id;
        db::activate_certificate_profile(pool, &profile).await?;
        let config = fs::read_to_string(ca.0.join("a.cnf"))?;
        fs::write(
            ca.0.join("a.cnf"),
            config.replace("policy=policy", "unique_subject=no\npolicy=policy"),
        )?;
        // The initial fixture already created the index attribute file.
        fs::write(ca.0.join("a-index.attr"), "unique_subject = no\n")?;
        Ok(Self {
            ca,
            domain,
            provider,
            profile,
        })
    }

    /// One worker owns the CA database, so OpenSSL serial/index updates are serialized.
    pub async fn issue_and_revoke(&self, pool: &PgPool) -> Result<Timing> {
        let suffix = Uuid::new_v4().simple().to_string();
        let ca = self.ca.clone();
        let name = format!("load-{suffix}");
        let signing_name = name.clone();
        let (leaf, sign_ms) = tokio::task::spawn_blocking(move || -> Result<_> {
            let sign = Instant::now();
            let pem = format!("{signing_name}.pem");
            let der = format!("{signing_name}.der");
            ca.openssl(&[
                "ca", "-config", "a.cnf", "-batch", "-in", "leaf.csr", "-out", &pem,
            ])
            .context("test CA signing failed")?;
            ca.openssl(&["x509", "-in", &pem, "-outform", "DER", "-out", &der])
                .context("test CA DER export failed")?;
            let elapsed = sign.elapsed().as_secs_f64() * 1000.0;
            Ok((ca.bytes(&der)?, elapsed))
        })
        .await
        .context("test CA worker failed")??;
        let issue = Instant::now();
        let cert = self.persist(pool, &suffix, &leaf).await?;
        let issue_ms = issue.elapsed().as_secs_f64() * 1000.0;
        let ca = self.ca.clone();
        let ca_revoke_ms = tokio::task::spawn_blocking(move || -> Result<f64> {
            let started = Instant::now();
            ca.openssl(&[
                "ca",
                "-config",
                "a.cnf",
                "-revoke",
                &format!("{name}.pem"),
                "-batch",
            ])
            .context("test CA revocation failed")?;
            Ok(started.elapsed().as_secs_f64() * 1000.0)
        })
        .await
        .context("test CA revocation worker failed")??;
        let revoke = Instant::now();
        let record = db::revoke_certificate(
            pool,
            RevokeCertificateParams {
                certificate_id: &cert,
                reason: "keyCompromise",
            },
        )
        .await?;
        ensure!(record.is_some(), "test certificate was not revoked");
        Ok(Timing {
            sign_ms,
            issue_ms,
            ca_revoke_ms,
            revoke_ms: revoke.elapsed().as_secs_f64() * 1000.0,
        })
    }

    async fn persist(&self, pool: &PgPool, suffix: &str, leaf: &[u8]) -> Result<String> {
        let (verified, extensions) =
            verify_csr_and_extract_extensions(&self.ca.bytes("leaf.csr.der")?)?;
        let enrollment = db::create_enrollment(
            pool,
            CreateEnrollmentParams {
                trust_domain_id: &self.domain.id,
                profile_id: &self.profile,
                issuer_provider_id: Some(&self.provider),
                subject: verified.subject(),
                idempotency_key: &format!("load-enroll-{suffix}"),
            },
        )
        .await?;
        let order = db::create_certificate_order(
            pool,
            CreateCertificateOrderParams {
                enrollment_id: &enrollment.id,
                request_digest: verified.request_sha256(),
                idempotency_key: &format!("load-order-{suffix}"),
            },
        )
        .await?;
        let root = self.ca.bytes("root.der")?;
        let issuer = self.ca.bytes("a.der")?;
        let digest = hex::encode(Sha256::digest(leaf));
        let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
            &[&root, &issuer, leaf],
            &digest,
            &verified,
            &extensions,
            ASN1Time::now(),
        )?;
        let signed = CertificateSignResult::new(artifact.leaf_serial_number(), &digest)?;
        let request = CertificateSignRequest::new(
            &self.domain.name,
            &self.profile,
            &order.id,
            verified.subject(),
            verified.public_key_sha256(),
        )?;
        let policy = CertificateRequestPolicy::for_profile(
            &self.domain.name,
            &self.profile,
            ProfileType::Server,
            604_800,
        );
        let cert = submit_verified_certificate_issuance(
            pool,
            &VerifiedCertificateIssuance {
                sign_request: &request,
                verified_request: &verified,
                policy: &policy,
                requested_extensions: &extensions,
                expected_spiffe_uri: None,
                signed: &signed,
                artifact: &artifact,
                not_before: artifact.leaf_not_before(),
                not_after: artifact.leaf_not_after(),
            },
        )
        .await?;
        ensure!(cert.status == "issued", "test certificate was not issued");
        Ok(cert.id)
    }

    pub async fn verify_crl(&self, pool: &PgPool) -> Result<()> {
        let snapshot = prepare_issuer_crl_snapshot(pool, &self.domain.id, &self.provider).await?;
        ensure!(
            !snapshot.entries.is_empty(),
            "test CA has no revoked certificates"
        );
        let crl = self.ca.crl("a")?;
        let verified =
            verify_private_ca_crl_artifact_with_issuer(&crl, &self.ca.bytes("a.der")?, &snapshot)?;
        ensure!(
            verified.snapshot_entry_count() == snapshot.entries.len(),
            "test CA CRL count mismatch"
        );
        println!(
            "T7_LIFECYCLE_CRL {{\"verified_entries\":{}}}",
            snapshot.entries.len()
        );
        Ok(())
    }
}
