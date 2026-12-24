//! Local issuer compromise exercise using a real OpenSSL chain and PostgreSQL.
//!
//! Disabling an issuer stops new Keylo issuance records. It cannot remove a
//! trusted CA from a TLS verifier. The operator must replace the trust anchors.
#![cfg(unix)]

use anyhow::{ensure, Context, Result};
use axum::serve::Listener;
use keylo::{
    db,
    machine_mtls_listener::MachineMtlsListener,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams,
    },
    mtls::{MtlsConfig, MtlsSettings},
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_issuance::{submit_verified_certificate_issuance, VerifiedCertificateIssuance},
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{fs, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use x509_parser::prelude::ASN1Time;

#[path = "support/private_ca_crl_publication_ca.rs"]
mod ca_fixture;
#[path = "support/test_database.rs"]
mod support;
use ca_fixture::CaFixture;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated PostgreSQL 17 and OpenSSL"]
async fn disabled_issuer_and_explicit_trust_rotation() -> Result<()> {
    let ca = CaFixture::new()?;
    let prefix = "keylo_issuer_compromise";
    let (maintenance, database, _, pool) = support::fresh_database(prefix).await?;
    let result = exercise(&pool, &ca).await;
    pool.close().await;
    support::drop_database(&maintenance, prefix, &database).await?;
    result
}

async fn exercise(pool: &sqlx::PgPool, ca: &CaFixture) -> Result<()> {
    db::run_migrations(pool).await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: "keylo.test",
        },
    )
    .await?;
    let root = ca.bytes("root.der")?;
    let root_hash = hex::encode(Sha256::digest(&root));
    let mut providers = Vec::new();
    for name in ["a", "b"] {
        let issuer = ca.bytes(&format!("{name}.der"))?;
        let provider = db::register_issuer_provider_with_ca_pins(
            pool,
            RegisterIssuerProviderParams {
                trust_domain_id: &domain.id,
                name,
                provider_type: "external",
                endpoint: None,
            },
            Some(&root_hash),
            Some(&hex::encode(Sha256::digest(&issuer))),
        )
        .await?;
        providers.push(provider.id);
    }
    create_client_material(ca)?;
    let initial = issue(pool, ca, &domain, &providers[0], "a", "initial", false).await?;
    ensure!(initial.status == "issued");
    let rejected = issue(pool, ca, &domain, &providers[0], "a", "pending", true)
        .await
        .expect_err("disabled issuer must not complete a pending order");
    ensure!(
        rejected
            .to_string()
            .contains("private_ca_issuance_order_binding_mismatch:issuer_provider"),
        "unexpected rejection: {rejected}"
    );
    let new_order = issue(
        pool,
        ca,
        &domain,
        &providers[0],
        "a",
        "after-disable",
        false,
    )
    .await
    .expect_err("disabled issuer must not accept a new enrollment");
    ensure!(
        new_order
            .to_string()
            .contains("certificate enrollment issuer provider is invalid"),
        "unexpected enrollment rejection: {new_order}"
    );
    let recovered = issue(pool, ca, &domain, &providers[1], "b", "replacement", false).await?;
    ensure!(recovered.status == "issued");
    // The issuer can still produce a valid CRL. It covers its leaf certificates,
    // and does not remove the issuer itself from a verifier's trust anchors.
    let crl = ca.crl("a")?;
    ensure!(!crl.is_empty());
    ca.openssl(&[
        "crl", "-inform", "DER", "-in", "crl.der", "-noout", "-verify", "-CAfile", "a.pem",
    ])?;
    exercise_tls(ca).await
}

async fn issue(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    domain: &keylo::models::TrustDomain,
    provider: &str,
    issuer: &str,
    case: &str,
    disable_before_submit: bool,
) -> Result<keylo::models::IssuedCertificate> {
    let (verified, extensions) = verify_csr_and_extract_extensions(&ca.bytes("leaf.csr.der")?)?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: case,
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
            idempotency_key: &format!("enroll-{case}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-{case}"),
        },
    )
    .await?;
    let root = ca.bytes("root.der")?;
    let issuer_der = ca.bytes(&format!("{issuer}.der"))?;
    let leaf = ca.bytes(if issuer == "a" {
        "leaf.der"
    } else {
        "leaf-b.der"
    })?;
    let digest = hex::encode(Sha256::digest(&leaf));
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &[&root, &issuer_der, &leaf],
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
    if disable_before_submit {
        sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
            .bind(provider)
            .execute(pool)
            .await?;
    }
    let result = submit_verified_certificate_issuance(pool, &issuance).await;
    if disable_before_submit {
        let stored = db::get_certificate_order(pool, &order.id)
            .await?
            .context("pending order must remain available")?;
        ensure!(
            stored.status == "pending",
            "disabled issuer advanced the order"
        );
    }
    result.map_err(Into::into)
}

fn create_client_material(ca: &CaFixture) -> Result<()> {
    ca.openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        "/CN=workload",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "keyUsage=critical,digitalSignature",
        "-addext",
        "extendedKeyUsage=clientAuth",
        "-addext",
        "subjectAltName=URI:spiffe://keylo.test/workload/compromise",
        "-keyout",
        "workload.key",
        "-out",
        "workload.csr",
    ])?;
    for issuer in ["a", "b"] {
        let cert = format!("client-{issuer}.pem");
        ca.openssl(&[
            "x509",
            "-req",
            "-in",
            "workload.csr",
            "-CA",
            &format!("{issuer}.pem"),
            "-CAkey",
            &format!("{issuer}.key"),
            "-set_serial",
            "12345",
            "-days",
            "2",
            "-copy_extensions",
            "copy",
            "-out",
            &cert,
        ])?;
        let chain = [ca.bytes(&cert)?, ca.bytes(&format!("{issuer}.pem"))?].concat();
        fs::write(ca.0.join(format!("chain-{issuer}.pem")), chain)?;
    }
    ca.openssl(&[
        "ca",
        "-config",
        "b.cnf",
        "-batch",
        "-in",
        "leaf.csr",
        "-out",
        "leaf-b.pem",
    ])?;
    ca.openssl(&[
        "x509",
        "-in",
        "leaf-b.pem",
        "-outform",
        "DER",
        "-out",
        "leaf-b.der",
    ])?;
    Ok(())
}

async fn exercise_tls(ca: &CaFixture) -> Result<()> {
    let server_chain = [ca.bytes("leaf.pem")?, ca.bytes("a.pem")?].concat();
    fs::write(ca.0.join("server-chain.pem"), server_chain)?;
    let server = MtlsConfig::from_settings(MtlsSettings::enabled(
        ca.0.join("server-chain.pem"),
        ca.0.join("leaf.key"),
        ca.0.join("root.pem"),
        "127.0.0.1:0".parse()?,
    ))?
    .server_config()
    .context("server TLS enabled")?;
    let mut listener = MachineMtlsListener::bind("127.0.0.1:0".parse()?, server).await?;
    let address = listener.local_addr()?;
    let handle = listener.config_handle();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await;
            tokio::spawn(async move {
                let mut byte = [0];
                if stream.read_exact(&mut byte).await.is_ok() {
                    let _ = stream.write_all(b"y").await;
                }
            });
        }
    });
    let result = async {
        ensure!(probe(ca, address, "a").await?);
        ensure!(probe(ca, address, "b").await?);
        // A database status change does not change the TLS trust store.
        ensure!(probe(ca, address, "a").await?);
        let replacement = MtlsConfig::from_settings(MtlsSettings::enabled(
            ca.0.join("server-chain.pem"),
            ca.0.join("leaf.key"),
            ca.0.join("b.pem"),
            "127.0.0.1:0".parse()?,
        ))?
        .server_config()
        .context("replacement TLS enabled")?;
        handle.replace_server_config(replacement)?;
        ensure!(
            !probe(ca, address, "a").await?,
            "removed issuer must be rejected"
        );
        ensure!(
            probe(ca, address, "b").await?,
            "replacement issuer must be accepted"
        );
        Ok(())
    }
    .await;
    task.abort();
    result
}

async fn probe(ca: &CaFixture, address: SocketAddr, issuer: &str) -> Result<bool> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca.bytes("root.pem")?) {
        roots.add(cert?)?;
    }
    let chain = CertificateDer::pem_slice_iter(&ca.bytes(&format!("chain-{issuer}.pem"))?)
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(&ca.bytes("workload.key")?)?;
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                chain.into_iter().map(CertificateDer::into_owned).collect(),
                key,
            )?;
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(address)).await??;
    let attempt = async {
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("server.keylo.test")?, stream)
            .await?;
        stream.write_all(b"x").await?;
        let mut response = [0];
        stream.read_exact(&mut response).await?;
        Ok::<bool, anyhow::Error>(response == *b"y")
    };
    let response = timeout(Duration::from_secs(5), attempt)
        .await
        .context("TLS probe timed out")?;
    Ok(matches!(response, Ok(true)))
}
