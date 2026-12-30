//! Verify product revocation through the published CRL and OpenSSL validation.

use std::{fs, process::Command, sync::Arc};

use anyhow::{ensure, Context, Result};
use axum::Router;
use keylo::{
    db,
    models::{CreateTrustDomainParams, RegisterIssuerProviderParams, TrustDomain},
    routes::private_ca_crl_publication::private_ca_crl_publication_routes,
    state::AppState,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::{
    business::BusinessFixture, certificate_revocation as revocation, crl_leaf, dual_sign_in, http,
    support::key, CaFixture,
};

#[path = "keylo_console_revocation_crl_worker.rs"]
mod worker;

/// Only the public router uses HTTP over loopback; Console requests use its real router.
pub(super) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let ca = CaFixture::new()?;
    let (domain, a, b) = register(runtime, &ca).await?;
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
    let first = crl_leaf::issue_leaf(runtime, &ca, &domain, &a, "a", false)
        .await?
        .context("missing issuer A leaf")?;
    let second = crl_leaf::issue_leaf(runtime, &ca, &domain, &b, "b", false)
        .await?
        .context("missing issuer B leaf")?;
    ensure!(
        first.serial_number == second.serial_number,
        "expected overlapping serials"
    );

    let mut state = AppState::default();
    state.db = Some(Arc::new(runtime.clone()));
    let router: Router = private_ca_crl_publication_routes().with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let result = exercise(f, runtime, &ca, &domain, [&a, &b], &first.id, address).await;
    server.abort();
    result
}

async fn register(pool: &PgPool, ca: &CaFixture) -> Result<(TrustDomain, String, String)> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: "revocation-crl.keylo.test",
        },
    )
    .await?;
    let root = hex::encode(Sha256::digest(ca.bytes("root.der")?));
    let mut issuers = Vec::new();
    for name in ["a", "b"] {
        let pin = hex::encode(Sha256::digest(ca.bytes(&format!("{name}.der"))?));
        let issuer = db::register_issuer_provider_with_ca_pins(
            pool,
            RegisterIssuerProviderParams {
                trust_domain_id: &domain.id,
                name,
                provider_type: "external",
                endpoint: None,
            },
            Some(&root),
            Some(&pin),
        )
        .await?;
        issuers.push(issuer.id);
    }
    Ok((domain, issuers.remove(0), issuers.remove(0)))
}

async fn exercise(
    f: &BusinessFixture,
    pool: &PgPool,
    ca: &CaFixture,
    domain: &TrustDomain,
    [a, b]: [&str; 2],
    certificate: &str,
    address: std::net::SocketAddr,
) -> Result<()> {
    let url = |issuer: &str| {
        format!(
            "http://{address}/v1/private-ca/trust-domains/{}/issuers/{issuer}/crl",
            domain.id
        )
    };
    let client = reqwest::Client::builder().no_proxy().build()?;
    worker::publish(pool, ca, &domain.id, &[(a, "a"), (b, "b")]).await?;
    let initial_a = fetch(&client, &url(a), ca, "published-a").await?;
    let initial_b = fetch(&client, &url(b), ca, "published-b").await?;
    verify(ca, "a.pem", "published-a.pem", "leaf.pem", false)?;
    verify(ca, "b.pem", "published-b.pem", "leaf-b.pem", false)?;

    db::assign_permission_to_role(
        &f.org.admin,
        super::business::PLATFORM_ADMIN,
        "keylo-console-platform-certificates-write",
    )
    .await?;
    let (browser, user, seed) = dual_sign_in::sign_in(f).await?;
    let version = revocation::version(f, certificate).await?;
    let operation = key();
    let proof = revocation::proof(
        f,
        (&browser, &user, &seed),
        certificate,
        &version,
        &operation,
    )
    .await?;
    let reply = revocation::revoke(
        f,
        &browser,
        certificate,
        revocation::REASON,
        &version,
        &operation,
        Some(&proof),
    )
    .await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body["status"] == "revoked",
        "product did not revoke leaf"
    );
    revocation::dual_audit(f, certificate, &operation, &user).await?;

    ensure!(
        client.get(url(a)).send().await?.status() == 503,
        "stale A CRL served"
    );
    let current_b = fetch(&client, &url(b), ca, "published-b").await?;
    ensure!(current_b == initial_b, "B CRL changed after A revocation");
    ca.openssl(&["ca", "-config", "a.cnf", "-revoke", "leaf.pem", "-batch"])?;
    worker::publish(pool, ca, &domain.id, &[(a, "a")]).await?;
    let updated_a = fetch(&client, &url(a), ca, "published-a").await?;
    ensure!(updated_a != initial_a, "A CRL did not change");
    ensure!(
        fetch(&client, &url(b), ca, "published-b").await? == initial_b,
        "B CRL changed"
    );
    verify(ca, "a.pem", "published-a.pem", "leaf.pem", true)?;
    verify(ca, "b.pem", "published-b.pem", "leaf-b.pem", false)
}

/// Save the bytes received from the public endpoint and convert them for OpenSSL.
async fn fetch(client: &reqwest::Client, url: &str, ca: &CaFixture, name: &str) -> Result<Vec<u8>> {
    let response = client.get(url).send().await?;
    ensure!(response.status() == 200, "public CRL unavailable");
    ensure!(
        response.headers()["content-type"] == "application/pkix-crl",
        "incorrect CRL media type"
    );
    ensure!(
        response.headers()["cache-control"] == "no-store",
        "incorrect CRL cache control"
    );
    let bytes = response.bytes().await?.to_vec();
    let der = format!("{name}.der");
    let pem = format!("{name}.pem");
    fs::write(ca.0.join(&der), &bytes)?;
    ca.openssl(&["crl", "-inform", "DER", "-in", &der, "-out", &pem])?;
    Ok(bytes)
}

/// Use the downloaded CRL for ordinary certificate path and revocation checks.
fn verify(ca: &CaFixture, issuer: &str, crl: &str, leaf: &str, revoked: bool) -> Result<()> {
    let output = Command::new("openssl")
        .current_dir(&ca.0)
        .args([
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "server.keylo.test",
            "-CAfile",
            "root.pem",
            "-untrusted",
            issuer,
            "-CRLfile",
            crl,
            "-crl_check",
            leaf,
        ])
        .output()?;
    if revoked {
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success() && diagnostic.contains("error 23 at 0 depth lookup"),
            "expected certificate revoked"
        );
    } else {
        ensure!(
            output.status.success(),
            "valid leaf failed OpenSSL verification"
        );
    }
    Ok(())
}
