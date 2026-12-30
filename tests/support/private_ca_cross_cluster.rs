//! Verify published CRLs and revocations across logical and point-in-time restores.

use std::{fs, mem::ManuallyDrop, path::PathBuf, process::Command};

use anyhow::{ensure, Context, Result};
use chrono::Utc;
use keylo::{
    db,
    models::{CreateTrustDomainParams, RegisterIssuerProviderParams, RevokeCertificateParams},
    private_ca_crl_publication::{prepare_issuer_crl_snapshot, read_private_ca_crl},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::{application::Application, crl_ca::CaFixture, crl_leaf};

#[path = "keylo_console_revocation_crl_worker.rs"]
mod worker;

#[derive(Serialize, Deserialize)]
struct Evidence {
    domain: String,
    issuers: [String; 2],
    certificates: [String; 2],
    original_revocation: String,
    crl_sha256: [String; 2],
}

fn runtime_path(name: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("T7_BACKUP_RUNTIME_DIR").context("runtime directory required")?,
    )
    .join(name))
}

fn evidence() -> Result<Evidence> {
    Ok(serde_json::from_slice(&fs::read(runtime_path(
        "private-ca.json",
    )?)?)?)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// The script owns the private directory across all three test processes.
fn persisted_ca() -> Result<ManuallyDrop<CaFixture>> {
    Ok(ManuallyDrop::new(CaFixture(runtime_path("ca")?)))
}

async fn revoke(pool: &PgPool, certificate: &str) -> Result<String> {
    Ok(db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: certificate,
            reason: "keyCompromise",
        },
    )
    .await?
    .context("missing revocation")?
    .id)
}

async fn published(pool: &PgPool, domain: &str, issuer: &str) -> Result<Vec<u8>> {
    read_private_ca_crl(pool, domain, issuer, Utc::now().timestamp())
        .await?
        .context("missing published CRL")
}

pub(super) async fn seed(pool: &PgPool) -> Result<()> {
    let temporary = CaFixture::new()?;
    fs::rename(&temporary.0, runtime_path("ca")?)?;
    drop(temporary);
    let ca = persisted_ca()?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: "restore-ca.keylo.test",
        },
    )
    .await?;
    let root = digest(&ca.bytes("root.der")?);
    let mut issuers = Vec::new();
    for name in ["a", "b"] {
        let pin = digest(&ca.bytes(&format!("{name}.der"))?);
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
    let issuers: [String; 2] = issuers
        .try_into()
        .map_err(|_| anyhow::anyhow!("issuer count"))?;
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
    let first = crl_leaf::issue_leaf(pool, &ca, &domain, &issuers[0], "a", false)
        .await?
        .context("missing first certificate")?;
    let second = crl_leaf::issue_leaf(pool, &ca, &domain, &issuers[1], "b", false)
        .await?
        .context("missing second certificate")?;
    ensure!(
        first.serial_number == second.serial_number,
        "expected overlapping serials"
    );
    let revocation = revoke(pool, &first.id).await?;
    ca.openssl(&["ca", "-config", "a.cnf", "-revoke", "leaf.pem", "-batch"])?;
    worker::publish(
        pool,
        &ca,
        &domain.id,
        &[(&issuers[0], "a"), (&issuers[1], "b")],
    )
    .await?;
    let a = published(pool, &domain.id, &issuers[0]).await?;
    let b = published(pool, &domain.id, &issuers[1]).await?;
    let evidence = Evidence {
        domain: domain.id,
        issuers,
        certificates: [first.id, second.id],
        original_revocation: revocation,
        crl_sha256: [digest(&a), digest(&b)],
    };
    verify_records(pool, &evidence, None).await?;
    fs::write(
        runtime_path("private-ca.json")?,
        serde_json::to_vec(&evidence)?,
    )?;
    Ok(())
}

pub(super) async fn after_snapshot(pool: &PgPool) -> Result<()> {
    let evidence = evidence()?;
    let id = revoke(pool, &evidence.certificates[1]).await?;
    let snapshot =
        prepare_issuer_crl_snapshot(pool, &evidence.domain, &evidence.issuers[1]).await?;
    ensure!(
        snapshot.entries.len() == 1
            && snapshot
                .entries
                .iter()
                .any(|entry| entry.id == id && entry.certificate_id == evidence.certificates[1]),
        "post-snapshot source revocation was not persisted"
    );
    fs::write(
        runtime_path("private-ca-after-snapshot.json")?,
        serde_json::to_vec(&id)?,
    )?;
    // Leave the shared test CA unchanged. The target must sign its own new CRL.
    Ok(())
}

async fn verify_records(
    pool: &PgPool,
    evidence: &Evidence,
    second_revocation: Option<&str>,
) -> Result<()> {
    let ca = persisted_ca()?;
    for i in 0..2 {
        let expected_revocation = if i == 0 {
            Some(evidence.original_revocation.as_str())
        } else {
            second_revocation
        };
        let expected_status = if expected_revocation.is_some() {
            "revoked"
        } else {
            "issued"
        };
        let certificate = db::get_issued_certificate(pool, &evidence.certificates[i])
            .await?
            .context("missing restored certificate")?;
        ensure!(
            certificate.trust_domain_id == evidence.domain && certificate.status == expected_status,
            "restored certificate status differs"
        );
        let order = db::get_certificate_order(pool, &certificate.order_id)
            .await?
            .context("missing restored order")?;
        let issuer = db::get_issuer_provider(pool, &evidence.issuers[i])
            .await?
            .context("missing restored issuer")?;
        let leaf = ca.bytes(["leaf.der", "leaf-b.der"][i])?;
        let issuer_digest = digest(&ca.bytes(["a.der", "b.der"][i])?);
        ensure!(
            certificate.certificate_sha256 == digest(&leaf)
                && order.status == "issued"
                && order.issuer_provider_id.as_deref() == Some(issuer.id.as_str())
                && issuer.issuing_ca_sha256.as_deref() == Some(issuer_digest.as_str()),
            "restored certificate or issuer binding differs"
        );
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        let issuing_ca: Option<String> =
            sqlx::query_scalar("SELECT issuing_ca_sha256 FROM issued_certificates WHERE id = $1")
                .bind(&certificate.id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        ensure!(
            issuing_ca.as_deref() == Some(issuer_digest.as_str()),
            "restored issuing CA differs"
        );
        let issuer_snapshot =
            prepare_issuer_crl_snapshot(pool, &evidence.domain, &evidence.issuers[i]).await?;
        ensure!(
            issuer_snapshot.entries.len() == usize::from(expected_revocation.is_some()),
            "restored issuer scope differs"
        );
        if let Some(id) = expected_revocation {
            ensure!(
                issuer_snapshot.entries[0].id == id
                    && issuer_snapshot.entries[0].certificate_id == evidence.certificates[i],
                "restored revocation identity differs"
            );
        }
    }
    Ok(())
}

fn crl_url(app: &Application, evidence: &Evidence, issuer: usize) -> String {
    format!(
        "{}/v1/private-ca/trust-domains/{}/issuers/{}/crl",
        app.base, evidence.domain, evidence.issuers[issuer]
    )
}

async fn download(app: &Application, evidence: &Evidence, issuer: usize) -> Result<Vec<u8>> {
    let response = app
        .client
        .get(crl_url(app, evidence, issuer))
        .send()
        .await?;
    ensure!(
        response.status() == 200,
        "restored CRL HTTP returned {}",
        response.status()
    );
    ensure!(
        response.headers()["content-type"] == "application/pkix-crl",
        "incorrect CRL content type"
    );
    ensure!(
        response.headers()["cache-control"] == "no-store",
        "incorrect CRL cache control"
    );
    Ok(response.bytes().await?.to_vec())
}

fn verify_leaf(ca: &CaFixture, issuer: &str, crl: &[u8], leaf: &str, revoked: bool) -> Result<()> {
    fs::write(ca.0.join("download.der"), crl)?;
    ca.openssl(&[
        "crl",
        "-inform",
        "DER",
        "-in",
        "download.der",
        "-out",
        "download.pem",
    ])?;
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
            "download.pem",
            "-crl_check",
            leaf,
        ])
        .output()?;
    if revoked {
        ensure!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("error 23 at 0 depth lookup"),
            "OpenSSL did not reject revoked leaf"
        );
    } else {
        ensure!(output.status.success(), "OpenSSL rejected active leaf");
    }
    Ok(())
}

async fn publish_revoked_issuer_b(
    pool: &PgPool,
    app: &Application,
    ca: &CaFixture,
    evidence: &Evidence,
    original_a: &[u8],
    original_b: &[u8],
) -> Result<()> {
    ca.openssl(&["ca", "-config", "b.cnf", "-revoke", "leaf-b.pem", "-batch"])?;
    worker::publish(pool, ca, &evidence.domain, &[(&evidence.issuers[1], "b")]).await?;
    let updated = download(app, evidence, 1).await?;
    ensure!(updated != original_b, "issuer B CRL did not change");
    ensure!(
        download(app, evidence, 0).await? == original_a,
        "issuer A CRL changed"
    );
    verify_leaf(ca, "b.pem", &updated, "leaf-b.pem", true)
}

pub(super) async fn verify(database: &str, app: &Application) -> Result<()> {
    let runtime = db::init_db_pool(database).await?;
    let result = verify_runtime(&runtime, app).await;
    runtime.close().await;
    result
}

async fn verify_runtime_role(pool: &PgPool) -> Result<()> {
    let restricted: bool = sqlx::query_scalar(
        "SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreatedb
           AND NOT r.rolcreaterole AND d.datdba <> r.oid
         FROM pg_roles r JOIN pg_database d ON d.datname = current_database()
         WHERE r.rolname = current_user",
    )
    .fetch_one(pool)
    .await?;
    ensure!(restricted, "restored Keylo role is not restricted");
    Ok(())
}

async fn verify_runtime(pool: &PgPool, app: &Application) -> Result<()> {
    verify_runtime_role(pool).await?;
    let evidence = evidence()?;
    let ca = persisted_ca()?;
    verify_records(pool, &evidence, None).await?;
    let a = download(app, &evidence, 0).await?;
    let b = download(app, &evidence, 1).await?;
    ensure!(
        [digest(&a), digest(&b)] == evidence.crl_sha256,
        "restored CRL bytes differ"
    );
    verify_leaf(&ca, "a.pem", &a, "leaf.pem", true)?;
    verify_leaf(&ca, "b.pem", &b, "leaf-b.pem", false)?;

    let revocation = revoke(pool, &evidence.certificates[1]).await?;
    let snapshot =
        prepare_issuer_crl_snapshot(pool, &evidence.domain, &evidence.issuers[1]).await?;
    ensure!(
        snapshot.entries.len() == 1
            && snapshot
                .entries
                .iter()
                .any(|entry| entry.id == revocation
                    && entry.certificate_id == evidence.certificates[1]),
        "target revocation not persisted"
    );
    let stale = app.client.get(crl_url(app, &evidence, 1)).send().await?;
    ensure!(stale.status() == 503, "stale restored CRL was served");
    publish_revoked_issuer_b(pool, app, &ca, &evidence, &a, &b).await?;
    verify_leaf(&ca, "a.pem", &a, "leaf.pem", true)
}

pub(super) async fn verify_pitr(database: &str, app: &Application) -> Result<()> {
    let runtime = db::init_db_pool(database).await?;
    let result = verify_pitr_runtime(&runtime, app).await;
    runtime.close().await;
    result
}

async fn verify_pitr_runtime(pool: &PgPool, app: &Application) -> Result<()> {
    verify_runtime_role(pool).await?;
    let evidence = evidence()?;
    let second_revocation: String =
        serde_json::from_slice(&fs::read(runtime_path("private-ca-after-snapshot.json")?)?)?;
    let ca = persisted_ca()?;
    verify_records(pool, &evidence, Some(&second_revocation)).await?;

    let a = download(app, &evidence, 0).await?;
    ensure!(
        digest(&a) == evidence.crl_sha256[0],
        "restored issuer A CRL differs"
    );
    verify_leaf(&ca, "a.pem", &a, "leaf.pem", true)?;

    let stale = app.client.get(crl_url(app, &evidence, 1)).send().await?;
    ensure!(stale.status() == 503, "stale issuer B CRL was served");
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let old_b: Vec<u8> = sqlx::query_scalar(
        "SELECT crl_der FROM private_ca_crl_publications
         WHERE trust_domain_id = $1 AND issuer_provider_id = $2",
    )
    .bind(&evidence.domain)
    .bind(&evidence.issuers[1])
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        digest(&old_b) == evidence.crl_sha256[1],
        "restored issuer B CRL differs"
    );
    verify_leaf(&ca, "b.pem", &old_b, "leaf-b.pem", false)?;

    publish_revoked_issuer_b(pool, app, &ca, &evidence, &a, &old_b).await?;
    verify_records(pool, &evidence, Some(&second_revocation)).await
}
