//! Runtime CRL publication with two OpenSSL intermediate CAs and PostgreSQL.
#![cfg(unix)]

use anyhow::{ensure, Context, Result};
use chrono::Utc;
use keylo::{
    config::Config,
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
        RevokeCertificateParams,
    },
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_publication::{
        prepare_issuer_crl_snapshot, publish_private_ca_crl, read_private_ca_crl,
        CrlPublicationMaterial,
    },
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_ipc::{
        bind_private_socket, serve_one_for_user, CrlSignerIpcError, CrlSignerIpcRequest,
        CrlSignerIpcResponder, CrlSignerIpcResponse,
    },
    startup,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "support/private_ca_crl.rs"]
#[allow(dead_code)]
mod support;

#[path = "support/private_ca_crl_publication_ca.rs"]
mod ca_fixture;
use ca_fixture::CaFixture;

struct Responder(HashMap<String, CrlSignerIpcResponse>);

impl CrlSignerIpcResponder for Responder {
    fn respond(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        let response = request
            .issuer_provider_id()
            .and_then(|id| self.0.get(id))
            .ok_or(CrlSignerIpcError::Responder("issuer_missing"))?;
        if request.snapshot_sha256() != response.signer_result().snapshot_sha256() {
            return Err(CrlSignerIpcError::Responder("snapshot_mismatch"));
        }
        Ok(response.clone())
    }
}

async fn response(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    domain: &str,
    provider: &str,
    name: &str,
) -> Result<CrlSignerIpcResponse> {
    let snapshot = prepare_issuer_crl_snapshot(pool, domain, provider).await?;
    let crl = ca.crl(name)?;
    let issuer = ca.bytes(&format!("{name}.der"))?;
    let root = ca.bytes("root.der")?;
    let artifact = verify_private_ca_crl_artifact_with_issuer(&crl, &issuer, &snapshot)?;
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(&issuer)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )?;
    Ok(CrlSignerIpcResponse::new_with_root(
        crl, issuer, root, result,
    )?)
}

struct WorkerProcess(Child);

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl WorkerProcess {
    async fn start(pool: &sqlx::PgPool, socket: &Path) -> Result<Self> {
        let mut url = url::Url::parse(&std::env::var("TEST_DATABASE_URL")?)?;
        let name: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(pool)
            .await?;
        url.set_path(&format!("/{name}"));
        let child = Command::new(env!("CARGO_BIN_EXE_keylo"))
            .arg("private-ca-crl-worker")
            .env("DATABASE_URL", url.as_str())
            .env("ENVIRONMENT", "test")
            .env("KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED", "true")
            .env("KEYLO_PRIVATE_CA_CRL_PUBLICATION_ENABLED", "true")
            .env("KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET", socket)
            .env(
                "KEYLO_PRIVATE_CA_CRL_SIGNER_UID",
                unsafe { libc::geteuid() }.to_string(),
            )
            .env("KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self(child))
    }

    async fn stop(mut self) -> Result<()> {
        ensure!(unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) } == 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.0.try_wait()? {
                ensure!(status.success(), "worker shutdown failed");
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "worker shutdown timed out");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn run_worker(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    domain: &str,
    responses: HashMap<String, CrlSignerIpcResponse>,
    _changed: &str,
) -> Result<()> {
    let socket = ca.0.join("signer.sock");
    let listener = bind_private_socket(&socket)?;
    let count = responses.len();
    let expected: Vec<_> = responses
        .iter()
        .map(|(id, response)| {
            (
                id.clone(),
                response.der().to_vec(),
                response.signer_result().snapshot_sha256().to_owned(),
            )
        })
        .collect();
    let responder = Arc::new(Responder(responses));
    let uid = unsafe { libc::geteuid() };
    let server = tokio::spawn(async move {
        for _ in 0..count {
            serve_one_for_user(&listener, uid, responder.clone()).await?;
        }
        Ok::<(), CrlSignerIpcError>(())
    });
    let mut worker = WorkerProcess::start(pool, &socket).await?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut complete = true;
        for (issuer, der, digest) in &expected {
            complete &= read_private_ca_crl(pool, domain, issuer, Utc::now().timestamp())
                .await
                .ok()
                .flatten()
                .as_ref()
                == Some(der);
            let mut tx = pool.begin().await?;
            db::set_global_scope(&mut tx).await?;
            let done: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM scheduler_tasks WHERE task_type = 'private-ca-crl-publish' AND status = 'succeeded' AND input ->> 'issuer_provider_id' = $1 AND input ->> 'snapshot_sha256' = $2)")
                .bind(issuer).bind(digest).fetch_one(&mut *tx).await?;
            tx.commit().await?;
            complete &= done;
        }
        if complete {
            break;
        }
        ensure!(
            worker.0.try_wait()?.is_none(),
            "worker exited before publication"
        );
        ensure!(Instant::now() < deadline, "publication timed out");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    worker.stop().await?;
    server.await??;
    fs::remove_file(socket)?;
    Ok(())
}

#[path = "support/private_ca_crl_publication_leaf.rs"]
mod leaf_cases;
use leaf_cases::issue_leaf;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires PostgreSQL 17 and OpenSSL"]
async fn publication_separates_intermediate_issuers_and_rejects_wrong_pins() -> Result<()> {
    let ca = CaFixture::new()?;
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = exercise_publication(&pool, &ca).await;
    pool.close().await;
    support::drop_database(&maintenance, &database).await?;
    result
}

async fn exercise_publication(pool: &sqlx::PgPool, ca: &CaFixture) -> Result<()> {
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
    let (a, b) = (&providers[0], &providers[1]);
    ensure!(
        read_private_ca_crl(pool, &domain.id, a, Utc::now().timestamp())
            .await?
            .is_none()
    );
    let url = std::env::var("TEST_DATABASE_URL")?;
    let mut database_url = url::Url::parse(&url)?;
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await?;
    database_url.set_path(&format!("/{name}"));
    let config = Config {
        environment: "test".into(),
        enable_setup_wizard: false,
        ..Config::default()
    };
    let app = startup::init_app_router_with_db(config, database_url.as_str()).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let result = exercise_http(pool, ca, &root, &domain, a, b, address).await;
    server.abort();
    result
}

async fn exercise_http(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    root: &[u8],
    domain: &keylo::models::TrustDomain,
    a: &str,
    b: &str,
    address: std::net::SocketAddr,
) -> Result<()> {
    let url = |issuer: &str| {
        format!(
            "http://{address}/v1/private-ca/trust-domains/{}/issuers/{issuer}/crl",
            domain.id
        )
    };
    let client = reqwest::Client::new();
    ensure!(client.get(url(a)).send().await?.status() == 404);
    let initial = HashMap::from([
        (a.to_owned(), response(pool, ca, &domain.id, a, "a").await?),
        (b.to_owned(), response(pool, ca, &domain.id, b, "b").await?),
    ]);
    let snapshot = prepare_issuer_crl_snapshot(pool, &domain.id, a).await?;
    let signed = &initial[a];
    let now = Utc::now().timestamp();
    ensure!(publish_private_ca_crl(
        pool,
        &snapshot,
        a,
        CrlPublicationMaterial {
            der: signed.der(),
            issuer_der: signed.issuer_der(),
            root_der: root,
            result: signed.signer_result()
        },
        now + 9 * 86400
    )
    .await
    .is_err());
    ensure!(publish_private_ca_crl(
        pool,
        &snapshot,
        a,
        CrlPublicationMaterial {
            der: signed.der(),
            issuer_der: &ca.bytes("b.der")?,
            root_der: root,
            result: signed.signer_result()
        },
        now
    )
    .await
    .is_err());
    ensure!(publish_private_ca_crl(
        pool,
        &snapshot,
        a,
        CrlPublicationMaterial {
            der: signed.der(),
            issuer_der: signed.issuer_der(),
            root_der: &ca.bytes("b.der")?,
            result: signed.signer_result()
        },
        now
    )
    .await
    .is_err());
    let mut tampered = signed.der().to_vec();
    *tampered.last_mut().context("CRL signature")? ^= 1;
    ensure!(publish_private_ca_crl(
        pool,
        &snapshot,
        a,
        CrlPublicationMaterial {
            der: &tampered,
            issuer_der: signed.issuer_der(),
            root_der: root,
            result: signed.signer_result()
        },
        now
    )
    .await
    .is_err());
    run_worker(pool, ca, &domain.id, initial.clone(), a).await?;
    for issuer in [a, b] {
        let result = client.get(url(issuer)).send().await?;
        ensure!(
            result.status() == 200 && result.headers()["content-type"] == "application/pkix-crl"
        );
        ensure!(result.bytes().await?.as_ref() == initial[issuer].der());
    }
    let certificate = issue_leaf(pool, ca, domain, b, "a", true).await?;
    let certificate = match certificate {
        None => issue_leaf(pool, ca, domain, a, "a", false)
            .await?
            .context("issued leaf")?,
        Some(_) => anyhow::bail!("wrong issuer accepted"),
    };
    db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &certificate.id,
            reason: "keyCompromise",
        },
    )
    .await?;
    ensure!(client.get(url(a)).send().await?.status() == 503);
    ensure!(
        client.get(url(b)).send().await?.status() == 200,
        "other issuer remains current"
    );
    ca.openssl(&["ca", "-config", "a.cnf", "-revoke", "leaf.pem", "-batch"])?;
    let updated = response(pool, ca, &domain.id, a, "a").await?;
    run_worker(
        pool,
        ca,
        &domain.id,
        HashMap::from([(a.to_owned(), updated.clone())]),
        a,
    )
    .await?;
    let result = client.get(url(a)).send().await?;
    ensure!(result.status() == 200 && result.bytes().await?.as_ref() == updated.der());
    let b_snapshot = prepare_issuer_crl_snapshot(pool, &domain.id, b).await?;
    ensure!(
        b_snapshot.entries.is_empty(),
        "other issuer must exclude revoked serial"
    );
    ensure!(client.get(url(b)).send().await?.status() == 200);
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
    let second = issue_leaf(pool, ca, domain, b, "b", false)
        .await?
        .context("second leaf")?;
    ensure!(
        second.serial_number == certificate.serial_number,
        "issuers must share test serial"
    );
    db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &second.id,
            reason: "keyCompromise",
        },
    )
    .await?;
    ensure!(client.get(url(a)).send().await?.status() == 200);
    ensure!(client.get(url(b)).send().await?.status() == 503);
    ca.openssl(&["ca", "-config", "b.cnf", "-revoke", "leaf-b.pem", "-batch"])?;
    let updated_b = response(pool, ca, &domain.id, b, "b").await?;
    run_worker(
        pool,
        ca,
        &domain.id,
        HashMap::from([(b.to_owned(), updated_b.clone())]),
        b,
    )
    .await?;
    ensure!(client.get(url(b)).send().await?.bytes().await?.as_ref() == updated_b.der());
    ensure!(client.get(url(a)).send().await?.bytes().await?.as_ref() == updated.der());
    ensure!(read_private_ca_crl(pool, &domain.id, a, now + 9 * 86400)
        .await
        .is_err());
    add_legacy_revocation(pool, &domain.id).await?;
    ensure!(client.get(url(a)).send().await?.status() == 200);
    ensure!(client.get(url(b)).send().await?.status() == 200);
    Ok(())
}

async fn add_legacy_revocation(pool: &sqlx::PgPool, domain: &str) -> Result<()> {
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: domain,
            name: "legacy",
            provider_type: "external",
            endpoint: None,
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: domain,
            name: "legacy",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id).await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: "CN=legacy",
            idempotency_key: "legacy-enrollment",
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &"a".repeat(64),
            idempotency_key: "legacy-order",
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    let certificate = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "ee:01",
            certificate_sha256: &"b".repeat(64),
            subject: "CN=legacy",
            not_before: now - chrono::Duration::hours(1),
            not_after: now + chrono::Duration::hours(1),
        },
    )
    .await?;
    db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &certificate.id,
            reason: "keyCompromise",
        },
    )
    .await?;
    Ok(())
}
