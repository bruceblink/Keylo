#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    db::private_ca_renewal_signer_call::RenewalSignerCallIdentity,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
    },
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_issuer::{renewal_issuer_policy_sha256, RenewalIssuerPolicy},
    private_ca_renewal_runtime::{enqueue_configured_renewals, RenewalRuntimePolicy},
    private_ca_renewal_scheduler::{
        certificate_renewal_idempotency_key, enqueue_certificate_renewal_task,
    },
    private_ca_signer_ipc::bind_private_socket,
    scheduler_worker::SchedulerWorker,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

#[path = "support/renewal_runtime_failure_cases.rs"]
mod failure_cases;
#[path = "support/renewal_issuer_pin_case.rs"]
mod issuer_pin_case;
#[path = "support/renewal_operations_cases.rs"]
mod operations_cases;
#[path = "support/renewal_issuer_process.rs"]
#[allow(dead_code)]
mod renewal_issuer_process;
#[path = "support/private_ca_renewal.rs"]
#[allow(dead_code)]
mod support;

/// Separate process serving only public CSR data for this test.
#[tokio::test]
async fn renewal_csr_process() -> Result<()> {
    let Some(socket) = std::env::var_os("KEYLO_TEST_RENEWAL_SOURCE_SOCKET") else {
        return Ok(());
    };
    let csr_path =
        PathBuf::from(std::env::var_os("KEYLO_TEST_RENEWAL_CSR_FILE").context("CSR path")?);
    let listener = bind_private_socket(Path::new(&socket))?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let length = stream.read_u32().await? as usize;
        anyhow::ensure!(length <= 96 * 1024, "oversized binding");
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        let binding: serde_json::Value = serde_json::from_slice(&bytes)?;
        let csr = fs::read(&csr_path)?;
        let response = serde_json::to_vec(
            &json!({"binding": binding, "csr_der_base64": STANDARD.encode(&csr)}),
        )?;
        stream.write_u32(response.len() as u32).await?;
        stream.write_all(&response).await?;
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Result<Self> {
        let path = PathBuf::from("/tmp").join(format!("keylo-renewal-{}", Uuid::new_v4().simple()));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct SourceProcess(Child);
impl Drop for SourceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_source(directory: &Path, csr: &[u8]) -> Result<(SourceProcess, PathBuf)> {
    let socket = directory.join("source.sock");
    let csr_path = directory.join("request.der");
    fs::write(&csr_path, csr)?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", "renewal_csr_process", "--nocapture"])
        .env("KEYLO_TEST_RENEWAL_SOURCE_SOCKET", &socket)
        .env("KEYLO_TEST_RENEWAL_CSR_FILE", csr_path)
        .stdout(Stdio::null())
        .spawn()?;
    let mut process = SourceProcess(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        anyhow::ensure!(
            process.0.try_wait()?.is_none() && Instant::now() < deadline,
            "source startup failed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok((process, socket))
}

fn generate_csr() -> Result<Vec<u8>> {
    let output = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "/dev/null",
            "-outform",
            "DER",
            "-subj",
            "/CN=Renewal Workload",
            "-addext",
            "subjectAltName=URI:spiffe://renewal.test/workload/one",
            "-addext",
            "extendedKeyUsage=clientAuth",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .output()?;
    anyhow::ensure!(output.status.success(), "CSR generation failed");
    Ok(output.stdout)
}

struct Fixture {
    policy: RenewalIssuerPolicy,
    policy_json: serde_json::Value,
    source_id: String,
    order_id: String,
}

async fn seed_fixture(pool: &sqlx::PgPool, csr: &[u8], root: &str) -> Result<Fixture> {
    seed_fixture_with_expiry(pool, csr, root, ChronoDuration::hours(1)).await
}

async fn seed_fixture_with_expiry(
    pool: &sqlx::PgPool,
    csr: &[u8],
    root: &str,
    remaining: ChronoDuration,
) -> Result<Fixture> {
    seed_fixture_with_ca_pins(pool, csr, root, remaining, None).await
}

async fn seed_fixture_with_ca_pins(
    pool: &sqlx::PgPool,
    csr: &[u8],
    root: &str,
    remaining: ChronoDuration,
    issuing_ca_sha256: Option<&str>,
) -> Result<Fixture> {
    db::run_migrations(pool).await?;
    let (request, extensions) = verify_csr_and_extract_extensions(csr)?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: "renewal.test",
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
        issuing_ca_sha256,
    )
    .await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&issuer.id),
            subject: request.subject(),
            idempotency_key: "renewal-runtime-enrollment",
        },
    )
    .await?;
    let original = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(b"original")),
            idempotency_key: "renewal-runtime-original",
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    let source = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &original.id,
            serial_number: "source-serial",
            certificate_sha256: &hex::encode(Sha256::digest(b"source")),
            subject: request.subject(),
            not_before: now - ChronoDuration::hours(1),
            not_after: now + remaining,
        },
    )
    .await?;
    let candidate = db::list_certificates_due_for_renewal(pool, now, ChronoDuration::hours(2), 10)
        .await?
        .into_iter()
        .find(|item| item.id == source.id)
        .context("candidate")?;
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
        "renewal.test",
        &profile.id,
        ProfileType::Machine,
        86400,
    );
    let spiffe = "spiffe://renewal.test/workload/one";
    let identity = RenewalSignerCallIdentity {
        order_id: order.id.clone(),
        source_certificate_id: source.id.clone(),
        tenant_id: None,
        organization_id: None,
        trust_domain_id: domain.id,
        profile_id: profile.id.clone(),
        issuer_provider_id: issuer.id.clone(),
        trusted_root_sha256: root.to_owned(),
        request_sha256: request.request_sha256().to_owned(),
        policy_sha256: renewal_issuer_policy_sha256(&policy, Some(spiffe), 86400),
    };
    let issuer_policy = RenewalIssuerPolicy::new(identity, policy, Some(spiffe.into()), 86400)?;
    let policy_json = json!([{
        "issuer_provider_id": issuer.id, "profile_id": profile.id,
        "subject": request.subject(),
        "max_validity_seconds": 86400, "validity_seconds": 86400,
        "expected_spiffe_uri": spiffe, "approved_extensions": extensions,
    }]);
    Ok(Fixture {
        policy: issuer_policy,
        policy_json,
        source_id: source.id,
        order_id: order.id,
    })
}

struct WorkerProcess(Child);

fn keylo_binary() -> PathBuf {
    std::env::var_os("KEYLO_TEST_KEYLO_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_keylo")))
}

#[test]
fn renewal_process_is_disabled_by_default() -> Result<()> {
    let directory = TestDirectory::new()?;
    let status = Command::new(keylo_binary())
        .arg("private-ca-renewal-worker")
        .current_dir(&directory.0)
        .env_remove("KEYLO_PRIVATE_CA_RENEWAL_WORKER_ENABLED")
        .env_remove("DATABASE_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success());
    Ok(())
}

impl WorkerProcess {
    async fn stop(&mut self) -> Result<()> {
        let result = unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        anyhow::ensure!(result == 0, "worker signal failed");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.0.try_wait()? {
                anyhow::ensure!(status.success(), "worker shutdown failed");
                return Ok(());
            }
            anyhow::ensure!(Instant::now() < deadline, "worker shutdown timed out");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_worker(
    database_url: &str,
    source: &Path,
    issuer: &Path,
    policy: &Path,
) -> Result<WorkerProcess> {
    let uid = unsafe { libc::geteuid() }.to_string();
    let process = Command::new(keylo_binary())
        .arg("private-ca-renewal-worker")
        .env("DATABASE_URL", database_url)
        .env("ENVIRONMENT", "test")
        .env("KEYLO_PRIVATE_CA_RENEWAL_WORKER_ENABLED", "true")
        .env("KEYLO_PRIVATE_CA_RENEWAL_CSR_SOCKET", source)
        .env("KEYLO_PRIVATE_CA_RENEWAL_CSR_UID", &uid)
        .env("KEYLO_PRIVATE_CA_RENEWAL_ISSUER_SOCKET", issuer)
        .env("KEYLO_PRIVATE_CA_RENEWAL_ISSUER_UID", &uid)
        .env("KEYLO_PRIVATE_CA_RENEWAL_POLICY_FILE", policy)
        .env("KEYLO_PRIVATE_CA_RENEWAL_WORKER_POLL_INTERVAL_SECONDS", "1")
        .env("KEYLO_PRIVATE_CA_RENEWAL_WINDOW_SECONDS", "7200")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(WorkerProcess(process))
}

async fn wait_for_completion(
    pool: &sqlx::PgPool,
    worker: &mut WorkerProcess,
    source_id: &str,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        anyhow::ensure!(
            worker.0.try_wait()?.is_none(),
            "worker exited before completion"
        );
        let row: Option<(String, i32, Option<String>, Option<String>)> = sqlx::query_as("SELECT status, attempts, error_code, error_message FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1")
            .bind(source_id).fetch_optional(pool).await?;
        if matches!(row, Some((ref status, _, _, _)) if status == "succeeded") {
            return Ok(());
        }
        if let Some((status, attempts, code, message)) = &row {
            let reason = [
                "private_ca_issuance_issuing_ca_mismatch",
                "private_ca_renewal_source_certificate_not_eligible",
                "private_ca_renewal_source_binding_mismatch",
            ]
            .into_iter()
            .find(|marker| {
                message
                    .as_deref()
                    .is_some_and(|value| value.contains(marker))
            })
            .unwrap_or("unclassified");
            anyhow::ensure!(
                status != "failed",
                "renewal failed after {attempts} attempts with code {} ({reason})",
                code.as_deref().unwrap_or("unknown")
            );
        }
        anyhow::ensure!(Instant::now() < deadline, "renewal timed out");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_unavailable_issuer(pool: &sqlx::PgPool, source_id: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let row: Option<(String, i32)> = sqlx::query_as(
            "SELECT status, attempts FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1",
        ).bind(source_id).fetch_optional(pool).await?;
        if matches!(row, Some((ref status, attempts)) if status == "queued" && attempts >= 1) {
            let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1")
                .bind(source_id).fetch_one(pool).await?;
            assert_eq!(
                claims, 0,
                "an unavailable issuer must not consume the claim"
            );
            return Ok(());
        }
        anyhow::ensure!(Instant::now() < deadline, "issuer outage was not observed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn renewal_process_recovers_delayed_issuer_without_duplicate_signing() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let csr = generate_csr()?;
        let fixture = seed_fixture(&pool, &csr, ca.root_sha256()).await?;
        let (_source, socket) = start_source(&directory.0, &csr)?;
        let policy_file = directory.0.join("policy.json");
        fs::write(&policy_file, serde_json::to_vec(&fixture.policy_json)?)?;
        fs::set_permissions(&policy_file, fs::Permissions::from_mode(0o600))?;
        let mut url = url::Url::parse(&maintenance)?;
        url.set_path(&format!("/{database}"));
        let mut worker = start_worker(url.as_str(), &socket, &ca.socket_path(), &policy_file)?;
        wait_for_unavailable_issuer(&pool, &fixture.source_id).await?;
        // The CA commits its claim, then signs after the worker's 10-second timeout.
        let _issuer = ca.start(&fixture.policy, 11_000)?;
        wait_for_completion(&pool, &mut worker, &fixture.source_id).await?;
        worker.stop().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE order_id = $1")
                .bind(&fixture.order_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(count, 1);
        let claims: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
        )
        .bind(&fixture.source_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(claims, 1);
        let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1")
            .bind(&fixture.source_id).fetch_one(&pool).await?;
        assert!(attempts >= 3, "outage and timeout must each require a retry");
        let sign_count = fs::read_to_string(
            ca.socket_path()
                .parent()
                .context("CA directory")?
                .join("sign-count"),
        )?;
        assert_eq!(sign_count.lines().count(), 1);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17 and OpenSSL"]
async fn renewal_workers_claim_only_their_configured_scopes() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let fixture = seed_fixture(&pool, &generate_csr()?, ca.root_sha256()).await?;
        let first = fixture.policy.identity();
        let enrollment = db::create_enrollment(
            &pool,
            CreateEnrollmentParams {
                trust_domain_id: &first.trust_domain_id,
                profile_id: &first.profile_id,
                issuer_provider_id: Some(&first.issuer_provider_id),
                subject: "CN=Second",
                idempotency_key: "second-enrollment",
            },
        )
        .await?;
        let order = db::create_certificate_order(
            &pool,
            CreateCertificateOrderParams {
                enrollment_id: &enrollment.id,
                request_digest: &hex::encode(Sha256::digest(b"second-order")),
                idempotency_key: "second-order",
            },
        )
        .await?;
        let now = Utc::now().naive_utc();
        let second = db::record_issued_certificate(
            &pool,
            RecordCertificateParams {
                order_id: &order.id,
                serial_number: "second-serial",
                certificate_sha256: &hex::encode(Sha256::digest(b"second-cert")),
                subject: "CN=Second",
                not_before: now - ChronoDuration::hours(1),
                not_after: now + ChronoDuration::hours(1),
            },
        )
        .await?;
        let candidates =
            db::list_certificates_due_for_renewal(&pool, now, ChronoDuration::hours(2), 10).await?;
        let policies: Vec<RenewalRuntimePolicy> = serde_json::from_value(fixture.policy_json)?;
        assert_eq!(
            enqueue_configured_renewals(&pool, &policies, now, 7200, 10, "scope-test").await?,
            1
        );
        let second_candidate = candidates
            .iter()
            .find(|c| c.id == second.id)
            .context("second candidate")?;
        enqueue_certificate_renewal_task(&pool, second_candidate, "scope-test").await?;
        let a = SchedulerWorker::new(pool.clone(), "scope-a", 1, 30)?;
        let b = SchedulerWorker::new(pool.clone(), "scope-b", 1, 30)?;
        let ai = [first.issuer_provider_id.clone()];
        let ap = [first.profile_id.clone()];
        let bi = ai.clone();
        let bp = ap.clone();
        let a_subject = [candidates
            .iter()
            .find(|c| c.id == fixture.source_id)
            .context("first candidate")?
            .subject
            .clone()];
        let b_subject = ["CN=Second".to_owned()];
        let (ar, br) = tokio::join!(
            a.run_once_for_renewal_scopes(&ai, &ap, &a_subject, |task, _, _| async move {
                Ok(json!({"certificate_id": task.input["certificate_id"]}))
            }),
            b.run_once_for_renewal_scopes(&bi, &bp, &b_subject, |task, _, _| async move {
                Ok(json!({"certificate_id": task.input["certificate_id"]}))
            }),
        );
        let ar = ar?.context("scope A claim")?;
        let br = br?.context("scope B claim")?;
        for (report, expected) in [(ar, fixture.source_id), (br, second.id)] {
            let actual: String = sqlx::query_scalar(
                "SELECT result ->> 'certificate_id' FROM scheduler_tasks WHERE id = $1",
            )
            .bind(report.task_id)
            .fetch_one(&pool)
            .await?;
            assert_eq!(actual, expected);
        }
        a.shutdown(Duration::from_secs(1)).await;
        b.shutdown(Duration::from_secs(1)).await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}
