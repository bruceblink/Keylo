#![cfg(unix)]

//! Acceptance for signer process exits before request processing or response
//! delivery. The helper process uses only the metadata-only synthetic signer.
//! These tests do not represent private-key isolation or a production CA.

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams,
    },
    private_ca_csr::verify_csr,
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
    private_ca_signer_ipc::{sign_once, SignerIpcError},
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    process::{Child, Command},
    time::{sleep, Instant},
};

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn signer_exit_before_request_fails_client_and_cleans_socket() {
    let (directory, socket, process) = start_process("crash-before-request").await;
    let result = sign_once(&socket, &request("order-before-request")).await;
    let output = process
        .wait_with_output()
        .await
        .expect("crash helper must exit");

    assert_disconnect(result.expect_err("exit before request must fail client"));
    assert!(
        !output.status.success(),
        "intentional helper exit must be non-zero"
    );
    assert!(!socket.exists(), "helper must clean socket after exit");
    fs::remove_dir(&directory).expect("acceptance directory must be removed");
}

#[tokio::test]
async fn signer_exit_before_response_fails_client_and_cleans_socket() {
    let (directory, socket, process) = start_process("crash-before-response").await;
    let result = sign_once(&socket, &request("order-before-response")).await;
    let output = process
        .wait_with_output()
        .await
        .expect("crash helper must exit");

    assert_disconnect(result.expect_err("exit before response must fail client"));
    assert!(
        !output.status.success(),
        "intentional helper exit must be non-zero"
    );
    assert!(!socket.exists(), "helper must clean socket after exit");
    fs::remove_dir(&directory).expect("acceptance directory must be removed");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn signer_exit_does_not_mark_pending_order_issued() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let (order_id, sign_request, verified_request) = create_pending_order(&pool).await?;
    let (directory, socket, process) = start_process("crash-before-response").await;
    let outcome = submit_after_ipc_failure(
        &pool,
        &socket,
        &sign_request,
        &verified_request,
        Utc::now().naive_utc(),
        (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
    )
    .await;
    let output = process
        .wait_with_output()
        .await
        .expect("crash helper must exit");

    assert!(
        outcome.is_err(),
        "failed IPC must prevent metadata submission"
    );
    assert!(
        !output.status.success(),
        "intentional helper exit must be non-zero"
    );
    assert!(!socket.exists(), "helper must clean socket after exit");
    let order = db::get_certificate_order(&pool, &order_id)
        .await?
        .expect("pending order must remain readable");
    assert_eq!(order.status, "pending");
    let issued_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(issued_count, 0);
    fs::remove_dir(&directory).expect("acceptance directory must be removed");
    Ok(())
}

fn request(order_id: &str) -> CertificateSignRequest {
    CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        order_id,
        "spiffe://example.test/workload/crash",
        DIGEST,
    )
    .expect("test request must validate")
}

fn assert_disconnect(error: SignerIpcError) {
    assert!(
        matches!(error, SignerIpcError::Read(_) | SignerIpcError::Write(_)),
        "unexpected IPC failure category: {error}"
    );
}

async fn start_process(mode: &str) -> (PathBuf, PathBuf, Child) {
    let directory = unique_directory();
    fs::create_dir(&directory).expect("acceptance directory must be created");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("acceptance directory must be private");
    let socket = directory.join("signer.sock");
    let process = Command::new(env!("CARGO_BIN_EXE_private_ca_signer_process"))
        .arg(&socket)
        .arg(mode)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("crash helper must spawn");
    let mut process = process;
    if let Err(error) = wait_for_socket(&mut process, &socket).await {
        let output = process.wait_with_output().await.ok();
        let stderr = output
            .as_ref()
            .map(|output| String::from_utf8_lossy(&output.stderr).into_owned())
            .unwrap_or_default();
        let _ = fs::remove_dir_all(&directory);
        panic!("crash helper did not publish socket: {error}; stderr: {stderr}");
    }
    (directory, socket, process)
}

fn unique_directory() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    let counter = DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("klcr-{}-{timestamp}-{counter}", std::process::id()))
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "crash helper exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "crash helper socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for signer crash acceptance");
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

async fn create_pending_order(
    pool: &PgPool,
) -> anyhow::Result<(
    String,
    CertificateSignRequest,
    keylo::private_ca_csr::VerifiedCertificateRequest,
)> {
    let suffix = unique_suffix();
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-ca-crash-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "synthetic-crash-leaf",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("profile must activate");
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "synthetic-crash-issuer",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("enrollment-crash-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-crash-{suffix}"),
        },
    )
    .await?;
    let sign_request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    Ok((order.id, sign_request, verified))
}

async fn submit_after_ipc_failure(
    pool: &PgPool,
    socket: &Path,
    sign_request: &CertificateSignRequest,
    verified_request: &keylo::private_ca_csr::VerifiedCertificateRequest,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let signed: CertificateSignResult = sign_once(socket, sign_request).await?;
    db::record_synthetic_issued_certificate(
        pool,
        sign_request,
        verified_request,
        signed.serial_number(),
        signed.certificate_sha256(),
        not_before,
        not_after,
    )
    .await
}

fn unique_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}
