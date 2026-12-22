#![cfg(unix)]

//! PostgreSQL 17 acceptance for an isolated metadata-only signer process.
//!
//! The test sends a validated signing request through the real child process,
//! then stores the returned metadata through the existing database boundary.
//! It does not create or persist certificate bytes, private keys, or signer
//! credentials.

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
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
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner},
    private_ca_signer_ipc::sign_once,
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    process::{Child, Command},
    time::{sleep, Instant},
};
use uuid::Uuid;

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for private CA process acceptance");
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
#[ignore = "requires an isolated PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn isolated_signer_result_commits_one_metadata_record() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-ca-process-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "process-signing-leaf",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(&pool, &profile.id)
        .await?
        .expect("profile must activate");
    let provider = db::register_issuer_provider(
        &pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "process-synthetic-issuer",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    let enrollment = db::create_enrollment(
        &pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("process-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        &pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("process-order-{suffix}"),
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

    let signer_process = SpawnedSignerProcess::start().await?;
    let signed = sign_once(&signer_process.socket_path, &sign_request).await?;
    let expected = SyntheticCertificateSigner::new("process-acceptance")?.sign(&sign_request)?;
    assert_eq!(signed, expected);

    let not_before = (Utc::now() - ChronoDuration::minutes(1)).naive_utc();
    let not_after = (Utc::now() + ChronoDuration::hours(1)).naive_utc();
    let issued = db::record_synthetic_issued_certificate(
        &pool,
        &sign_request,
        &verified,
        signed.serial_number(),
        signed.certificate_sha256(),
        not_before,
        not_after,
    )
    .await?;
    assert_eq!(issued.status, "issued");
    assert_eq!(issued.order_id, order.id);
    assert_eq!(issued.serial_number, signed.serial_number());
    assert_eq!(issued.certificate_sha256, signed.certificate_sha256());

    let stored_order = db::get_certificate_order(&pool, &order.id)
        .await?
        .expect("order must remain readable");
    assert_eq!(stored_order.status, "issued");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(count, 1);
    signer_process.finish().await?;
    Ok(())
}

struct SpawnedSignerProcess {
    process: Option<Child>,
    directory: PathBuf,
    socket_path: PathBuf,
}

impl SpawnedSignerProcess {
    async fn start() -> io::Result<Self> {
        let directory = unique_directory();
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let socket_path = directory.join("signer.sock");
        let mut process = Command::new(env!("CARGO_BIN_EXE_private_ca_signer_process"))
            .arg(&socket_path)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Err(error) = wait_for_socket(&mut process, &socket_path).await {
            let output = process.wait_with_output().await.ok();
            let stderr = output
                .as_ref()
                .map(|output| String::from_utf8_lossy(&output.stderr).into_owned())
                .unwrap_or_default();
            let _ = fs::remove_dir_all(&directory);
            return Err(io::Error::other(format!(
                "signer process did not publish its socket: {error}; stderr: {stderr}"
            )));
        }
        Ok(Self {
            process: Some(process),
            directory,
            socket_path,
        })
    }

    async fn finish(mut self) -> io::Result<()> {
        let process = self
            .process
            .take()
            .expect("signer process must exist before finish");
        let output = process.wait_with_output().await?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "signer process failed with status {:?}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        if self.socket_path.exists() {
            return Err(io::Error::other("signer process did not clean its socket"));
        }
        fs::remove_dir(&self.directory)
    }
}

impl Drop for SpawnedSignerProcess {
    fn drop(&mut self) {
        if let Some(process) = self.process.as_mut() {
            let _ = process.start_kill();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn unique_directory() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("klsp-db-{}-{timestamp}", std::process::id()))
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "signer process exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "signer process socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}
