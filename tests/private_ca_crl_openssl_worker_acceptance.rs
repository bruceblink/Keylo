//! Test-only OpenSSL CRL signer interoperability through the scheduler worker.
//!
//! The ignored test creates all key, certificate, index and CRL files in a
//! private temporary directory. Nothing from the OpenSSL signer is persisted
//! in the repository or in PostgreSQL.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, EnqueueSchedulerTaskRequest, RecordCertificateParams,
        RegisterIssuerProviderParams, SchedulerTaskExecution,
    },
    private_ca_crl_artifact::{
        verify_private_ca_crl_artifact_with_issuer, PrivateCaCrlArtifactError,
    },
    private_ca_crl_refresh_executor::execute_private_ca_crl_refresh_task,
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, enqueue_private_ca_crl_refresh_task,
    },
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_worker::{run_private_ca_crl_refresh_once, CrlRefreshArtifactInput},
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;
use x509_parser::prelude::parse_x509_crl;

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-private-ca-crl-worker-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("OpenSSL temporary directory must be created");
        fs::create_dir(directory.join("newcerts")).expect("newcerts directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("OpenSSL directory must be private");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate_crl(&self) -> (Vec<u8>, Vec<u8>) {
        let key = self.path("ca.key.pem");
        let certificate = self.path("ca.cert.pem");
        run_openssl(
            "generate CRL issuer",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "30",
                "-subj",
                "/C=US/O=Keylo Test/CN=OpenSSL CRL Worker CA",
                "-keyout",
                path_arg(&key).as_str(),
                "-out",
                path_arg(&certificate).as_str(),
            ],
        );
        let mode = fs::metadata(&key)
            .expect("OpenSSL key must exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "OpenSSL must create an owner-only key");
        let owner = fs::symlink_metadata(&key)
            .expect("OpenSSL key metadata must exist")
            .uid();
        assert_eq!(
            owner,
            unsafe { libc::geteuid() },
            "key must belong to current user"
        );

        fs::write(self.path("serial"), "1000\n").expect("serial file must be written");
        fs::write(self.path("crlnumber"), "1000\n").expect("CRL number must be written");
        fs::write(
            self.path("index.txt"),
            "R\t291231235959Z\t261220000000Z,keyCompromise\t01\tunknown\t/C=US/O=Keylo Test/CN=Revoked One\nR\t291231235959Z\t261220000100Z,cessationOfOperation\t02\tunknown\t/C=US/O=Keylo Test/CN=Revoked Two\n",
        )
        .expect("OpenSSL index must be written");
        let config = self.path("openssl.cnf");
        fs::write(
            &config,
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {}\nnew_certs_dir = {}\ncertificate = {}\nprivate_key = {}\nserial = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 7\ncrl_extensions = crl_ext\n[ crl_ext ]\nauthorityKeyIdentifier = keyid:always\n",
                path_arg(&self.path("index.txt")),
                path_arg(&self.path("newcerts")),
                path_arg(&certificate),
                path_arg(&key),
                path_arg(&self.path("serial")),
                path_arg(&self.path("crlnumber")),
            ),
        )
        .expect("OpenSSL config must be written");
        let crl_pem = self.path("fresh.crl.pem");
        run_openssl(
            "generate CRL",
            &[
                "ca",
                "-config",
                path_arg(&config).as_str(),
                "-gencrl",
                "-batch",
                "-out",
                path_arg(&crl_pem).as_str(),
            ],
        );
        let crl_der_path = self.path("fresh.crl.der");
        run_openssl(
            "convert CRL to DER",
            &[
                "crl",
                "-in",
                path_arg(&crl_pem).as_str(),
                "-outform",
                "DER",
                "-out",
                path_arg(&crl_der_path).as_str(),
            ],
        );
        let issuer_der_path = self.path("ca.cert.der");
        run_openssl(
            "convert issuer to DER",
            &[
                "x509",
                "-in",
                path_arg(&certificate).as_str(),
                "-outform",
                "DER",
                "-out",
                path_arg(&issuer_der_path).as_str(),
            ],
        );
        (
            fs::read(crl_der_path).expect("CRL DER must be readable"),
            fs::read(issuer_der_path).expect("issuer DER must be readable"),
        )
    }
}

impl Drop for OpenSslFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

fn run_openssl(operation: &str, arguments: &[&str]) {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

fn task(input: Value) -> SchedulerTaskExecution {
    SchedulerTaskExecution {
        id: "crl-openssl-worker-task".to_owned(),
        task_type: "private-ca-crl-refresh".to_owned(),
        task_version: 1,
        input,
        status: "running".to_owned(),
        attempts: 1,
        idempotency_key: Some("crl-openssl-worker-key".to_owned()),
        retry_limit: 3,
        timeout_seconds: 60,
        cancellation_policy: "cooperative".to_owned(),
    }
}

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17 and local OpenSSL command"]
async fn openssl_crl_signer_runs_through_worker_and_rejects_tampering() -> anyhow::Result<()> {
    let fixture = OpenSslFixture::new();
    let (crl_der, issuer_der) = fixture.generate_crl();
    let (_, crl) = parse_x509_crl(&crl_der).context("generated CRL must parse")?;
    let serials = crl
        .iter_revoked_certificates()
        .map(|entry| entry.raw_serial_as_string())
        .collect::<Vec<_>>();
    assert_eq!(serials.len(), 2);

    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let (domain_id, profile_id, provider_id) = ca_context(&pool, &suffix).await?;
        for (index, serial) in serials.iter().enumerate() {
            let certificate = issue(
                &pool,
                &domain_id,
                &profile_id,
                &provider_id,
                &suffix,
                serial,
                index,
            )
            .await?;
            db::revoke_certificate(
                &pool,
                keylo::models::RevokeCertificateParams {
                    certificate_id: &certificate.id,
                    reason: "keyCompromise",
                },
            )
            .await?
            .context("certificate must be revoked")?;
        }
        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_id).await?;
        let input = build_private_ca_crl_refresh_task_input(&snapshot)?;
        let artifact = verify_private_ca_crl_artifact_with_issuer(&crl_der, &issuer_der, &snapshot)
            .context("OpenSSL CRL must bind to the database snapshot")?;
        let signer_result = CrlSignerResult::new(
            artifact.artifact_sha256(),
            artifact.snapshot_sha256(),
            &hex::encode(Sha256::digest(&issuer_der)),
            artifact.snapshot_entry_count(),
            artifact.metadata().clone(),
        )?;
        let source =
            CrlRefreshArtifactInput::new(crl_der.clone(), issuer_der.clone(), signer_result)?;
        let other = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: serde_json::json!({"users": []}),
                idempotency_key: Some("openssl-crl-other-task".to_owned()),
            },
            "openssl-worker-test",
        )
        .await?;
        let refresh =
            enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "openssl-worker-test").await?;
        let worker = SchedulerWorker::new(pool.clone(), "openssl-crl-worker", 1, 30)?;
        let source_for_worker = source.clone();
        let report = run_private_ca_crl_refresh_once(&worker, &pool, move |_input| {
            let source = source_for_worker.clone();
            async move { Ok(source) }
        })
        .await?
        .context("OpenSSL CRL worker must claim the refresh task")?;
        assert_eq!(report.task_id, refresh.task.id);
        assert_eq!(report.outcome, WorkerOutcome::Succeeded);
        assert!(report.persisted);

        let refresh_state = read_task_state(&pool, &refresh.task.id).await?;
        assert_eq!(refresh_state.0, "succeeded");
        assert_eq!(refresh_state.1, 1);
        let result = refresh_state
            .2
            .context("OpenSSL CRL result must be stored")?;
        let keys = result
            .as_object()
            .context("OpenSSL CRL result must be an object")?
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            [
                "artifact_sha256",
                "snapshot_sha256",
                "issuer_certificate_sha256",
                "revoked_entry_count",
                "issuer",
                "this_update",
                "next_update",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
        assert!(!result.to_string().contains("private_key"));
        let other_state = read_task_state(&pool, &other.task.id).await?;
        assert_eq!(other_state.0, "queued");
        assert_eq!(other_state.1, 0);
        let claim = read_claim(&pool, &refresh.task.id).await?;
        assert_eq!(claim.0, "openssl-crl-worker");
        assert_eq!(claim.1, 1);
        assert_eq!(claim.2, "succeeded");
        assert_eq!(claim.3, 1);

        let mut tampered = crl_der.clone();
        *tampered.last_mut().expect("CRL must have a signature") ^= 1;
        let tampered_error = execute_private_ca_crl_refresh_task(
            &pool,
            &task(input.clone()),
            &tampered,
            &issuer_der,
            source.signer_result(),
        )
        .await
        .expect_err("signature tampering must fail closed");
        assert_eq!(
            tampered_error.code(),
            keylo::private_ca_crl_artifact::PRIVATE_CA_CRL_ARTIFACT_SIGNATURE_INVALID
        );

        let mut wrong_snapshot = snapshot.clone();
        wrong_snapshot.entries[0].serial_number = "ff".to_owned();
        assert_eq!(
            verify_private_ca_crl_artifact_with_issuer(&crl_der, &issuer_der, &wrong_snapshot),
            Err(PrivateCaCrlArtifactError::SerialSetMismatch)
        );
        let mut issuer_trailing = issuer_der.clone();
        issuer_trailing.push(0);
        assert_eq!(
            verify_private_ca_crl_artifact_with_issuer(&crl_der, &issuer_trailing, &snapshot),
            Err(PrivateCaCrlArtifactError::IssuerDerTrailingBytes)
        );

        sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = $1")
            .bind(&domain_id)
            .execute(&pool)
            .await?;
        let disabled = execute_private_ca_crl_refresh_task(
            &pool,
            &task(input),
            &crl_der,
            &issuer_der,
            source.signer_result(),
        )
        .await
        .expect_err("disabled trust domain must be stale");
        assert_eq!(
            disabled.code(),
            keylo::private_ca_crl_scheduler::PRIVATE_CA_CRL_TASK_STALE
        );
        worker.shutdown(std::time::Duration::from_secs(1)).await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

async fn read_task_state(
    pool: &PgPool,
    task_id: &str,
) -> anyhow::Result<(String, i32, Option<serde_json::Value>)> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let row = sqlx::query("SELECT status, attempts, result FROM scheduler_tasks WHERE id = $1")
        .bind(task_id)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok((
        row.try_get("status")?,
        row.try_get("attempts")?,
        row.try_get("result")?,
    ))
}

async fn read_claim(pool: &PgPool, task_id: &str) -> anyhow::Result<(String, i64, String, i32)> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let row = sqlx::query(
        "SELECT worker_id, fencing_token, state, attempt
         FROM scheduler_claims WHERE task_id = $1",
    )
    .bind(task_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((
        row.try_get("worker_id")?,
        row.try_get("fencing_token")?,
        row.try_get("state")?,
        row.try_get("attempt")?,
    ))
}

async fn ca_context(pool: &PgPool, suffix: &str) -> anyhow::Result<(String, String, String)> {
    let tenant_id = format!("openssl-crl-tenant-{suffix}");
    let organization_id = format!("openssl-crl-organization-{suffix}");
    sqlx::query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, $3, 'active')")
        .bind(&tenant_id)
        .bind(format!("{tenant_id}-slug"))
        .bind("OpenSSL CRL tenant")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("OpenSSL CRL organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("openssl-crl-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "openssl-crl-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("OpenSSL CRL profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "openssl-crl-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    Ok((domain.id, profile.id, provider.id))
}

async fn issue(
    pool: &PgPool,
    domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    suffix: &str,
    serial: &str,
    index: usize,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let subject = format!("spiffe://{suffix}.test/workload/openssl-crl-{index}");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("openssl-crl-enrollment-{suffix}-{index}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(subject.as_bytes())),
            idempotency_key: &format!("openssl-crl-order-{suffix}-{index}"),
        },
    )
    .await?;
    let as_of = fixed_time("2026-12-25T17:30:00");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: serial,
            certificate_sha256: &hex::encode(Sha256::digest(subject.as_bytes())),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}
