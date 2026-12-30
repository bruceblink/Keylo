//! Shared test CA inputs, database seed and CSR process for renewal acceptance.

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
    private_ca_renewal_scheduler::{
        certificate_renewal_idempotency_key, enqueue_certificate_renewal_task,
    },
    private_ca_signer_ipc::bind_private_socket,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// Serve public CSR data in a separate test process.
pub(super) async fn serve_csr_process() -> Result<()> {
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

pub(super) struct TestDirectory(pub(super) PathBuf);

impl TestDirectory {
    pub(super) fn new() -> Result<Self> {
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

pub(super) struct SourceProcess(Child);
impl Drop for SourceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn start_source(directory: &Path, csr: &[u8]) -> Result<(SourceProcess, PathBuf)> {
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

pub(super) fn generate_csr() -> Result<Vec<u8>> {
    generate_csr_for_domain("renewal.test")
}

pub(super) fn generate_csr_for_domain(domain: &str) -> Result<Vec<u8>> {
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
            &format!("subjectAltName=URI:spiffe://{domain}/workload/one"),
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

pub(super) struct Fixture {
    pub(super) policy: RenewalIssuerPolicy,
    pub(super) policy_json: serde_json::Value,
    pub(super) source_id: String,
    pub(super) order_id: String,
}

pub(super) async fn seed_failed_task(pool: &sqlx::PgPool, fixture: &Fixture) -> Result<String> {
    let now = Utc::now().naive_utc();
    let source = db::list_certificates_due_for_renewal(pool, now, ChronoDuration::hours(2), 10)
        .await?
        .into_iter()
        .find(|c| c.id == fixture.source_id)
        .context("source")?;
    let task = enqueue_certificate_renewal_task(pool, &source, "test")
        .await?
        .task;
    sqlx::query("UPDATE scheduler_tasks SET status = 'failed', error_code = 'private_ca_renewal_issuer_outcome_unknown' WHERE id = $1")
        .bind(&task.id).execute(pool).await?;
    Ok(task.id)
}

pub(super) async fn seed_fixture(pool: &sqlx::PgPool, csr: &[u8], root: &str) -> Result<Fixture> {
    seed_fixture_with_expiry(pool, csr, root, ChronoDuration::hours(1)).await
}

pub(super) async fn seed_fixture_with_expiry(
    pool: &sqlx::PgPool,
    csr: &[u8],
    root: &str,
    remaining: ChronoDuration,
) -> Result<Fixture> {
    seed_fixture_with_ca_pins(pool, csr, root, remaining, None).await
}

pub(super) async fn seed_fixture_with_ca_pins(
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
