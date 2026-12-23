#![cfg(unix)]

//! PostgreSQL 17 acceptance for a real OpenSSL signer result.
//!
//! The test binds a real child-process result to a verified public DER chain
//! before entering the external-provider metadata transaction. Private keys
//! and certificate bytes remain in a private temporary directory and are not
//! stored by Keylo.

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use chrono::Duration as ChronoDuration;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams,
    },
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_at,
        verify_certificate_delivery_artifact_for_request_extensions_at,
    },
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_issuance::{
        submit_verified_certificate_issuance, CertificateIssuanceError, VerifiedCertificateIssuance,
    },
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
    private_ca_signer_ipc::sign_once_with_timeout,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

#[path = "support/private_ca_external_submission.rs"]
mod private_ca_external_submission;

use private_ca_external_submission::{submit_composed_issuance, ComposedIssuance};

const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for OpenSSL signer PostgreSQL acceptance");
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
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn openssl_signer_artifact_commits_external_provider_metadata() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let fixture = OpenSslFixture::new();
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("intermediate.key.pem");
    let csr_path = fixture.generate_leaf_csr_der();
    let csr_der = fs::read(&csr_path)?;
    let root_der_path = fixture.convert_to_der("root.crt.der", &root_certificate, false);
    let intermediate_der_path =
        fixture.convert_to_der("intermediate.crt.der", &intermediate_certificate, false);
    let (verified, requested_extensions) = verify_csr_and_extract_extensions(&csr_der)
        .expect("CSR fixture must verify and expose extensions");

    let suffix = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("openssl-signer-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "openssl-external-leaf",
            version: 1,
            profile_type: "server",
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
            name: "openssl-external-provider",
            provider_type: "external",
            endpoint: None,
        },
    )
    .await?;
    let enrollment = db::create_enrollment(
        &pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("openssl-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        &pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("openssl-order-{suffix}"),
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
    let policy = CertificateRequestPolicy::for_profile(
        &domain.name,
        &profile.id,
        ProfileType::Server,
        604_800,
    );

    let output_der = fixture.path("issued-leaf.der");
    let mut signer = SpawnedSigner::start(
        &fixture.path("signer.sock"),
        &csr_path,
        &intermediate_certificate,
        &intermediate_key,
        &sign_request,
        &output_der,
    )
    .await?;
    let signed =
        sign_once_with_timeout(&signer.socket_path, &sign_request, Duration::from_secs(5)).await?;
    let process = signer
        .process
        .take()
        .expect("OpenSSL signer process must exist before waiting");
    let output = timeout(Duration::from_secs(5), process.wait_with_output())
        .await
        .expect("signer process must exit promptly")?;
    if !output.status.success() {
        anyhow::bail!(
            "OpenSSL signer failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    if signer.socket_path.exists() {
        anyhow::bail!("OpenSSL signer socket must be cleaned");
    }

    let root_der = fs::read(root_der_path)?;
    let intermediate_der = fs::read(intermediate_der_path)?;
    let leaf_der = fs::read(&output_der)?;
    let (remaining, leaf) = X509Certificate::from_der(&leaf_der)?;
    assert!(remaining.is_empty(), "leaf DER must be complete");
    let chain = [
        root_der.as_slice(),
        intermediate_der.as_slice(),
        leaf_der.as_slice(),
    ];
    let identity_artifact = verify_certificate_delivery_artifact_at(
        &chain,
        signed.certificate_sha256(),
        &verified,
        leaf.validity.not_before,
    )
    .expect("OpenSSL leaf must bind to the verified request and chain");
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &chain,
        signed.certificate_sha256(),
        &verified,
        &requested_extensions,
        leaf.validity.not_before,
    )
    .expect("OpenSSL leaf must bind to CSR extensions");
    assert_eq!(artifact.leaf_serial_number(), signed.serial_number());

    let not_before = artifact.leaf_not_before();
    let not_after = artifact.leaf_not_after();
    let unbound = VerifiedCertificateIssuance {
        sign_request: &sign_request,
        verified_request: &verified,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        signed: &signed,
        artifact: &identity_artifact,
        not_before,
        not_after,
    };
    let unbound_error = submit_verified_certificate_issuance(&pool, &unbound)
        .await
        .expect_err("identity-only artifact must not enter external issuance");
    assert!(matches!(
        unbound_error,
        CertificateIssuanceError::CertificateArtifactMismatch("extensions")
    ));
    assert_order_pending(&pool, &order.id).await?;

    let mismatch = CertificateSignResult::new("wrong-serial", signed.certificate_sha256())?;
    let mismatch_input = VerifiedCertificateIssuance {
        sign_request: &sign_request,
        verified_request: &verified,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        signed: &mismatch,
        artifact: &artifact,
        not_before,
        not_after,
    };
    let error = submit_verified_certificate_issuance(&pool, &mismatch_input)
        .await
        .expect_err("serial mismatch must fail before database write");
    assert!(matches!(
        error,
        CertificateIssuanceError::CertificateArtifactMismatch("serial_number")
    ));
    assert_order_pending(&pool, &order.id).await?;

    let validity_mismatch_input = VerifiedCertificateIssuance {
        sign_request: &sign_request,
        verified_request: &verified,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        signed: &signed,
        artifact: &artifact,
        not_before: not_before + ChronoDuration::seconds(1),
        not_after,
    };
    let validity_mismatch = submit_verified_certificate_issuance(&pool, &validity_mismatch_input)
        .await
        .expect_err("metadata validity must match the signed leaf");
    assert!(matches!(
        validity_mismatch,
        CertificateIssuanceError::CertificateArtifactMismatch("validity")
    ));
    assert_order_pending(&pool, &order.id).await?;

    sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
        .bind(&provider.id)
        .execute(&pool)
        .await?;
    let disabled_input = VerifiedCertificateIssuance {
        sign_request: &sign_request,
        verified_request: &verified,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        signed: &signed,
        artifact: &artifact,
        not_before,
        not_after,
    };
    let disabled = submit_verified_certificate_issuance(&pool, &disabled_input)
        .await
        .expect_err("disabled external provider must fail closed");
    assert!(matches!(
        disabled,
        CertificateIssuanceError::Database(error)
            if error
                .to_string()
                .contains("private_ca_issuance_order_binding_mismatch:issuer_provider")
    ));
    assert_order_pending(&pool, &order.id).await?;
    sqlx::query("UPDATE issuer_providers SET status = 'enabled' WHERE id = $1")
        .bind(&provider.id)
        .execute(&pool)
        .await?;

    let issuance = ComposedIssuance {
        sign_request: &sign_request,
        policy: &policy,
        csr_der: &csr_der,
        chain: &chain,
        signed: &signed,
        not_before,
        not_after,
    };
    let first = submit_composed_issuance(&pool, &issuance).await?;
    assert_eq!(first.status, "issued");
    assert_eq!(first.order_id, order.id);
    assert_eq!(first.serial_number, signed.serial_number());
    assert_eq!(first.certificate_sha256, signed.certificate_sha256());
    let replay = submit_composed_issuance(&pool, &issuance).await?;
    assert_eq!(replay.id, first.id);
    assert_order_issued_once(&pool, &order.id).await?;
    Ok(())
}

async fn assert_order_pending(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "pending");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, 0);
    Ok(())
}

async fn assert_order_issued_once(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "issued");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, 1);
    Ok(())
}

struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    fn new() -> Self {
        let token = Uuid::new_v4().simple().to_string();
        let directory =
            std::env::temp_dir().join(format!("klo-pg-{}-{}", std::process::id(), &token[..12]));
        fs::create_dir(&directory).expect("temporary fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("temporary fixture directory must be private");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate_root(&self) -> (PathBuf, PathBuf) {
        let key = self.path("root.key.pem");
        let certificate = self.path("root.crt.pem");
        run_openssl(
            "generate root CA",
            vec![
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "7",
                "-subj",
                "/C=US/O=Keylo Test/CN=Keylo Test Root CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&certificate),
            ],
        );
        (certificate, key)
    }

    fn generate_intermediate(&self, root_certificate: &Path, root_key: &Path) -> PathBuf {
        let key = self.path("intermediate.key.pem");
        let csr = self.path("intermediate.csr.pem");
        let certificate = self.path("intermediate.crt.pem");
        let extensions = self.path("intermediate.extensions");
        write_file(
            &extensions,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        );
        run_openssl(
            "generate intermediate CSR",
            vec![
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/C=US/O=Keylo Test/CN=Keylo Test Intermediate",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&csr),
            ],
        );
        run_openssl(
            "sign intermediate certificate",
            vec![
                "x509",
                "-req",
                "-in",
                &path_arg(&csr),
                "-CA",
                &path_arg(root_certificate),
                "-CAkey",
                &path_arg(root_key),
                "-CAcreateserial",
                "-days",
                "6",
                "-sha256",
                "-extfile",
                &path_arg(&extensions),
                "-out",
                &path_arg(&certificate),
            ],
        );
        certificate
    }

    fn generate_leaf_csr_der(&self) -> PathBuf {
        let key = self.path("leaf.key.pem");
        let csr = self.path("leaf.csr.pem");
        run_openssl(
            "generate leaf CSR",
            vec![
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/C=US/O=Keylo Test/CN=keylo-csr-fixture.example.test",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                "subjectAltName=DNS:keylo-csr-fixture.example.test,IP:192.0.2.10",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&csr),
            ],
        );
        self.convert_to_der("leaf.csr.der", &csr, true)
    }

    fn convert_to_der(&self, name: &str, input: &Path, csr: bool) -> PathBuf {
        let output = self.path(name);
        run_openssl(
            "convert public material to DER",
            vec![
                if csr { "req" } else { "x509" },
                "-in",
                &path_arg(input),
                "-outform",
                "DER",
                "-out",
                &path_arg(&output),
            ],
        );
        output
    }
}

impl Drop for OpenSslFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct SpawnedSigner {
    process: Option<Child>,
    socket_path: PathBuf,
}

impl SpawnedSigner {
    async fn start(
        socket_path: &Path,
        csr: &Path,
        issuer_certificate: &Path,
        issuer_key: &Path,
        request: &CertificateSignRequest,
        output_der: &Path,
    ) -> io::Result<Self> {
        let mut process = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_signer_process"))
            .arg(socket_path)
            .arg(csr)
            .arg(issuer_certificate)
            .arg(issuer_key)
            .arg(request.trust_domain())
            .arg(request.profile_id())
            .arg(request.order_id())
            .arg(output_der)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Err(error) = wait_for_socket(&mut process, socket_path).await {
            let _ = process.start_kill();
            let output = process.wait_with_output().await.ok();
            let stderr = output
                .as_ref()
                .map(|value| String::from_utf8_lossy(&value.stderr).into_owned())
                .unwrap_or_default();
            return Err(io::Error::other(format!(
                "OpenSSL signer did not publish its socket: {error}; stderr: {stderr}"
            )));
        }
        Ok(Self {
            process: Some(process),
            socket_path: socket_path.to_owned(),
        })
    }
}

impl Drop for SpawnedSigner {
    fn drop(&mut self) {
        if let Some(process) = self.process.as_mut() {
            let _ = process.start_kill();
        }
    }
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "OpenSSL signer exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "OpenSSL signer socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

fn write_file(path: &Path, contents: &str) {
    fs::write(path, contents).expect("OpenSSL extension file must be written");
}

fn run_openssl(operation: &str, arguments: Vec<&str>) {
    let status = std::process::Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}
