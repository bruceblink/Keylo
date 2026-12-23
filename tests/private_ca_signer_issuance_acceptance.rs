#![cfg(unix)]

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::Context;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams,
    },
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_at,
        verify_certificate_delivery_artifact_for_request_extensions_at,
        VerifiedCertificateArtifact,
    },
    private_ca_csr::{
        CsrRequestedExtension, CsrRequestedExtensions, VerifiedCertificateRequest,
        VerifiedCsrBasicConstraints,
    },
    private_ca_issuance::CertificateIssuanceError,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{
        CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner,
        SignerBoundaryError,
    },
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_execution::{
        submit_verified_certificate_issuance_with_signer_client, CertificateSignerIssuance,
        PrivateCaSignerIssuanceError,
    },
    private_ca_signer_ipc::{bind_private_socket, serve_one},
};
use sqlx::PgPool;
use uuid::Uuid;

#[path = "support/private_ca_crl.rs"]
#[allow(dead_code)]
mod private_ca_support;

use private_ca_support::{drop_database, fresh_database};
use sqlx::postgres::PgPoolOptions;

pub const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
pub const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
pub const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
pub const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
pub const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
pub const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";
pub const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/klo-se-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private IPC directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

pub fn request(subject: &str, digest: &str) -> CertificateSignRequest {
    CertificateSignRequest::new("example.test", "machine-v1", "order-1", subject, digest)
        .expect("test signer request must validate")
}

pub fn verified(subject: &str, digest: &str) -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: subject.to_owned(),
        public_key_sha256: digest.to_owned(),
        request_sha256: "aa".repeat(32),
    }
}

pub fn current_uid() -> u32 {
    // The client check compares the OS-provided effective UID with the peer
    // credentials returned by the Unix socket API.
    unsafe { libc::geteuid() }
}

pub fn fixture_verified_request() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
}

pub fn fixture_artifact() -> VerifiedCertificateArtifact {
    let verified = fixture_verified_request();
    verify_certificate_delivery_artifact_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &verified,
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("static certificate chain must produce a verified artifact")
}

pub fn fixture_extensions() -> CsrRequestedExtensions {
    CsrRequestedExtensions {
        extensions: vec![
            CsrRequestedExtension {
                oid: "2.5.29.17".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.37".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.15".to_owned(),
                critical: true,
            },
            CsrRequestedExtension {
                oid: "2.5.29.19".to_owned(),
                critical: true,
            },
        ],
        dns_names: vec!["leaf.chain.test".to_owned()],
        ip_addresses: Vec::new(),
        uri_sans: Vec::new(),
        eku: vec!["serverauth".to_owned()],
        key_usage: vec!["digitalsignature".to_owned(), "keyencipherment".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        }),
    }
}

pub fn fixture_artifact_with_extensions() -> VerifiedCertificateArtifact {
    let verified = fixture_verified_request();
    verify_certificate_delivery_artifact_for_request_extensions_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &verified,
        &fixture_extensions(),
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("static certificate chain and extension metadata must verify")
}

#[derive(Clone)]
pub struct StaticMetadataSigner {
    pub result: CertificateSignResult,
}

impl RestrictedCertificateSigner for StaticMetadataSigner {
    fn sign(
        &self,
        _request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        Ok(self.result.clone())
    }
}

pub fn fixture_signer_result(artifact: &VerifiedCertificateArtifact) -> CertificateSignResult {
    CertificateSignResult::new(
        artifact.leaf_serial_number(),
        artifact.metadata().leaf_sha256(),
    )
    .expect("fixture metadata must form a signer result")
}

pub fn unavailable_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_signer_execution")
        .expect("test PostgreSQL URL must parse")
}

struct AcceptanceContext {
    order: keylo::models::CertificateOrder,
    sign_request: CertificateSignRequest,
    verified_request: VerifiedCertificateRequest,
    policy: CertificateRequestPolicy,
    requested_extensions: CsrRequestedExtensions,
    artifact: VerifiedCertificateArtifact,
}

async fn create_acceptance_context(
    pool: &PgPool,
    suffix: &str,
) -> anyhow::Result<AcceptanceContext> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("signer-client-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "signer-client-server",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("certificate profile must activate")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "signer-client-external",
            provider_type: "external",
            endpoint: Some("https://issuer.invalid"),
        },
    )
    .await?;
    let verified_request = fixture_verified_request();
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified_request.subject(),
            idempotency_key: &format!("signer-client-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified_request.request_sha256(),
            idempotency_key: &format!("signer-client-order-{suffix}"),
        },
    )
    .await?;
    let sign_request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified_request.subject(),
        verified_request.public_key_sha256(),
    )?;
    let policy = CertificateRequestPolicy::for_profile(
        &domain.name,
        &profile.id,
        ProfileType::Server,
        3_000_000,
    );
    let requested_extensions = fixture_extensions();
    let artifact = fixture_artifact_with_extensions();
    Ok(AcceptanceContext {
        order,
        sign_request,
        verified_request,
        policy,
        requested_extensions,
        artifact,
    })
}

async fn submit_over_private_socket(
    pool: &PgPool,
    context: &AcceptanceContext,
    result: CertificateSignResult,
    expected_uid: u32,
) -> anyhow::Result<Result<keylo::models::IssuedCertificate, PrivateCaSignerIssuanceError>> {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).context("signer socket must bind")?);
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(&server_listener, Arc::new(StaticMetadataSigner { result })).await
    });
    let client = PrivateCaSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(2),
        expected_uid,
    );
    let input = CertificateSignerIssuance {
        sign_request: &context.sign_request,
        verified_request: &context.verified_request,
        policy: &context.policy,
        requested_extensions: &context.requested_extensions,
        expected_spiffe_uri: None,
        artifact: &context.artifact,
        not_before: context.artifact.leaf_not_before(),
        not_after: context.artifact.leaf_not_after(),
        client: &client,
    };
    let outcome = submit_verified_certificate_issuance_with_signer_client(pool, &input).await;
    let server_result = server.await.context("signer server task must join")?;
    drop(listener);
    if socket.exists() {
        fs::remove_file(&socket).context("signer socket must be removable")?;
    }
    fs::remove_dir(root).context("signer socket directory must be removable")?;
    if expected_uid == current_uid() {
        server_result.context("signer server request must succeed")?;
    }
    Ok(outcome)
}

async fn assert_order_pending(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "pending");
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(rows, 0);
    Ok(())
}

async fn assert_order_issued_once(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "issued");
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(rows, 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn signer_client_external_issuance_acceptance() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;
        let migration_status = db::migration_status(&pool).await?;
        assert!(
            migration_status.current,
            "fresh DB must have current migrations"
        );

        let artifact = fixture_artifact_with_extensions();
        let matching_result = fixture_signer_result(&artifact);
        let success =
            create_acceptance_context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        assert_order_pending(&pool, &success.order.id).await?;
        let issued =
            submit_over_private_socket(&pool, &success, matching_result.clone(), current_uid())
                .await?
                .context("matching signer metadata must issue")?;
        assert_eq!(issued.status, "issued");
        assert_eq!(issued.order_id, success.order.id);
        assert_eq!(issued.serial_number, artifact.leaf_serial_number());
        assert_eq!(issued.certificate_sha256, LEAF_SHA256);
        assert_order_issued_once(&pool, &success.order.id).await?;

        let replay = submit_over_private_socket(&pool, &success, matching_result, current_uid())
            .await?
            .context("exact signer metadata replay must succeed")?;
        assert_eq!(replay.id, issued.id);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'private_ca.certificate.issued'
               AND detail LIKE $1",
        )
        .bind(format!("%order_id={}%", success.order.id))
        .fetch_one(&pool)
        .await?;
        assert_eq!(
            audit_count, 1,
            "exact replay must not add a second audit event"
        );

        let public_keys = serde_json::to_value(&issued)?
            .as_object()
            .context("issued metadata must serialize as an object")?
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        assert_eq!(
            public_keys,
            [
                "id",
                "tenant_id",
                "organization_id",
                "order_id",
                "trust_domain_id",
                "profile_id",
                "serial_number",
                "certificate_sha256",
                "subject",
                "status",
                "not_before",
                "not_after",
                "created_at",
                "updated_at",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
        for forbidden_key in ["der", "pem", "csr", "private_key", "signing_material"] {
            assert!(
                !public_keys.contains(forbidden_key),
                "forbidden public metadata key must be absent: {forbidden_key}"
            );
        }

        let serial_mismatch =
            create_acceptance_context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        let serial_result =
            CertificateSignResult::new("wrong-serial", artifact.metadata().leaf_sha256())?;
        let serial_error =
            submit_over_private_socket(&pool, &serial_mismatch, serial_result, current_uid())
                .await?
                .expect_err("serial mismatch must fail before database write");
        assert!(matches!(
            serial_error,
            PrivateCaSignerIssuanceError::Artifact(
                CertificateIssuanceError::CertificateArtifactMismatch("serial_number")
            )
        ));
        assert!(!serial_error.is_retryable());
        assert_order_pending(&pool, &serial_mismatch.order.id).await?;

        let digest_mismatch =
            create_acceptance_context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        let digest_result =
            CertificateSignResult::new(artifact.leaf_serial_number(), &"f".repeat(64))?;
        let digest_error =
            submit_over_private_socket(&pool, &digest_mismatch, digest_result, current_uid())
                .await?
                .expect_err("digest mismatch must fail before database write");
        assert!(matches!(
            digest_error,
            PrivateCaSignerIssuanceError::Artifact(
                CertificateIssuanceError::CertificateArtifactMismatch("certificate_sha256")
            )
        ));
        assert!(!digest_error.is_retryable());
        assert_order_pending(&pool, &digest_mismatch.order.id).await?;

        let wrong_peer =
            create_acceptance_context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        let wrong_uid = current_uid().wrapping_add(1);
        let wrong_peer_error = submit_over_private_socket(
            &pool,
            &wrong_peer,
            fixture_signer_result(&artifact),
            wrong_uid,
        )
        .await?
        .expect_err("wrong signer peer UID must fail permanently");
        assert!(matches!(
            wrong_peer_error,
            PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Protocol(_))
        ));
        assert_eq!(wrong_peer_error.code(), "private_ca_signer_client_protocol");
        assert!(!wrong_peer_error.is_retryable());
        assert_order_pending(&pool, &wrong_peer.order.id).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}
