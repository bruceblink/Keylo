#![cfg(unix)]

//! PostgreSQL 17 failure and transaction checks for protected certificate issuance.

use std::{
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
        verify_certificate_delivery_artifact_for_request_extensions_at, VerifiedCertificateArtifact,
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
    private_ca_signer_client::PrivateCaSignerClient,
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

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";
const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct FailureContext {
    order_id: String,
    profile_id: String,
    enrollment_id: String,
    provider_id: String,
    request: CertificateSignRequest,
    verified: VerifiedCertificateRequest,
    policy: CertificateRequestPolicy,
    extensions: CsrRequestedExtensions,
    artifact: VerifiedCertificateArtifact,
}

#[derive(Clone)]
struct MetadataSigner(CertificateSignResult);

impl RestrictedCertificateSigner for MetadataSigner {
    fn sign(
        &self,
        _request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        Ok(self.0.clone())
    }
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn verified() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
}

fn extensions() -> CsrRequestedExtensions {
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

fn artifact() -> VerifiedCertificateArtifact {
    let request = verified();
    verify_certificate_delivery_artifact_for_request_extensions_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &request,
        &extensions(),
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000).expect("valid fixture time"),
    )
    .expect("fixture artifact must verify")
}

async fn context(pool: &PgPool, suffix: &str) -> anyhow::Result<FailureContext> {
    context_with_provider(pool, suffix, true).await
}

async fn context_without_provider(pool: &PgPool, suffix: &str) -> anyhow::Result<FailureContext> {
    context_with_provider(pool, suffix, false).await
}

async fn context_with_provider(
    pool: &PgPool,
    suffix: &str,
    include_provider: bool,
) -> anyhow::Result<FailureContext> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("signer-failure-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "signer-failure-server",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("profile must activate")?;
    let provider = if include_provider {
        Some(
            db::register_issuer_provider(
                pool,
                RegisterIssuerProviderParams {
                    trust_domain_id: &domain.id,
                    name: "signer-failure-external",
                    provider_type: "external",
                    endpoint: Some("https://issuer.invalid"),
                },
            )
            .await?,
        )
    } else {
        None
    };
    let request = verified();
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: provider.as_ref().map(|provider| provider.id.as_str()),
            subject: request.subject(),
            idempotency_key: &format!("signer-failure-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: request.request_sha256(),
            idempotency_key: &format!("signer-failure-order-{suffix}"),
        },
    )
    .await?;
    let sign_request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        request.subject(),
        request.public_key_sha256(),
    )?;
    let profile_id = profile.id.clone();
    Ok(FailureContext {
        order_id: order.id,
        profile_id,
        enrollment_id: enrollment.id,
        provider_id: provider.map(|provider| provider.id).unwrap_or_default(),
        request: sign_request,
        verified: request,
        policy: CertificateRequestPolicy::for_profile(
            &domain.name,
            &profile.id,
            ProfileType::Server,
            3_000_000,
        ),
        extensions: extensions(),
        artifact: artifact(),
    })
}

fn socket_path() -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "keylo-t542-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("socket directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("socket directory must be private");
    (root.clone(), root.join("signer.sock"))
}

async fn submit(
    pool: &PgPool,
    context: &FailureContext,
) -> anyhow::Result<Result<keylo::models::IssuedCertificate, PrivateCaSignerIssuanceError>> {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).context("signer socket must bind")?);
    let server_listener = Arc::clone(&listener);
    let signer_result = CertificateSignResult::new(
        context.artifact.leaf_serial_number(),
        context.artifact.metadata().leaf_sha256(),
    )?;
    let server = tokio::spawn(async move {
        serve_one(&server_listener, Arc::new(MetadataSigner(signer_result))).await
    });
    let client =
        PrivateCaSignerClient::new_with_peer_uid(socket.clone(), Duration::from_secs(2), uid());
    let input = CertificateSignerIssuance {
        sign_request: &context.request,
        verified_request: &context.verified,
        policy: &context.policy,
        requested_extensions: &context.extensions,
        expected_spiffe_uri: None,
        artifact: &context.artifact,
        not_before: context.artifact.leaf_not_before(),
        not_after: context.artifact.leaf_not_after(),
        client: &client,
    };
    let outcome = submit_verified_certificate_issuance_with_signer_client(pool, &input).await;
    server
        .await
        .context("signer task must join")?
        .context("signer request must succeed")?;
    drop(listener);
    if socket.exists() {
        fs::remove_file(&socket).context("socket must be removable")?;
    }
    fs::remove_dir(root).context("socket directory must be removable")?;
    Ok(outcome)
}

// Forward PostgreSQL backend frames until the server confirms COMMIT. The
// COMMIT and ReadyForQuery frames are intentionally withheld from SQLx.
async fn forward_until_commit(
    mut backend: tokio::net::tcp::OwnedReadHalf,
    mut frontend: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        let tag = backend.read_u8().await?;
        let length = backend.read_u32().await?;
        if !(4..=1024 * 1024).contains(&length) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid PostgreSQL backend frame length",
            ));
        }
        let mut payload = vec![0; (length - 4) as usize];
        backend.read_exact(&mut payload).await?;
        if tag == b'C' && payload.as_slice() == b"COMMIT\0" {
            return Ok(());
        }
        frontend.write_u8(tag).await?;
        frontend.write_u32(length).await?;
        frontend.write_all(&payload).await?;
    }
}

async fn drop_first_commit_ack(
    client: tokio::net::TcpStream,
    server: tokio::net::TcpStream,
) -> std::io::Result<()> {
    let (mut from_client, to_client) = client.into_split();
    let (from_server, mut to_server) = server.into_split();
    tokio::select! {
        result = forward_until_commit(from_server, to_client) => result,
        result = tokio::io::copy(&mut from_client, &mut to_server) => {
            result?;
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client disconnected before PostgreSQL confirmed COMMIT",
            ))
        }
    }
}

// The first connection loses its COMMIT acknowledgement. Subsequent
// connections are healthy, so an explicit replay can reach the database.
async fn commit_ack_fault_proxy(
    listener: tokio::net::TcpListener,
    upstream_host: &str,
    upstream_port: u16,
    dropped: tokio::sync::oneshot::Sender<()>,
) -> std::io::Result<()> {
    use tokio::net::TcpStream;

    let (client, _) = listener.accept().await?;
    let server = TcpStream::connect((upstream_host, upstream_port)).await?;
    drop_first_commit_ack(client, server).await?;
    dropped.send(()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "COMMIT fault observer disappeared",
        )
    })?;

    loop {
        let (mut client, _) = listener.accept().await?;
        let mut server = TcpStream::connect((upstream_host, upstream_port)).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    }
}

async fn assert_pending(pool: &PgPool, order_id: &str) -> anyhow::Result<()> {
    let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
        .bind(order_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(status, "pending");
    let issued: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(issued, 0);
    let audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued' AND detail LIKE $1").bind(format!("%order_id={order_id}%")).fetch_one(pool).await?;
    assert_eq!(audits, 0);
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn signer_external_issuance_lost_commit_ack_returns_unknown_database_error(
) -> anyhow::Result<()> {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
    use tokio::{net::TcpListener, sync::oneshot};

    let (maintenance_url, database_name, observer) = fresh_database().await?;
    let result = async {
        db::run_migrations(&observer).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&observer)
            .await?;
        let context = context(&observer, &Uuid::new_v4().simple().to_string()).await?;

        let mut database_url = url::Url::parse(&maintenance_url)?;
        database_url.set_path(&format!("/{database_name}"));
        let options: PgConnectOptions = database_url.as_str().parse()?;
        let upstream_host = options.get_host().to_owned();
        let upstream_port = options.get_port();
        anyhow::ensure!(
            matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
            "plaintext PostgreSQL fault proxy requires an isolated loopback database"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_port = listener.local_addr()?.port();
        let proxy_options = options
            .host("127.0.0.1")
            .port(proxy_port)
            .ssl_mode(PgSslMode::Disable);
        let (dropped_tx, dropped_rx) = oneshot::channel();

        let exercise = async {
            let fault_pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect_with(proxy_options)
                .await?;
            let outcome = submit(&fault_pool, &context).await?;
            dropped_rx
                .await
                .map_err(|_| anyhow::anyhow!("proxy must observe PostgreSQL COMMIT"))?;
            let error = outcome
                .expect_err("lost COMMIT acknowledgement must be reported as an error");
            assert!(matches!(
                error,
                PrivateCaSignerIssuanceError::Submission(CertificateIssuanceError::Database(_))
            ));

            let status: String = sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1").bind(&context.order_id).fetch_one(&observer).await?;
            let issued_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1").bind(&context.order_id).fetch_one(&observer).await?;
            let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued' AND detail LIKE $1").bind(format!("%order_id={}%", context.order_id)).fetch_one(&observer).await?;
            assert!(matches!(status.as_str(), "pending" | "issued"));
            assert!(matches!(issued_count, 0 | 1));
            assert!(matches!(audit_count, 0 | 1));
            assert_eq!(issued_count, audit_count);
            if status == "issued" {
                let issued_id: String = sqlx::query_scalar("SELECT id FROM issued_certificates WHERE order_id = $1").bind(&context.order_id).fetch_one(&observer).await?;
                let replay = submit(&fault_pool, &context)
                    .await?
                    .expect("explicit exact replay must recover on a healthy connection");
                assert_eq!(replay.id, issued_id);
                let replay_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued' AND detail LIKE $1").bind(format!("%order_id={}%", context.order_id)).fetch_one(&observer).await?;
                assert_eq!(replay_audits, 1);
            }
            fault_pool.close().await;
            Ok::<(), anyhow::Error>(())
        };

        let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::select! {
                result = exercise => result?,
                result = proxy => anyhow::bail!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("COMMIT acknowledgement loss must be bounded"))??;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    observer.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}

fn assert_submission(
    result: Result<keylo::models::IssuedCertificate, PrivateCaSignerIssuanceError>,
) {
    let error = result.expect_err("failure must reject issuance");
    assert_eq!(error.code(), "private_ca_signer_issuance_submission");
    assert!(!error.is_retryable());
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn signer_client_failure_and_transaction_matrix() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;

        let disabled = context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
            .bind(&disabled.provider_id)
            .execute(&pool)
            .await?;
        assert_submission(submit(&pool, &disabled).await?);
        assert_pending(&pool, &disabled.order_id).await?;

        let retired = context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        sqlx::query("UPDATE certificate_profiles SET status = 'retired' WHERE id = $1")
            .bind(&retired.profile_id)
            .execute(&pool)
            .await?;
        assert_submission(submit(&pool, &retired).await?);
        assert_pending(&pool, &retired.order_id).await?;

        let rejected = context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        sqlx::query("UPDATE certificate_enrollments SET status = 'rejected' WHERE id = $1")
            .bind(&rejected.enrollment_id)
            .execute(&pool)
            .await?;
        assert_submission(submit(&pool, &rejected).await?);
        assert_pending(&pool, &rejected.order_id).await?;

        let missing_provider =
            context_without_provider(&pool, &Uuid::new_v4().simple().to_string()).await?;
        assert_submission(submit(&pool, &missing_provider).await?);
        assert_pending(&pool, &missing_provider.order_id).await?;

        let replay = context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        let (left, right) = tokio::join!(submit(&pool, &replay), submit(&pool, &replay));
        let issued = left?.expect("first concurrent signer call must issue");
        let concurrent_replay = right?.expect("second concurrent signer call must replay");
        assert_eq!(issued.id, concurrent_replay.id);
        let mut wrong_domain = replay.clone();
        wrong_domain.request = CertificateSignRequest::new(
            "wrong.example.test",
            &replay.profile_id,
            &replay.order_id,
            replay.request.subject(),
            replay.request.public_key_sha256(),
        )?;
        wrong_domain.policy = CertificateRequestPolicy::for_profile(
            "wrong.example.test",
            &replay.profile_id,
            ProfileType::Server,
            3_000_000,
        );
        let wrong_domain_result = submit(&pool, &wrong_domain)
            .await?
            .expect_err("replay with a wrong trust domain must fail closed");
        assert_eq!(
            wrong_domain_result.code(),
            "private_ca_signer_issuance_submission"
        );
        assert!(!wrong_domain_result.is_retryable());
        let replay_result = submit(&pool, &replay)
            .await?
            .expect("exact replay must remain idempotent");
        assert_eq!(issued.id, replay_result.id);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
                .bind(&replay.order_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(count, 1);
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'private_ca.certificate.issued'
               AND detail LIKE $1",
        )
        .bind(format!("%order_id={}%", replay.order_id))
        .fetch_one(&pool)
        .await?;
        assert_eq!(audits, 1);

        let audit_failure = context(&pool, &Uuid::new_v4().simple().to_string()).await?;
        sqlx::query("DROP TABLE audit_logs").execute(&pool).await?;
        let audit_error = submit(&pool, &audit_failure)
            .await?
            .expect_err("audit insert failure must roll back issuance");
        assert_eq!(audit_error.code(), "private_ca_signer_issuance_submission");
        assert!(!audit_error.is_retryable());
        let status: String =
            sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
                .bind(&audit_failure.order_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(status, "pending");
        let audit_failure_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
                .bind(&audit_failure.order_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(audit_failure_count, 0);

        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}
