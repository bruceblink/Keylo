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
use chrono::NaiveDateTime;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, EnqueueSchedulerTaskRequest, RecordCertificateParams,
    },
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::{
        CsrRequestedExtension, CsrRequestedExtensions, VerifiedCertificateRequest,
        VerifiedCsrBasicConstraints,
    },
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_scheduler::{
        certificate_renewal_idempotency_key, enqueue_certificate_renewal_task,
    },
    private_ca_renewal_worker::{
        run_private_ca_renewal_once_with_signer_client, RenewalSignerRequestContext,
    },
    private_ca_signer::{CertificateSignResult, RestrictedCertificateSigner, SignerBoundaryError},
    private_ca_signer_client::PrivateCaSignerClient,
    private_ca_signer_ipc::{bind_private_socket, serve_one},
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
#[allow(dead_code)]
mod private_ca_renewal_support;

use private_ca_renewal_support::{drop_database, fresh_database};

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
struct StaticMetadataSigner {
    result: CertificateSignResult,
}

impl RestrictedCertificateSigner for StaticMetadataSigner {
    fn sign(
        &self,
        _request: &keylo::private_ca_signer::CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        Ok(self.result.clone())
    }
}

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/klo-renewal-worker-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private IPC directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn verified_request() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
}

fn requested_extensions() -> CsrRequestedExtensions {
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

fn artifact_and_validity(
    verified: &VerifiedCertificateRequest,
    extensions: &CsrRequestedExtensions,
) -> keylo::private_ca_certificate_delivery::VerifiedCertificateArtifact {
    verify_certificate_delivery_artifact_for_request_extensions_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        verified,
        extensions,
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("static certificate chain must produce a verified artifact")
}

async fn create_source_certificate(
    pool: &PgPool,
    suffix: &str,
    verified: &VerifiedCertificateRequest,
    artifact: &keylo::private_ca_certificate_delivery::VerifiedCertificateArtifact,
) -> anyhow::Result<(
    keylo::models::IssuedCertificate,
    CertificateRequestPolicy,
    CsrRequestedExtensions,
)> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("renewal-worker-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "renewal-worker-server",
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
        keylo::models::RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "renewal-worker-external",
            provider_type: "external",
            endpoint: Some("https://issuer.invalid"),
        },
    )
    .await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("renewal-worker-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("renewal-worker-order-{suffix}"),
        },
    )
    .await?;
    let issued = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("source-serial-{suffix}"),
            certificate_sha256: &"a".repeat(64),
            subject: verified.subject(),
            not_before: artifact.leaf_not_before(),
            not_after: artifact.leaf_not_after(),
        },
    )
    .await?;
    let policy = CertificateRequestPolicy::for_profile(
        &domain.name,
        &profile.id,
        ProfileType::Server,
        3_000_000,
    );
    Ok((issued, policy, requested_extensions()))
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_worker_signer_client_issues_and_completes_task() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;
        let as_of = NaiveDateTime::parse_from_str("2027-01-21T14:30:00", "%Y-%m-%dT%H:%M:%S")?;
        let verified = verified_request();
        let extensions = requested_extensions();
        let artifact = artifact_and_validity(&verified, &extensions);
        let (source, policy, extensions) = create_source_certificate(
            &pool,
            &Uuid::new_v4().simple().to_string(),
            &verified,
            &artifact,
        )
        .await?;
        let candidate = db::list_certificates_due_for_renewal(&pool, as_of, chrono::Duration::hours(1), 10)
            .await?
            .into_iter()
            .find(|candidate| candidate.id == source.id)
            .context("source certificate must be due for renewal")?;
        let task = enqueue_certificate_renewal_task(&pool, &candidate, "renewal-worker-acceptance").await?;
        let other = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: json!({"provider":"renewal-worker-acceptance","users":[]}),
                idempotency_key: Some("renewal-worker-other-task".to_owned()),
            },
            "renewal-worker-acceptance",
        )
        .await?;

        let (root, socket) = socket_path();
        let listener = Arc::new(bind_private_socket(&socket)?);
        let server_listener = Arc::clone(&listener);
        let signer_artifact = artifact.clone();
        let server = tokio::spawn(async move {
            serve_one(
                &server_listener,
                Arc::new(StaticMetadataSigner {
                    result: CertificateSignResult::new(
                        signer_artifact.leaf_serial_number(),
                        signer_artifact.metadata().leaf_sha256(),
                    )
                    .expect("fixture signer result must validate"),
                }),
            )
            .await
        });
        let client = PrivateCaSignerClient::new_with_peer_uid(
            socket.clone(),
            Duration::from_secs(2),
            current_uid(),
        );
        let not_before = artifact.leaf_not_before();
        let not_after = artifact.leaf_not_after();
        let context = RenewalSignerRequestContext::new(
            source.id.clone(),
            certificate_renewal_idempotency_key(&candidate),
            verified,
            policy,
            extensions,
            None,
            artifact,
            not_before,
            not_after,
        );
        let context_for_source = context.clone();
        let worker = SchedulerWorker::new(pool.clone(), "renewal-worker-acceptance", 1, 30)?;
        let report = run_private_ca_renewal_once_with_signer_client(
            &worker,
            &pool,
            &client,
            move |_input| {
                let context = context_for_source.clone();
                async move { Ok(context) }
            },
            as_of,
        )
        .await?
        .context("signer-client worker must claim one task")?;
        assert_eq!(report.task_id, task.task.id);
        assert_eq!(report.outcome, WorkerOutcome::Succeeded);
        assert!(report.persisted);
        assert!(!report.requeued);
        worker.shutdown(Duration::from_secs(1)).await;
        server.await??;
        drop(listener);
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        fs::remove_dir(root)?;

        let state = sqlx::query("SELECT status, result FROM scheduler_tasks WHERE id = $1")
            .bind(&task.task.id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(state.try_get::<String, _>("status")?, "succeeded");
        let result = state
            .try_get::<Option<serde_json::Value>, _>("result")?
            .context("worker result must be stored")?;
        assert_eq!(result["status"], "issued");
        assert_eq!(result["subject"], LEAF_SUBJECT);
        let result_keys = result
            .as_object()
            .context("worker result must be an object")?
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        assert_eq!(
            result_keys,
            [
                "certificate_id",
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
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
        assert!(!result.to_string().contains("private_key"));
        assert!(!result.to_string().contains("csr"));
        let other_state = sqlx::query("SELECT status, attempts FROM scheduler_tasks WHERE id = $1")
            .bind(&other.task.id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(other_state.try_get::<String, _>("status")?, "queued");
        assert_eq!(other_state.try_get::<i32, _>("attempts")?, 0);
        let order_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM certificate_orders WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(order_count, 2);
        let issued_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates")
            .fetch_one(&pool)
            .await?;
        assert_eq!(issued_count, 2);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_worker_requeues_when_signer_socket_is_unavailable() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;
        let as_of = NaiveDateTime::parse_from_str("2027-01-21T14:30:00", "%Y-%m-%dT%H:%M:%S")?;
        let verified = verified_request();
        let extensions = requested_extensions();
        let artifact = artifact_and_validity(&verified, &extensions);
        let (source, policy, extensions) = create_source_certificate(
            &pool,
            &Uuid::new_v4().simple().to_string(),
            &verified,
            &artifact,
        )
        .await?;
        let candidate =
            db::list_certificates_due_for_renewal(&pool, as_of, chrono::Duration::hours(1), 10)
                .await?
                .into_iter()
                .find(|candidate| candidate.id == source.id)
                .context("source certificate must be due for renewal")?;
        let task =
            enqueue_certificate_renewal_task(&pool, &candidate, "renewal-retry-test").await?;
        let (root, socket) = socket_path();
        let client = PrivateCaSignerClient::new_with_peer_uid(
            socket.clone(),
            Duration::from_secs(1),
            current_uid(),
        );
        let context = RenewalSignerRequestContext::new(
            source.id.clone(),
            certificate_renewal_idempotency_key(&candidate),
            verified,
            policy,
            extensions,
            None,
            artifact.clone(),
            artifact.leaf_not_before(),
            artifact.leaf_not_after(),
        );
        let context_for_source = context.clone();
        let worker = SchedulerWorker::new(pool.clone(), "renewal-retry-worker", 1, 30)?;
        let report = run_private_ca_renewal_once_with_signer_client(
            &worker,
            &pool,
            &client,
            move |_input| {
                let context = context_for_source.clone();
                async move { Ok(context) }
            },
            as_of,
        )
        .await?
        .context("missing signer socket task must be claimed")?;
        assert_eq!(report.task_id, task.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(report.requeued);
        assert!(matches!(report.outcome, WorkerOutcome::Failed(_)));
        worker.shutdown(Duration::from_secs(1)).await;

        let state = sqlx::query(
            "SELECT status, attempts, error_code
             FROM scheduler_tasks WHERE id = $1",
        )
        .bind(&task.task.id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(state.try_get::<String, _>("status")?, "queued");
        assert_eq!(state.try_get::<i32, _>("attempts")?, 1);
        assert_eq!(
            state.try_get::<Option<String>, _>("error_code")?,
            Some("private_ca_signer_client_connect".to_owned())
        );
        let order_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(order_count, 2, "retry must reuse one renewal order");
        let renewal_status: String = sqlx::query_scalar(
            "SELECT status FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(renewal_status, "pending");
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        fs::remove_dir(root)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_worker_marks_signer_artifact_mismatch_permanent() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;
        let as_of = NaiveDateTime::parse_from_str("2027-01-21T14:30:00", "%Y-%m-%dT%H:%M:%S")?;
        let verified = verified_request();
        let extensions = requested_extensions();
        let artifact = artifact_and_validity(&verified, &extensions);
        let (source, policy, extensions) = create_source_certificate(
            &pool,
            &Uuid::new_v4().simple().to_string(),
            &verified,
            &artifact,
        )
        .await?;
        let candidate =
            db::list_certificates_due_for_renewal(&pool, as_of, chrono::Duration::hours(1), 10)
                .await?
                .into_iter()
                .find(|candidate| candidate.id == source.id)
                .context("source certificate must be due for renewal")?;
        let task =
            enqueue_certificate_renewal_task(&pool, &candidate, "renewal-permanent-test").await?;
        let (root, socket) = socket_path();
        let listener = Arc::new(bind_private_socket(&socket)?);
        let server_listener = Arc::clone(&listener);
        let signer = tokio::spawn(async move {
            serve_one(
                &server_listener,
                Arc::new(StaticMetadataSigner {
                    result: CertificateSignResult::new(
                        "wrong-renewal-serial",
                        artifact_and_validity(&verified_request(), &requested_extensions())
                            .metadata()
                            .leaf_sha256(),
                    )
                    .expect("mismatched signer result must validate its own metadata"),
                }),
            )
            .await
        });
        let client = PrivateCaSignerClient::new_with_peer_uid(
            socket.clone(),
            Duration::from_secs(1),
            current_uid(),
        );
        let context = RenewalSignerRequestContext::new(
            source.id.clone(),
            certificate_renewal_idempotency_key(&candidate),
            verified,
            policy,
            extensions,
            None,
            artifact.clone(),
            artifact.leaf_not_before(),
            artifact.leaf_not_after(),
        );
        let context_for_source = context.clone();
        let worker = SchedulerWorker::new(pool.clone(), "renewal-permanent-worker", 1, 30)?;
        let report = run_private_ca_renewal_once_with_signer_client(
            &worker,
            &pool,
            &client,
            move |_input| {
                let context = context_for_source.clone();
                async move { Ok(context) }
            },
            as_of,
        )
        .await?
        .context("permanent mismatch task must be claimed")?;
        assert_eq!(report.task_id, task.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(!report.requeued);
        assert!(matches!(report.outcome, WorkerOutcome::Failed(_)));
        worker.shutdown(Duration::from_secs(1)).await;
        signer.await??;
        drop(listener);

        let state = sqlx::query(
            "SELECT status, attempts, error_code
             FROM scheduler_tasks WHERE id = $1",
        )
        .bind(&task.task.id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(state.try_get::<String, _>("status")?, "failed");
        assert_eq!(state.try_get::<i32, _>("attempts")?, 1);
        assert_eq!(
            state.try_get::<Option<String>, _>("error_code")?,
            Some("private_ca_signer_issuance_artifact".to_owned())
        );
        let order_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(order_count, 2);
        let renewal_status: String = sqlx::query_scalar(
            "SELECT status FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(renewal_status, "pending");
        let issued_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            issued_count, 1,
            "permanent mismatch must not issue renewal metadata"
        );
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        fs::remove_dir(root)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}
