//! Persistent scheduler worker acceptance for CRL refresh tasks.
//!
//! The ignored test uses PostgreSQL 17 and proves that a dedicated CRL worker
//! claims only its task type, verifies the supplied public artifact, and
//! persists public metadata through the generic worker completion path.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, EnqueueSchedulerTaskRequest, RecordCertificateParams,
        RegisterIssuerProviderParams,
    },
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_freshness::{CrlFreshnessError, CrlFreshnessPolicy},
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, enqueue_private_ca_crl_refresh_task,
        PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
    },
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_worker::{
        run_private_ca_crl_refresh_once, run_private_ca_crl_refresh_once_with_freshness,
        source_failure, CrlRefreshArtifactInput,
    },
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[cfg(unix)]
use std::{
    fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration as StdDuration,
};

#[cfg(unix)]
use keylo::{
    models::CertificateRevocationListSnapshot,
    private_ca_crl_signer_client::PrivateCaCrlSignerClient,
    private_ca_crl_signer_ipc::{
        bind_private_socket, CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponder,
        CrlSignerIpcResponse,
    },
    private_ca_crl_worker::run_private_ca_crl_refresh_once_with_signer_client_with_freshness,
};

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

#[cfg(unix)]
#[test]
fn signer_client_freshness_failure_classes_are_stable() {
    let connect = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClientError::Connect(
        CrlSignerIpcError::Connect(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing signer socket",
        )),
    );
    assert!(connect.is_retryable());

    let protocol = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClientError::Protocol(
        CrlSignerIpcError::FrameTooLarge,
    );
    assert!(!protocol.is_retryable());
    assert_eq!(
        CrlFreshnessError::Stale.code(),
        keylo::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE
    );
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn crl_worker_claims_only_refresh_and_persists_public_result() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let (domain_id, profile_id, provider_id) = ca_context(&pool, &suffix).await?;
        let certificate = issue(&pool, &domain_id, &profile_id, &provider_id, &suffix).await?;
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &certificate.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .context("certificate must be revoked")?;

        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_id).await?;
        let input = build_private_ca_crl_refresh_task_input(&snapshot)?;
        let artifact = verify_private_ca_crl_artifact_with_issuer(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
        )?;
        let signer_result = CrlSignerResult::new(
            artifact.artifact_sha256(),
            artifact.snapshot_sha256(),
            &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
            artifact.snapshot_entry_count(),
            artifact.metadata().clone(),
        )?;
        let source_input = CrlRefreshArtifactInput::new(
            SIGNED_CRL_DER.to_vec(),
            SIGNED_CRL_ISSUER_DER.to_vec(),
            signer_result.clone(),
        )?;

        let other = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: serde_json::json!({"provider":"crl-worker-test","users":[]}),
                idempotency_key: Some("crl-worker-other-task".to_owned()),
            },
            "crl-worker-test",
        )
        .await?;
        let refresh =
            enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "crl-worker-test").await?;

        let worker = SchedulerWorker::new(pool.clone(), "crl-worker", 1, 30)?;
        let first_source = {
            let source_input = source_input.clone();
            move |_task_input: Value| {
                let source_input = source_input.clone();
                async move { Ok(source_input) }
            }
        };
        let report = run_private_ca_crl_refresh_once(&worker, &pool, first_source)
            .await?
            .context("CRL worker must claim one refresh task")?;
        assert_eq!(report.task_id, refresh.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(!report.requeued);
        assert_eq!(report.outcome, WorkerOutcome::Succeeded);

        let refresh_state = read_task_state(&pool, &refresh.task.id).await?;
        assert_eq!(refresh_state.0, "succeeded");
        assert_eq!(refresh_state.1, 1);
        let result = refresh_state.2.context("CRL result must be stored")?;
        let keys = result
            .as_object()
            .context("CRL result must be an object")?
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
        assert_eq!(claim.0, "crl-worker");
        assert_eq!(claim.1, 1);
        assert_eq!(claim.2, "succeeded");
        assert_eq!(claim.3, 1);

        let failed = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
                input: input.clone(),
                idempotency_key: Some("crl-worker-source-failure".to_owned()),
            },
            "crl-worker-test",
        )
        .await?;
        let failure_source =
            |_task_input: Value| async { Err(source_failure("crl_source_unavailable", false)) };
        let failure_report = run_private_ca_crl_refresh_once(&worker, &pool, failure_source)
            .await?
            .context("source failure task must be claimed")?;
        assert_eq!(failure_report.task_id, failed.task.id);
        assert_eq!(
            failure_report.outcome,
            WorkerOutcome::Failed(keylo::scheduler_runtime::WorkerFailure::permanent(
                "crl_source_unavailable"
            ))
        );
        assert!(failure_report.persisted);

        let freshness_task = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
                input: input.clone(),
                idempotency_key: Some("crl-worker-freshness-failure".to_owned()),
            },
            "crl-worker-test",
        )
        .await?;
        let stale_as_of = source_input.signer_result().metadata().this_update + 2;
        let freshness_source = {
            let source_input = source_input.clone();
            move |_task_input: Value| {
                let source_input = source_input.clone();
                async move { Ok(source_input) }
            }
        };
        let freshness_report = run_private_ca_crl_refresh_once_with_freshness(
            &worker,
            &pool,
            freshness_source,
            stale_as_of,
            CrlFreshnessPolicy::new(1, i64::MAX)?,
        )
        .await?
        .context("freshness task must be claimed")?;
        assert_eq!(freshness_report.task_id, freshness_task.task.id);
        assert_eq!(
            freshness_report.outcome,
            WorkerOutcome::Failed(keylo::scheduler_runtime::WorkerFailure::permanent(
                keylo::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE,
            ))
        );
        assert!(freshness_report.persisted);
        let freshness_state = read_task_state(&pool, &freshness_task.task.id).await?;
        assert_eq!(freshness_state.0, "failed");
        worker.shutdown(std::time::Duration::from_secs(1)).await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn crl_worker_with_signer_client_claims_and_persists_public_result() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let (domain_id, profile_id, provider_id) = ca_context(&pool, &suffix).await?;
        let certificate = issue(&pool, &domain_id, &profile_id, &provider_id, &suffix).await?;
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &certificate.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .context("certificate must be revoked")?;

        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_id).await?;
        let other = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: serde_json::json!({"provider":"crl-signer-worker-test","users":[]}),
                idempotency_key: Some("crl-signer-worker-other-task".to_owned()),
            },
            "crl-signer-worker-test",
        )
        .await?;
        let refresh =
            enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "crl-signer-worker-test").await?;

        let (socket_root, socket) = signer_socket_path();
        let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
        let server_listener = Arc::clone(&listener);
        let response = signer_response(&snapshot)?;
        let current_as_of = response.signer_result().metadata().this_update + 1;
        let server = tokio::spawn(async move {
            keylo::private_ca_crl_signer_ipc::serve_one(
                &server_listener,
                Arc::new(StaticResponder(response)),
            )
            .await
        });

        let worker = SchedulerWorker::new(pool.clone(), "crl-signer-worker", 1, 30)?;
        let client = PrivateCaCrlSignerClient::new_with_peer_uid(
            socket.clone(),
            StdDuration::from_secs(1),
            current_uid(),
        );
        let report = run_private_ca_crl_refresh_once_with_signer_client_with_freshness(
            &worker,
            &pool,
            &client,
            current_as_of,
            CrlFreshnessPolicy::new(86_400, 7 * 24 * 60 * 60)?,
        )
        .await?
        .context("CRL signer worker must claim one refresh task")?;
        assert_eq!(report.task_id, refresh.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(!report.requeued);
        assert_eq!(report.outcome, WorkerOutcome::Succeeded);

        let refresh_state = read_task_state(&pool, &refresh.task.id).await?;
        assert_eq!(refresh_state.0, "succeeded");
        assert_eq!(refresh_state.1, 1);
        let result = refresh_state.2.context("CRL result must be stored")?;
        let keys = result
            .as_object()
            .context("CRL result must be an object")?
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
        assert_eq!(claim.0, "crl-signer-worker");
        assert_eq!(claim.1, 1);
        assert_eq!(claim.2, "succeeded");
        assert_eq!(claim.3, 1);

        server
            .await
            .expect("signer server task must join")
            .expect("signer server request must succeed");
        drop(listener);
        fs::remove_file(&socket).expect("signer socket must be removable");
        fs::remove_dir(socket_root).expect("signer socket directory must be removable");

        let stale = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
                input: build_private_ca_crl_refresh_task_input(&snapshot)?,
                idempotency_key: Some("crl-signer-worker-stale-task".to_owned()),
            },
            "crl-signer-worker-test",
        )
        .await?;
        let (stale_socket_root, stale_socket) = signer_socket_path();
        let stale_listener =
            Arc::new(bind_private_socket(&stale_socket).expect("stale socket must bind"));
        let stale_server_listener = Arc::clone(&stale_listener);
        let stale_response = signer_response(&snapshot)?;
        let stale_as_of = stale_response.signer_result().metadata().this_update + 2;
        let stale_server = tokio::spawn(async move {
            keylo::private_ca_crl_signer_ipc::serve_one(
                &stale_server_listener,
                Arc::new(StaticResponder(stale_response)),
            )
            .await
        });
        let stale_client = PrivateCaCrlSignerClient::new_with_peer_uid(
            stale_socket.clone(),
            StdDuration::from_secs(1),
            current_uid(),
        );
        let stale_report = run_private_ca_crl_refresh_once_with_signer_client_with_freshness(
            &worker,
            &pool,
            &stale_client,
            stale_as_of,
            CrlFreshnessPolicy::new(1, i64::MAX)?,
        )
        .await?
        .context("stale CRL signer task must be claimed")?;
        assert_eq!(stale_report.task_id, stale.task.id);
        assert_eq!(
            stale_report.outcome,
            WorkerOutcome::Failed(keylo::scheduler_runtime::WorkerFailure::permanent(
                keylo::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE,
            ))
        );
        assert!(stale_report.persisted);
        let stale_state = read_task_state(&pool, &stale.task.id).await?;
        assert_eq!(stale_state.0, "failed");
        assert_eq!(stale_state.1, 1);
        stale_server
            .await
            .expect("stale signer server task must join")
            .expect("stale signer server request must succeed");
        drop(stale_listener);
        fs::remove_file(&stale_socket).expect("stale signer socket must be removable");
        fs::remove_dir(stale_socket_root).expect("stale signer directory must be removable");
        worker.shutdown(StdDuration::from_secs(1)).await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[cfg(unix)]
fn signer_socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/kcrl-worker-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    fs::create_dir(&root).expect("private CRL signer directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private CRL signer directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn signer_response(
    snapshot: &CertificateRevocationListSnapshot,
) -> anyhow::Result<CrlSignerIpcResponse> {
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        snapshot,
    )?;
    let signer_result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )?;
    Ok(CrlSignerIpcResponse::new(
        SIGNED_CRL_DER.to_vec(),
        SIGNED_CRL_ISSUER_DER.to_vec(),
        signer_result,
    )?)
}

#[cfg(unix)]
#[derive(Clone)]
struct StaticResponder(CrlSignerIpcResponse);

#[cfg(unix)]
impl CrlSignerIpcResponder for StaticResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        Ok(self.0.clone())
    }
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
    let tenant_id = format!("crl-worker-tenant-{suffix}");
    let organization_id = format!("crl-worker-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL worker tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL worker organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-worker-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-worker-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("CRL worker profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-worker-synthetic",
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
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let subject = format!("spiffe://{suffix}.test/workload/crl-worker");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-worker-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-worker-order-{suffix}"),
        },
    )
    .await?;
    let as_of = fixed_time("2026-12-25T17:30:00");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "01",
            certificate_sha256: &hex::encode(Sha256::digest(
                format!("crl-worker-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}
