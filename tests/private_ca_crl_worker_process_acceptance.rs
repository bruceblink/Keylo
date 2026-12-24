//! Real process acceptance for the explicit private CA CRL worker command.

#[cfg(unix)]
#[path = "support/private_ca_crl_worker_process_competition.rs"]
mod competition;
#[cfg(unix)]
#[path = "support/private_ca_crl_worker_process_diagnostics.rs"]
mod diagnostics;
#[cfg(unix)]
#[path = "support/private_ca_crl_worker_process_setup.rs"]
mod setup;
#[cfg(unix)]
#[path = "support/private_ca_crl_worker_process_socket.rs"]
mod socket_directory;
#[cfg(unix)]
#[path = "support/test_database.rs"]
mod test_database;
#[cfg(unix)]
#[path = "support/private_ca_crl_worker_process_timeout.rs"]
mod timeout;

#[cfg(unix)]
use anyhow::{ensure, Context, Result};
#[cfg(unix)]
use chrono::Duration as ChronoDuration;
#[cfg(unix)]
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, EnqueueSchedulerTaskRequest, RecordCertificateParams,
        RegisterIssuerProviderParams,
    },
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, enqueue_private_ca_crl_refresh_task,
        PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
    },
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_ipc::{
        bind_private_socket, serve_one, CrlSignerIpcError, CrlSignerIpcRequest,
        CrlSignerIpcResponder, CrlSignerIpcResponse,
    },
};
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use setup::revoked_snapshot;
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use socket_directory::TestSocketDirectory;
#[cfg(unix)]
use sqlx::{PgPool, Row};
#[cfg(unix)]
use std::{
    net::TcpListener,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
#[cfg(unix)]
use uuid::Uuid;

#[cfg(unix)]
const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
#[cfg(unix)]
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a fresh PostgreSQL 17 database; run scripts/private_acme_http_acceptance.sh"]
async fn private_ca_crl_worker_process_is_opt_in_and_recovers_expired_work() -> Result<()> {
    verify_worker_command_is_default_off()?;
    run_database_acceptance(ProcessAcceptance::Lifecycle).await
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a fresh PostgreSQL 17 database; run scripts/private_acme_http_acceptance.sh"]
async fn private_ca_crl_worker_process_recovers_processing_timeout() -> Result<()> {
    run_database_acceptance(ProcessAcceptance::ProcessingTimeout).await
}

#[cfg(unix)]
enum ProcessAcceptance {
    Lifecycle,
    ProcessingTimeout,
}

#[cfg(unix)]
async fn run_database_acceptance(scenario: ProcessAcceptance) -> Result<()> {
    let prefix = "keylo_crl_worker_process";
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result = tokio::select! {
        result = async {
            match scenario {
                ProcessAcceptance::Lifecycle => run_process_acceptance(&database_url, &pool).await,
                ProcessAcceptance::ProcessingTimeout => timeout::verify_processing_timeout(&database_url, &pool).await,
            }
        } => result,
        signal = tokio::signal::ctrl_c() => match signal {
            Ok(()) => Err(anyhow::anyhow!("CRL process acceptance interrupted")),
            Err(error) => Err(error.into()),
        },
    };
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(unix)]
fn verify_worker_command_is_default_off() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_keylo"))
        .current_dir(std::env::temp_dir())
        .env_clear()
        .arg("private-ca-crl-worker")
        .output()?;
    ensure!(
        output.status.success(),
        "disabled worker command must exit without database or signer configuration"
    );
    let enabled_without_configuration = Command::new(env!("CARGO_BIN_EXE_keylo"))
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED", "true")
        .arg("private-ca-crl-worker")
        .output()?;
    ensure!(
        !enabled_without_configuration.status.success(),
        "enabled worker with missing required configuration must fail closed"
    );
    Ok(())
}

#[cfg(unix)]
async fn run_process_acceptance(database_url: &str, pool: &PgPool) -> Result<()> {
    db::run_migrations(pool).await?;
    let snapshot = revoked_snapshot(pool).await?;
    let refresh =
        enqueue_private_ca_crl_refresh_task(pool, &snapshot, "crl-process-acceptance").await?;
    let unrelated = enqueue_unrelated_task(pool).await?;
    let socket_directory = TestSocketDirectory::new()?;
    let socket = socket_directory.socket_path();
    let first_response = signer_response(&snapshot)?;
    let entered = Arc::new(AtomicBool::new(false));
    let listener = Arc::new(bind_private_socket(&socket)?);
    let responder = Arc::new(DelayedResponder {
        response: first_response,
        entered: Arc::clone(&entered),
    });
    let server_listener = Arc::clone(&listener);
    let first_server = tokio::spawn(async move { serve_one(&server_listener, responder).await });
    let worker_id = format!("crl-worker-process-a-{}", Uuid::new_v4().simple());
    let mut first_worker = spawn_worker(database_url, &socket, current_uid(), &worker_id, 1, 1)?;

    wait_until_signer_request(&entered, &mut first_worker).await?;
    ensure!(
        TcpListener::bind(("127.0.0.1", first_worker.server_port)).is_ok(),
        "worker-only command must not bind its configured HTTP port"
    );
    let first_exit = stop_worker_process(&mut first_worker).await?;
    ensure!(
        first_exit.success(),
        "worker process must exit cleanly on SIGINT"
    );
    let interrupted = read_task_state(pool, &refresh.task.id).await?;
    ensure!(
        interrupted.0 == "running" && interrupted.1 == 1,
        "shutdown must retain the unfinished task and first attempt"
    );
    ensure!(
        read_completion_audits(pool, &refresh.task.id).await? == 0,
        "interrupted worker must not record a completion audit"
    );
    let interrupted_claim = read_claim(pool, &refresh.task.id).await?;
    ensure!(
        interrupted_claim.0 == worker_id
            && interrupted_claim.2 == "claimed"
            && interrupted_claim.3 == 1,
        "interrupted worker must retain its claim until its lease expires"
    );
    let _ = first_server.await;
    drop(listener);
    socket_directory.close()?;
    wait_until_claim_expires(pool, &refresh.task.id).await?;

    let second_socket_directory = TestSocketDirectory::new()?;
    let second_socket = second_socket_directory.socket_path();
    let second_listener = Arc::new(bind_private_socket(&second_socket)?);
    let second_responder = Arc::new(StaticResponder(signer_response(&snapshot)?));
    let second_server_listener = Arc::clone(&second_listener);
    let second_server =
        tokio::spawn(async move { serve_one(&second_server_listener, second_responder).await });
    let second_worker_id = format!("crl-worker-process-b-{}", Uuid::new_v4().simple());
    let mut second_worker = spawn_worker(
        database_url,
        &second_socket,
        current_uid(),
        &second_worker_id,
        1,
        5,
    )?;
    wait_for_task_state(pool, &refresh.task.id, "succeeded", 2, &mut second_worker).await?;
    let second_exit = stop_worker_process(&mut second_worker).await?;
    ensure!(
        second_exit.success(),
        "recovery worker process must exit cleanly on SIGINT"
    );
    second_server
        .await
        .context("recovery signer server task must join")??;
    drop(second_listener);
    second_socket_directory.close()?;

    let completed = read_task_state(pool, &refresh.task.id).await?;
    ensure!(completed.0 == "succeeded" && completed.1 == 2);
    let completed_claim = read_claim(pool, &refresh.task.id).await?;
    ensure!(
        completed_claim.0 == second_worker_id
            && completed_claim.2 == "succeeded"
            && completed_claim.3 == 2,
        "second process must recover the expired claim with the next fencing attempt"
    );
    ensure!(
        read_completion_audits(pool, &refresh.task.id).await? == 1,
        "exactly one completion audit must be retained"
    );
    let unrelated_state = read_task_state(pool, &unrelated.task.id).await?;
    ensure!(
        unrelated_state.0 == "queued" && unrelated_state.1 == 0,
        "CRL worker must leave other task types untouched"
    );
    competition::verify_competing_processes(pool, database_url, &snapshot).await?;
    Ok(())
}

#[cfg(unix)]
async fn enqueue_unrelated_task(
    pool: &PgPool,
) -> Result<keylo::models::EnqueueSchedulerTaskResult> {
    db::enqueue_scheduler_task(
        pool,
        &EnqueueSchedulerTaskRequest {
            task_type: "third-party-user-import".to_owned(),
            input: serde_json::json!({"provider":"crl-process-acceptance","users":[]}),
            idempotency_key: Some("crl-process-unrelated-task".to_owned()),
        },
        "crl-process-acceptance",
    )
    .await
}

#[cfg(unix)]
async fn wait_until_signer_request(entered: &AtomicBool, worker: &mut WorkerProcess) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if entered.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(status) = worker.child.try_wait()? {
            let category = diagnostics::worker_exit_category(&mut worker.child);
            anyhow::bail!("CRL worker exited before invoking signer with {status}: {category} (stderr redacted)");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    anyhow::bail!("CRL worker did not reach the signer before the deadline")
}

#[cfg(unix)]
async fn wait_until_claim_expires(pool: &PgPool, task_id: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let expired: bool = sqlx::query_scalar(
            "SELECT lease_expires_at <= clock_timestamp()
             FROM scheduler_claims WHERE task_id = $1",
        )
        .bind(task_id)
        .fetch_one(pool)
        .await?;
        if expired {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    anyhow::bail!("abandoned scheduler claim did not expire")
}

#[cfg(unix)]
async fn wait_for_task_state(
    pool: &PgPool,
    task_id: &str,
    expected_status: &str,
    expected_attempts: i32,
    worker: &mut WorkerProcess,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (status, attempts, _) = read_task_state(pool, task_id).await?;
        if status == expected_status && attempts == expected_attempts {
            return Ok(());
        }
        if let Some(status) = worker.child.try_wait()? {
            let category = diagnostics::worker_exit_category(&mut worker.child);
            anyhow::bail!("CRL worker exited before task completion with {status}: {category} (stderr redacted)");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    anyhow::bail!("CRL task did not reach status {expected_status}")
}

#[cfg(unix)]
async fn stop_worker_process(worker: &mut WorkerProcess) -> Result<ExitStatus> {
    if let Some(status) = worker.child.try_wait()? {
        return Ok(status);
    }
    Command::new("/bin/kill")
        .arg("-INT")
        .arg(worker.child.id().to_string())
        .status()
        .context("SIGINT must be sent to the CRL worker process")?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = worker.child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            worker.child.kill()?;
            anyhow::bail!("CRL worker process did not stop after SIGINT")
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
struct WorkerProcess {
    child: Child,
    server_port: u16,
}

#[cfg(unix)]
fn spawn_worker(
    database_url: &str,
    signer_socket: &std::path::Path,
    signer_uid: u32,
    worker_id: &str,
    shutdown_grace_seconds: u64,
    lease_seconds: u64,
) -> Result<WorkerProcess> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let server_port = listener.local_addr()?.port();
    drop(listener);
    let child = Command::new(env!("CARGO_BIN_EXE_keylo"))
        .current_dir(std::env::temp_dir())
        .env_clear()
        .arg("private-ca-crl-worker")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", std::env::temp_dir())
        .env("ENVIRONMENT", "test")
        .env("DATABASE_URL", database_url)
        .env("JWT_PRIVATE_KEY_PATH", "/missing/web-jwt-private.pem")
        .env("JWT_PUBLIC_KEY_PATH", "/missing/web-jwt-public.pem")
        .env("SERVER_PORT", server_port.to_string())
        .env("MTLS_ENABLED", "true")
        .env("RUST_BACKTRACE", "0")
        .env("KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED", "true")
        .env("KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET", signer_socket)
        .env("KEYLO_PRIVATE_CA_CRL_SIGNER_UID", signer_uid.to_string())
        .env("KEYLO_PRIVATE_CA_CRL_WORKER_ID", worker_id)
        .env("KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS", "1")
        .env(
            "KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS",
            lease_seconds.to_string(),
        )
        .env(
            "KEYLO_PRIVATE_CA_CRL_WORKER_SHUTDOWN_GRACE_SECONDS",
            shutdown_grace_seconds.to_string(),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(WorkerProcess { child, server_port })
}

#[cfg(unix)]
impl Drop for WorkerProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(unix)]
struct DelayedResponder {
    response: CrlSignerIpcResponse,
    entered: Arc<AtomicBool>,
}

#[cfg(unix)]
impl CrlSignerIpcResponder for DelayedResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> std::result::Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        self.entered.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_secs(3));
        Ok(self.response.clone())
    }
}

#[cfg(unix)]
#[derive(Clone)]
struct StaticResponder(CrlSignerIpcResponse);

#[cfg(unix)]
impl CrlSignerIpcResponder for StaticResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> std::result::Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        Ok(self.0.clone())
    }
}

#[cfg(unix)]
fn signer_response(
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
) -> Result<CrlSignerIpcResponse> {
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        snapshot,
    )?;
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )?;
    Ok(CrlSignerIpcResponse::new(
        SIGNED_CRL_DER.to_vec(),
        SIGNED_CRL_ISSUER_DER.to_vec(),
        result,
    )?)
}

#[cfg(unix)]
async fn read_task_state(pool: &PgPool, task_id: &str) -> Result<(String, i32, Option<Value>)> {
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

#[cfg(unix)]
async fn read_claim(pool: &PgPool, task_id: &str) -> Result<(String, i64, String, i32)> {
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

#[cfg(unix)]
async fn read_completion_audits(pool: &PgPool, task_id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE event_type = 'scheduler.task.completed' AND detail LIKE $1",
    )
    .bind(format!("%task_id={task_id};%"))
    .fetch_one(pool)
    .await?)
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}
