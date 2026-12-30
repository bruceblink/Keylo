use super::*;
use std::sync::{atomic::AtomicUsize, mpsc, Mutex};

pub(crate) async fn verify_competing_processes(
    pool: &PgPool,
    database_url: &str,
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
    response: &CrlSignerIpcResponse,
) -> Result<()> {
    let task = db::enqueue_scheduler_task(
        pool,
        &EnqueueSchedulerTaskRequest {
            task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
            input: build_private_ca_crl_refresh_task_input(snapshot)?,
            idempotency_key: Some(format!(
                "crl-process-competition-{}",
                Uuid::new_v4().simple()
            )),
        },
        "crl-process-competition",
    )
    .await?;
    let socket_directory = TestSocketDirectory::new()?;
    let socket = socket_directory.socket_path();
    let entered = Arc::new(AtomicBool::new(false));
    let request_count = Arc::new(AtomicUsize::new(0));
    let (release, wait_for_release) = mpsc::channel();
    let listener = Arc::new(bind_private_socket(&socket)?);
    let responder = Arc::new(CountingGatedResponder {
        response: response.clone(),
        entered: Arc::clone(&entered),
        request_count: Arc::clone(&request_count),
        release: Mutex::new(wait_for_release),
    });
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move { serve_one(&server_listener, responder).await });
    let first_id = format!("crl-worker-compete-a-{}", Uuid::new_v4().simple());
    let second_id = format!("crl-worker-compete-b-{}", Uuid::new_v4().simple());
    let mut first = spawn_worker(database_url, &socket, current_uid(), &first_id, 5, 10, 1)?;
    wait_until_signer_request(&entered, &mut first).await?;
    let mut second_url = url::Url::parse(database_url)?;
    second_url
        .query_pairs_mut()
        .append_pair("application_name", &second_id);
    let mut second = spawn_worker(
        second_url.as_str(),
        &socket,
        current_uid(),
        &second_id,
        5,
        10,
        1,
    )?;
    ensure!(
        TcpListener::bind(("127.0.0.1", second.server_port)).is_ok(),
        "second worker-only command must not bind an HTTP port"
    );
    wait_for_competing_poll(pool, &second_id, &mut second).await?;
    let claim = read_claim(pool, &task.task.id).await?;
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let first_owns_live_claim: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scheduler_claims
         WHERE task_id = $1 AND worker_id = $2 AND state = 'claimed'
           AND attempt = 1 AND lease_expires_at > clock_timestamp())",
    )
    .bind(&task.task.id)
    .bind(&first_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    ensure!(
        first_owns_live_claim && claim.0 == first_id,
        "claim at second poll: first_owner={}, state={}, attempt={}, live={}",
        claim.0 == first_id,
        claim.2,
        claim.3,
        first_owns_live_claim
    );
    release
        .send(())
        .context("competition signer already stopped")?;
    wait_for_task_state(pool, &task.task.id, "succeeded", 1, &mut first).await?;
    let first_exit = stop_worker_process(&mut first).await?;
    let second_exit = stop_worker_process(&mut second).await?;
    if !first_exit.success() || !second_exit.success() {
        let first_category = if first_exit.success() {
            "clean exit"
        } else {
            diagnostics::worker_exit_category(&mut first.child)
        };
        let second_category = if second_exit.success() {
            "clean exit"
        } else {
            diagnostics::worker_exit_category(&mut second.child)
        };
        anyhow::bail!(
            "first competition worker {first_exit} ({first_category}); second competition worker {second_exit} ({second_category})"
        );
    }
    server
        .await
        .context("competition signer server must join")??;

    ensure!(request_count.load(Ordering::Acquire) == 1);
    ensure!(read_completion_audits(pool, &task.task.id).await? == 1);
    let claim = read_claim(pool, &task.task.id).await?;
    ensure!(claim.3 == 1 && claim.2 == "succeeded");
    ensure!(claim.0 == first_id || claim.0 == second_id);
    let state = read_task_state(pool, &task.task.id).await?;
    ensure!(state.0 == "succeeded" && state.1 == 1);
    drop(listener);
    socket_directory.close()?;
    Ok(())
}

// The second worker must finish its empty claim transaction while the first
// worker still holds the task. The client has a ten-second IPC timeout.
async fn wait_for_competing_poll(
    pool: &PgPool,
    application: &str,
    worker: &mut WorkerProcess,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let committed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
             WHERE datname = current_database() AND application_name = $1
               AND state = 'idle' AND query = 'COMMIT')",
        )
        .bind(application)
        .fetch_one(pool)
        .await?;
        if committed {
            return Ok(());
        }
        if let Some(status) = worker.child.try_wait()? {
            let category = diagnostics::worker_exit_category(&mut worker.child);
            anyhow::bail!(
                "second competition worker exited before polling with {status}: {category}"
            );
        }
        ensure!(
            Instant::now() < deadline,
            "second competition worker did not finish a claim poll"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct CountingGatedResponder {
    response: CrlSignerIpcResponse,
    entered: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl CrlSignerIpcResponder for CountingGatedResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> std::result::Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        self.request_count.fetch_add(1, Ordering::AcqRel);
        self.entered.store(true, Ordering::Release);
        tokio::task::block_in_place(|| {
            self.release
                .lock()
                .map_err(|_| CrlSignerIpcError::Responder("competition_gate_failed"))?
                .recv_timeout(Duration::from_secs(7))
                .map_err(|_| CrlSignerIpcError::Responder("competition_gate_failed"))
        })?;
        Ok(self.response.clone())
    }
}
