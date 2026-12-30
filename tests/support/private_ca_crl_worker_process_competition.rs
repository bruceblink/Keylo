use super::*;
use std::sync::atomic::AtomicUsize;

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
    let listener = Arc::new(bind_private_socket(&socket)?);
    let responder = Arc::new(CountingDelayedResponder {
        response: response.clone(),
        entered: Arc::clone(&entered),
        request_count: Arc::clone(&request_count),
    });
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move { serve_one(&server_listener, responder).await });
    let first_id = format!("crl-worker-compete-a-{}", Uuid::new_v4().simple());
    let second_id = format!("crl-worker-compete-b-{}", Uuid::new_v4().simple());
    let mut first = spawn_worker(database_url, &socket, current_uid(), &first_id, 5, 10, 1)?;
    wait_until_signer_request(&entered, &mut first).await?;
    let mut second = spawn_worker(database_url, &socket, current_uid(), &second_id, 5, 10, 1)?;
    ensure!(
        TcpListener::bind(("127.0.0.1", second.server_port)).is_ok(),
        "second worker-only command must not bind an HTTP port"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    wait_for_task_state(pool, &task.task.id, "succeeded", 1, &mut first).await?;
    let first_exit = stop_worker_process(&mut first).await?;
    let second_exit = stop_worker_process(&mut second).await?;
    ensure!(first_exit.success() && second_exit.success());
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

struct CountingDelayedResponder {
    response: CrlSignerIpcResponse,
    entered: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
}

impl CrlSignerIpcResponder for CountingDelayedResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> std::result::Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        self.request_count.fetch_add(1, Ordering::AcqRel);
        self.entered.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_secs(2));
        Ok(self.response.clone())
    }
}
