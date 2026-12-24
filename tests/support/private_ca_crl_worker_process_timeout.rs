use super::*;

pub(crate) async fn verify_processing_timeout(database_url: &str, pool: &PgPool) -> Result<()> {
    db::run_migrations(pool).await?;
    let snapshot = revoked_snapshot(pool).await?;
    let task =
        enqueue_private_ca_crl_refresh_task(pool, &snapshot, "crl-timeout-acceptance").await?;
    let original_timeout: i32 = sqlx::query_scalar(
        "SELECT timeout_seconds FROM scheduler_task_catalog WHERE task_type = $1",
    )
    .bind(PRIVATE_CA_CRL_REFRESH_TASK_TYPE)
    .fetch_one(pool)
    .await?;
    set_timeout(pool, 1).await?;

    let socket_directory = TestSocketDirectory::new()?;
    let socket = socket_directory.socket_path();
    let listener = Arc::new(bind_private_socket(&socket)?);
    let entered = Arc::new(AtomicBool::new(false));
    let responder = Arc::new(DelayedResponder {
        response: signer_response(&snapshot)?,
        entered: Arc::clone(&entered),
    });
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move { serve_one(&server_listener, responder).await });
    let mut worker = spawn_worker(
        database_url,
        &socket,
        current_uid(),
        "timeout-worker",
        5,
        10,
    )?;
    wait_until_signer_request(&entered, &mut worker).await?;
    wait_for_task_state(pool, &task.task.id, "queued", 1, &mut worker).await?;
    ensure!(stop_worker_process(&mut worker).await?.success());

    let timed_out = read_task_state(pool, &task.task.id).await?;
    ensure!(timed_out.0 == "queued" && timed_out.1 == 1 && timed_out.2.is_none());
    let error_code: Option<String> =
        sqlx::query_scalar("SELECT error_code FROM scheduler_tasks WHERE id = $1")
            .bind(&task.task.id)
            .fetch_one(pool)
            .await?;
    ensure!(error_code.as_deref() == Some("scheduler_timeout"));
    let claim = read_claim(pool, &task.task.id).await?;
    ensure!(claim.2 == "failed" && claim.3 == 1);
    ensure!(read_retry_audits(pool, &task.task.id).await? == 1);
    ensure!(read_completion_audits(pool, &task.task.id).await? == 0);
    let _ = server.await.context("timed-out signer server must join")?;
    drop(listener);
    socket_directory.close()?;

    set_timeout(pool, original_timeout).await?;
    verify_recovery(database_url, pool, &task.task.id, &snapshot).await
}

async fn verify_recovery(
    database_url: &str,
    pool: &PgPool,
    task_id: &str,
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
) -> Result<()> {
    let socket_directory = TestSocketDirectory::new()?;
    let socket = socket_directory.socket_path();
    let listener = Arc::new(bind_private_socket(&socket)?);
    let responder = Arc::new(StaticResponder(signer_response(snapshot)?));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move { serve_one(&server_listener, responder).await });
    let mut worker = spawn_worker(
        database_url,
        &socket,
        current_uid(),
        "timeout-recovery",
        5,
        10,
    )?;
    wait_for_task_state(pool, task_id, "succeeded", 2, &mut worker).await?;
    ensure!(stop_worker_process(&mut worker).await?.success());
    server.await.context("recovery signer server must join")??;
    drop(listener);
    socket_directory.close()?;
    let claim = read_claim(pool, task_id).await?;
    ensure!(claim.0 == "timeout-recovery" && claim.2 == "succeeded" && claim.3 == 2);
    ensure!(read_retry_audits(pool, task_id).await? == 1);
    ensure!(read_completion_audits(pool, task_id).await? == 1);
    Ok(())
}

async fn set_timeout(pool: &PgPool, seconds: i32) -> Result<()> {
    let result =
        sqlx::query("UPDATE scheduler_task_catalog SET timeout_seconds = $2 WHERE task_type = $1")
            .bind(PRIVATE_CA_CRL_REFRESH_TASK_TYPE)
            .bind(seconds)
            .execute(pool)
            .await?;
    ensure!(result.rows_affected() == 1);
    Ok(())
}

async fn read_retry_audits(pool: &PgPool, task_id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE event_type = 'scheduler.task.retry_scheduled' AND detail LIKE $1",
    )
    .bind(format!("%task_id={task_id};%"))
    .fetch_one(pool)
    .await?)
}
