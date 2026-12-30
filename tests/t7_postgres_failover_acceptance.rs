#![cfg(unix)]

//! Local T7 acceptance for a real PostgreSQL 17 streaming standby and manual promotion.

#[path = "support/t7_console_failover.rs"]
mod console;
#[path = "support/t7_postgres_failover.rs"]
mod support;

use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{Duration, Instant};

#[tokio::test]
#[ignore = "requires a fresh isolated PostgreSQL 17 primary and streaming standby; run scripts/t7_postgres_failover_acceptance.sh"]
async fn manual_postgres_failover_preserves_replayed_state_and_restores_keylo_readiness() {
    let mut run = support::RunningAcceptance::start().await;
    assert!(support::is_in_recovery(&run.standby_pool).await);
    let primary_version = support::postgres_major(&run.pool).await;
    let standby_version = support::postgres_major(&run.standby_pool).await;
    wait_for_streaming(&run.pool).await;
    let human_token = support::login(&run.client, run.keylo_port, &run.config.username).await;
    let profile = console::BeforeFailover::write(&run).await;
    let before_key = format!("t7-pgfail-before-{}", run.config.run_id);
    let before_task = enqueue(
        &run.pool,
        &run.client,
        &human_token,
        run.keylo_port,
        &before_key,
    )
    .await;
    wait_for_standby_task(&run.standby_pool, &before_key).await;
    profile.wait_for_replay(&run.standby_pool).await;
    run.verify_runtime().await;
    run.verify_ledger(&run.standby_pool).await;
    assert!(support::is_streaming(&run.pool).await);
    assert_standby_rejects_write(&run.standby_pool).await;

    let outage_started = Instant::now();
    run.stop_primary();
    let detection_time = support::wait_for_status(
        &run.client,
        run.keylo_port,
        StatusCode::SERVICE_UNAVAILABLE,
        Duration::from_secs(20),
    )
    .await;
    let unavailable_started = Instant::now();
    let time_to_503 = outage_started.elapsed();

    run.proxy.set_target(std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        run.standby_port,
    )));
    wait_for_read_only_connection(&run, &run.standby_pool).await;
    assert_read_only_readiness(&run).await;

    run.promote_standby();
    wait_until_promoted(&run.standby_pool).await;
    let readiness_time = support::wait_for_status(
        &run.client,
        run.keylo_port,
        StatusCode::OK,
        Duration::from_secs(30),
    )
    .await;
    let measured_unavailable = unavailable_started.elapsed();
    run.verify_runtime().await;
    let after_profile = profile.verify_after_promotion(&run).await;

    let retained = task_count(&run.pool, &before_key).await;
    let retained_audit = audit_count(&run.pool, &before_task).await;
    assert_eq!(
        retained, 1,
        "the acknowledged pre-failover task must remain"
    );
    assert_eq!(retained_audit, 1, "the pre-failover audit row must remain");

    let after_key = format!("t7-pgfail-after-{}", run.config.run_id);
    let after_task = enqueue(
        &run.pool,
        &run.client,
        &human_token,
        run.keylo_port,
        &after_key,
    )
    .await;
    let post_failover_count = task_count(&run.pool, &after_key).await;
    let post_failover_audit = audit_count(&run.pool, &after_task).await;
    assert_eq!(
        post_failover_count, 1,
        "the promoted database must accept a write"
    );
    assert_eq!(
        post_failover_audit, 1,
        "the promoted database must record the new audit row"
    );
    run.verify_runtime().await;

    println!(
        "T7_FAILOVER_EVIDENCE postgres_primary={}.{} postgres_standby={}.{} primary_port={} standby_port={} proxy_port={} database_role=restricted_login non_bypass_rls=true migration_ledger_write=denied migration_ledger_unchanged=1 console_session_retained=1 console_replay=1 console_original_receipts=1 console_original_audits=1 console_new_write=1 pre_promotion_write=denied standby_readiness=read_only_503 standby_liveness=200 standby_replayed_task=1 old_primary_stopped=true stop_to_503_ms={} stop_complete_to_503_ms={} promotion_to_200_probe_ms={} observed_503_to_200_ms={} acknowledged_pre_failover_tasks=1 retained_after_promotion={} measured_confirmed_task_loss={} post_failover_write=1 post_failover_audit=1 pre_failover_audit_retained={}",
        primary_version / 10_000,
        primary_version % 10_000,
        standby_version / 10_000,
        standby_version % 10_000,
        run.primary_port,
        run.standby_port,
        run.proxy.address().port(),
        time_to_503.as_millis(),
        detection_time.as_millis(),
        readiness_time.as_millis(),
        measured_unavailable.as_millis(),
        retained,
        1 - retained,
        retained_audit
    );
    verify_rebuilt_standby(
        &run,
        &human_token,
        &profile,
        &after_profile,
        &[(&before_key, &before_task), (&after_key, &after_task)],
    )
    .await;
    run.process.stop();
}

/// Rebuild from the first promoted node, then repeat manual failover without two writers.
async fn verify_rebuilt_standby(
    run: &support::RunningAcceptance,
    token: &str,
    profile: &console::BeforeFailover,
    after_profile: &console::AfterFailover,
    previous_tasks: &[(&str, &str)],
) {
    let replacement = run.start_replacement().await;
    assert_eq!(support::postgres_major(&replacement).await / 10_000, 17);
    assert!(support::is_in_recovery(&replacement).await);
    wait_for_rebuilt_streaming(&replacement).await;
    assert!(support::is_streaming(&run.standby_pool).await);
    assert_standby_rejects_write(&replacement).await;
    run.verify_ledger(&replacement).await;

    // This write occurs after the base backup and proves continuing WAL replay.
    let rebuilt_key = format!("t7-pgfail-rebuilt-{}", run.config.run_id);
    let rebuilt_task = enqueue(&run.pool, &run.client, token, run.keylo_port, &rebuilt_key).await;
    wait_for_standby_task(&replacement, &rebuilt_key).await;
    assert_eq!(audit_count(&replacement, &rebuilt_task).await, 1);
    for (key, task) in previous_tasks {
        assert_eq!(task_count(&replacement, key).await, 1);
        assert_eq!(audit_count(&replacement, task).await, 1);
    }
    profile
        .wait_for_rebuilt_replay(&replacement, after_profile)
        .await;
    println!("T7_REBUILT_REPLICATION_EVIDENCE source=standby receiver=streaming old_primary_stopped=true replacement_read_only=true post_backup_task=1 post_backup_audit=1 previous_tasks_and_audits=1 console_receipts_replayed=1");

    let outage_started = Instant::now();
    run.stop_standby();
    support::wait_for_status(
        &run.client,
        run.keylo_port,
        StatusCode::SERVICE_UNAVAILABLE,
        Duration::from_secs(20),
    )
    .await;
    let time_to_503 = outage_started.elapsed();
    run.proxy.set_target(std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        run.replacement_port,
    )));
    wait_for_read_only_connection(run, &replacement).await;
    assert_read_only_readiness(run).await;
    run.promote_replacement();
    wait_until_promoted(&replacement).await;
    let readiness_time = support::wait_for_status(
        &run.client,
        run.keylo_port,
        StatusCode::OK,
        Duration::from_secs(30),
    )
    .await;
    run.verify_runtime().await;
    profile
        .verify_after_second_promotion(run, after_profile)
        .await;
    for (key, task) in previous_tasks
        .iter()
        .copied()
        .chain([(&*rebuilt_key, &*rebuilt_task)])
    {
        assert_eq!(task_count(&run.pool, key).await, 1);
        assert_eq!(audit_count(&run.pool, task).await, 1);
    }
    let final_key = format!("t7-pgfail-second-{}", run.config.run_id);
    let final_task = enqueue(&run.pool, &run.client, token, run.keylo_port, &final_key).await;
    assert_eq!(audit_count(&run.pool, &final_task).await, 1);
    println!(
        "T7_SECOND_FAILOVER_EVIDENCE old_primary_stopped=true first_primary_stopped=true restricted_session=1 migration_ledger_unchanged=1 pre_promotion_write=denied readiness=read_only_503 liveness=200 promoted_readiness=200 console_session_retained=1 console_replay=1 console_new_write=1 previous_tasks_and_audits=1 new_write=1 new_audit=1 stop_to_503_ms={} promotion_to_200_probe_ms={}",
        time_to_503.as_millis(), readiness_time.as_millis()
    );
}

async fn wait_for_rebuilt_streaming(pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        let streaming: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_wal_receiver
                            WHERE status = 'streaming' AND sender_host = 'standby')",
        )
        .fetch_one(pool)
        .await
        .expect("inspect replacement WAL receiver");
        if streaming {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("replacement did not stream from the first promoted standby within 30 seconds");
}

/// Trigger readiness probes until PostgreSQL reports a session from this Keylo process.
async fn wait_for_read_only_connection(run: &support::RunningAcceptance, pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    tokio::time::timeout_at(deadline, async {
        loop {
            let _ = run
                .client
                .get(support::endpoint(run.keylo_port, "/readyz"))
                .send()
                .await;
            if run.has_runtime_session(pool).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("Keylo must connect to the read-only standby as its restricted login");
}

/// The reachable standby must remain unready until promotion while liveness stays healthy.
async fn assert_read_only_readiness(run: &support::RunningAcceptance) {
    let response = run
        .client
        .get(support::endpoint(run.keylo_port, "/readyz"))
        .send()
        .await
        .expect("probe readiness against the read-only standby");
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a connected read-only standby must not make Keylo ready"
    );
    let body: Value = response.json().await.expect("read readiness failure");
    assert_eq!(body["error_code"], "database_not_ready");
    assert_eq!(body["checks"]["database"], "read_only");
    let dependencies = body["checks"]["mode_dependencies"]["dependencies"]
        .as_array()
        .expect("read mode dependency states");
    let postgres = dependencies
        .iter()
        .find(|dependency| dependency["key"] == "postgresql")
        .expect("PostgreSQL dependency must be exposed");
    assert_eq!(postgres["state"], "not_ready");
    assert_eq!(postgres["ready"], false);
    let health = run
        .client
        .get(support::endpoint(run.keylo_port, "/healthz"))
        .send()
        .await
        .expect("probe liveness while the database is read-only");
    assert_eq!(health.status(), StatusCode::OK);
}

async fn enqueue(
    pool: &PgPool,
    client: &reqwest::Client,
    token: &str,
    port: u16,
    idempotency_key: &str,
) -> String {
    let response = client
        .post(support::endpoint(port, "/v1/admin/scheduler/tasks"))
        .bearer_auth(token)
        .json(&json!({
            "task_type": "third-party-user-import",
            "input": {"provider": format!("{idempotency_key}.test"), "users": []},
            "idempotency_key": idempotency_key
        }))
        .send()
        .await
        .expect("submit a synthetic scheduler task");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .json::<Value>()
        .await
        .expect("read synthetic scheduler task response");
    let task_id = body["data"]["task"]["id"]
        .as_str()
        .expect("scheduler response must include a task id")
        .to_owned();
    assert_eq!(task_count(pool, idempotency_key).await, 1);
    task_id
}

async fn task_count(pool: &PgPool, key: &str) -> i64 {
    support::global_scalar(
        pool,
        "SELECT COUNT(*) FROM scheduler_tasks WHERE task_type = 'third-party-user-import' AND idempotency_key = $1",
        key,
    )
    .await
}

async fn audit_count(pool: &PgPool, task_id: &str) -> i64 {
    support::global_scalar(
        pool,
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'scheduler.task.enqueued' AND detail LIKE $1",
        &format!("%task_id={task_id};%"),
    )
    .await
}

async fn wait_for_standby_task(pool: &PgPool, key: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        if task_count(pool, key).await == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the standby did not replay the acknowledged task within 30 seconds");
}

async fn wait_for_streaming(pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        if support::is_streaming(pool).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the primary did not report an active streaming standby within 30 seconds");
}

async fn assert_standby_rejects_write(pool: &PgPool) {
    let result = sqlx::query("CREATE TABLE public.t7_failover_must_remain_read_only (id integer)")
        .execute(pool)
        .await;
    let error = result.expect_err("standby must reject writes before promotion");
    assert!(
        error.to_string().to_ascii_lowercase().contains("read-only"),
        "standby write refusal must be caused by recovery read-only state: {error}"
    );
    let table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.t7_failover_must_remain_read_only')::text")
            .fetch_one(pool)
            .await
            .expect("verify rejected write did not create a table");
    assert!(table.is_none());
}

async fn wait_until_promoted(pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if !support::is_in_recovery(pool).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("standby did not leave recovery after promotion");
}
