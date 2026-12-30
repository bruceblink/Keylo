//! PostgreSQL acceptance for on-demand Keylo Console bootstrap connections.
//! Set TEST_DATABASE_URL to the dedicated test database and run with --ignored.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;

use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use keylo::{config::Config, keylo_console, state::AppState};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://console.example.test";

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn bootstrap_pool_recovery_acceptance() -> Result<()> {
    let mut config = config::configuration("test-only", ORIGIN)?;
    config.security_state_namespace = format!("console-pool-{}", Uuid::new_v4().simple());
    config.auth_global_rate_limit_max_requests = 1;
    database::with_database(move |admin, runtime| async move {
        // Choose the window after migrations, away from its next boundary.
        let now = chrono::Utc::now().timestamp();
        config.auth_rate_limit_window_seconds = if 3600 - now.rem_euclid(3600) > 60 {
            3600
        } else {
            3601
        };
        check_recovery(&admin, &runtime, config).await
    })
    .await
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

async fn bootstrap(router: &Router, origin: &str) -> Result<StatusCode> {
    let request = Request::builder()
        .uri("/api/v1/bootstrap")
        .header(header::ORIGIN, origin)
        .body(Body::empty())
        .context("could not build bootstrap request")?;
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| anyhow::anyhow!("bootstrap router failed"))?;
    Ok(response.status())
}

/// Reuse the isolated restricted identity for every newly opened connection.
async fn slow_pool(runtime: &PgPool, opened: Arc<AtomicUsize>) -> Result<PgPool> {
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(runtime)
        .await?;
    let suffix = role
        .strip_prefix("keylo_console_rt_")
        .context("unexpected test role")?;
    ensure!(
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "unexpected test role"
    );
    let switch_role = format!("SET ROLE \"{role}\"");
    Ok(PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            let sql = switch_role.clone();
            let opened = opened.clone();
            Box::pin(async move {
                opened.fetch_add(1, Ordering::SeqCst);
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(connection)
                    .await?;
                // Simulate a connection that takes longer than the security
                // transaction's one-second acquisition budget.
                tokio::time::sleep(Duration::from_millis(1100)).await;
                Ok(())
            })
        })
        .connect_lazy_with((*runtime.connect_options()).clone()))
}

async fn check_recovery(admin: &PgPool, runtime: &PgPool, config: Config) -> Result<()> {
    let opened = Arc::new(AtomicUsize::new(0));
    let pool = slow_pool(runtime, opened.clone()).await?;
    let router = app(config.clone(), &pool)?;
    ensure!(
        bootstrap(&router, "https://untrusted.example.test").await? == StatusCode::FORBIDDEN,
        "untrusted origin was not rejected"
    );
    ensure!(
        pool.size() == 0 && opened.load(Ordering::SeqCst) == 0,
        "untrusted origin opened a connection"
    );
    ensure!(
        bootstrap(&router, ORIGIN).await? == StatusCode::OK,
        "bootstrap did not recover the slow empty pool"
    );
    check_count(admin, &config.security_state_namespace, 1).await?;
    ensure!(
        bootstrap(&router, ORIGIN).await? == StatusCode::TOO_MANY_REQUESTS,
        "second bootstrap did not enforce the rate limit"
    );
    check_count(admin, &config.security_state_namespace, 2).await?;
    pool.close().await;
    ensure!(
        bootstrap(&router, ORIGIN).await? == StatusCode::SERVICE_UNAVAILABLE,
        "closed pool did not fail closed"
    );
    check_partial_pool(admin, runtime, config.clone()).await?;
    check_full_pool(runtime, config).await
}

async fn check_partial_pool(admin: &PgPool, runtime: &PgPool, mut config: Config) -> Result<()> {
    config.security_state_namespace = format!("console-partial-{}", Uuid::new_v4().simple());
    let opened = Arc::new(AtomicUsize::new(0));
    let pool = slow_pool(runtime, opened.clone()).await?;
    // Keep the first connection in use while a second connection can be opened.
    let first = pool.acquire().await?;
    ensure!(
        pool.size() == 1 && pool.num_idle() == 0 && opened.load(Ordering::SeqCst) == 1,
        "partial pool did not hold exactly one connection"
    );
    let router = app(config.clone(), &pool)?;
    ensure!(
        bootstrap(&router, "https://untrusted.example.test").await? == StatusCode::FORBIDDEN,
        "untrusted origin was not rejected for the partial pool"
    );
    ensure!(
        pool.size() == 1 && pool.num_idle() == 0 && opened.load(Ordering::SeqCst) == 1,
        "untrusted origin opened an additional connection"
    );
    ensure!(
        bootstrap(&router, ORIGIN).await? == StatusCode::OK,
        "bootstrap did not recover the slow partial pool"
    );
    ensure!(
        opened.load(Ordering::SeqCst) == 2,
        "expected a second connection"
    );
    check_count(admin, &config.security_state_namespace, 1).await?;
    ensure!(
        bootstrap(&router, ORIGIN).await? == StatusCode::TOO_MANY_REQUESTS,
        "second bootstrap did not enforce the rate limit for the partial pool"
    );
    check_count(admin, &config.security_state_namespace, 2).await?;
    drop(first);
    pool.close().await;
    Ok(())
}

async fn check_count(admin: &PgPool, namespace: &str, expected: i64) -> Result<()> {
    let count: (i64, i64) = sqlx::query_as(
        "SELECT count(*), COALESCE(sum(\"count\"), 0)::bigint FROM security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key = 'console:bootstrap' AND scope = 'source'",
    )
    .bind(namespace)
    .fetch_one(admin)
    .await?;
    ensure!(count == (1, expected), "unexpected bootstrap rate count");
    Ok(())
}

async fn check_full_pool(runtime: &PgPool, mut config: Config) -> Result<()> {
    config.security_state_namespace = format!("console-full-{}", Uuid::new_v4().simple());
    let router = app(config, runtime)?;
    let first = runtime.acquire().await?;
    let second = runtime.acquire().await?;
    let status = bootstrap(&router, ORIGIN).await?;
    drop((first, second));
    ensure!(
        status == StatusCode::SERVICE_UNAVAILABLE,
        "full pool did not fail closed"
    );
    Ok(())
}
