//! Exercise the real PostgreSQL rate store through the product router.

use super::{app, check_error, http, safe_error_code};
use anyhow::{ensure, Context, Result};
use keylo::config::Config;
use sqlx::PgPool;
use tracing_subscriber::{filter::filter_fn, prelude::*};
use uuid::Uuid;

/// Capture only the product's redacted rate and installation warnings in this test.
pub(crate) fn installation_diagnostics() -> tracing::subscriber::DefaultGuard {
    let filter = filter_fn(|metadata| {
        *metadata.level() <= tracing::Level::WARN
            && matches!(
                metadata.target(),
                "keylo::db::security_state::rate" | "keylo::keylo_console::installation"
            )
    });
    let layer = tracing_subscriber::fmt::layer()
        .with_test_writer()
        .with_ansi(false)
        .with_filter(filter);
    tracing::subscriber::set_default(tracing_subscriber::registry().with(layer))
}

pub(crate) async fn check_rate_limits(
    admin: &PgPool,
    runtime: &PgPool,
    config: &Config,
) -> Result<()> {
    let mut limited = config.clone();
    limited.security_state_namespace = format!("console-limit-{}", Uuid::new_v4().simple());
    limited.auth_global_rate_limit_max_requests = 1;
    // Choose a window whose boundary is not close to this test run.
    let now = chrono::Utc::now().timestamp();
    limited.auth_rate_limit_window_seconds = if 3600 - now.rem_euclid(3600) > 60 {
        3600
    } else {
        3601
    };
    let namespace = limited.security_state_namespace.clone();
    let router = app(limited, runtime)?;
    let first = http::bootstrap(&router).await?;
    ensure!(
        first.status.as_u16() == 200,
        "first limited request returned HTTP {} / {}",
        first.status.as_u16(),
        safe_error_code(&first)
    );
    let exhausted = http::bootstrap(&router).await?;
    check_error(&exhausted, 429, "rate_limited").context("exhausted rate limit")?;
    let retry_after = exhausted
        .headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    ensure!(
        retry_after.is_some_and(|seconds| seconds > 0),
        "rate limit lacks Retry-After"
    );
    let stored: (i64, i64) = sqlx::query_as(
        "SELECT count(*), COALESCE(sum(\"count\"), 0)::bigint FROM security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key = 'console:bootstrap' AND scope = 'source'",
    )
    .bind(&namespace)
    .fetch_one(admin)
    .await?;
    ensure!(
        stored == (1, 2),
        "rate decisions were not recorded in one PostgreSQL bucket"
    );
    Ok(())
}

pub(crate) async fn check_store_unavailable(runtime: &PgPool, config: &Config) -> Result<()> {
    let mut isolated = config.clone();
    isolated.security_state_namespace = format!("console-unavailable-{}", Uuid::new_v4().simple());
    let router = app(isolated, runtime)?;
    // Both preopened connections are occupied, so the security store must
    // report its bounded acquisition failure without consuming a rate bucket.
    let first = runtime.acquire().await?;
    let second = runtime.acquire().await?;
    let unavailable = http::bootstrap(&router).await;
    drop((first, second));
    let unavailable = unavailable?;
    check_error(&unavailable, 503, "unavailable").context("unavailable security store")?;
    ensure!(
        !unavailable.headers.contains_key("retry-after"),
        "store failure was reported as a rate limit"
    );
    let recovered = http::bootstrap(&router).await?;
    ensure!(
        recovered.status.as_u16() == 200,
        "recovered store returned HTTP {} / {}",
        recovered.status.as_u16(),
        safe_error_code(&recovered)
    );
    Ok(())
}
