//! Exercise automatic processing and competing claims against PostgreSQL.

use super::{business::BusinessFixture, http, jobs as j};
use anyhow::{ensure, Context, Result};
use keylo::keylo_console::dictionary_job_worker;
use sqlx::{PgPool, Postgres, Transaction};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

pub(crate) async fn check(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let version = j::create_dictionary(f, "export_recovery").await?;
    automatic(f, runtime, &version).await?;
    expired_without_replacement(f, admin, runtime, &version).await?;
    competing(f, admin, runtime, &version).await?;
    exhausted(f, admin, runtime, &version).await
}

async fn enqueue(f: &BusinessFixture, version: &str) -> Result<String> {
    let response = j::submit(
        f,
        &f.org.browser,
        &j::request("export_recovery"),
        &j::key(),
        version,
    )
    .await?;
    http::expect(&response, 202, None)?;
    Ok(j::id(&response)?.to_owned())
}

async fn automatic(f: &BusinessFixture, runtime: &PgPool, version: &str) -> Result<()> {
    let id = enqueue(f, version).await?;
    let (stop, shutdown) = watch::channel(false);
    let worker = tokio::spawn(dictionary_job_worker::run(
        Arc::new(runtime.clone()),
        shutdown,
    ));
    let path = format!("{}/{id}", j::base(f));
    let completed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let response = j::read(f, &f.org.browser, &path).await?;
            http::expect(&response, 200, None)?;
            if response.body["status"] == "succeeded" {
                return Ok::<_, anyhow::Error>(response);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(3), worker).await??;
    let completed = completed.context("automatic worker did not finish")??;
    ensure!(
        completed.body["attempt_count"] == 1,
        "unexpected automatic attempt count"
    );
    Ok(())
}

async fn wait_attempt(admin: &PgPool, id: &str, attempt: i32) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let state: (String, i32) = sqlx::query_as(
                "SELECT status, attempt_count FROM console_dictionary_jobs WHERE id = $1",
            )
            .bind(id)
            .fetch_one(admin)
            .await?;
            if state == ("running".to_owned(), attempt) {
                return Ok::<_, sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("worker did not claim expected attempt")??;
    Ok(())
}

async fn expire(admin: &PgPool, id: &str) -> Result<()> {
    let changed = sqlx::query(
        "UPDATE console_dictionary_jobs SET processing_until = clock_timestamp() - interval '1 second'
         WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .execute(admin)
    .await?
    .rows_affected();
    ensure!(changed == 1, "failed to expire test claim");
    Ok(())
}

async fn lock_organization<'a>(
    admin: &'a PgPool,
    organization: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut lock = admin.begin().await?;
    let locked: String =
        sqlx::query_scalar("SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE")
            .bind(organization)
            .fetch_one(&mut *lock)
            .await?;
    ensure!(locked == organization, "organization lock missing");
    Ok(lock)
}

async fn expired_without_replacement(
    f: &BusinessFixture,
    admin: &PgPool,
    runtime: &PgPool,
    version: &str,
) -> Result<()> {
    let id = enqueue(f, version).await?;
    let lock = lock_organization(admin, &f.org.organization).await?;
    let pool = runtime.clone();
    let worker = tokio::spawn(async move { dictionary_job_worker::run_once(&pool).await });
    wait_attempt(admin, &id, 1).await?;
    expire(admin, &id).await?;
    lock.commit().await?;
    ensure!(
        !tokio::time::timeout(Duration::from_secs(5), worker).await???,
        "expired worker published without a replacement"
    );
    let path = format!("{}/{id}", j::base(f));
    let pending = j::read(f, &f.org.browser, &path).await?;
    http::expect(&pending, 200, None)?;
    ensure!(
        pending.body["status"] == "running" && pending.body["attempt_count"] == 1,
        "expired attempt changed the job"
    );
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        409,
        Some("job_result_unavailable"),
    )?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "replacement did not publish"
    );
    Ok(())
}

async fn competing(
    f: &BusinessFixture,
    admin: &PgPool,
    runtime: &PgPool,
    version: &str,
) -> Result<()> {
    let id = enqueue(f, version).await?;
    let lock = lock_organization(admin, &f.org.organization).await?;
    let pool = runtime.clone();
    let first = tokio::spawn(async move { dictionary_job_worker::run_once(&pool).await });
    wait_attempt(admin, &id, 1).await?;
    // Expire on a separate connection while the first worker waits for the organization lock.
    expire(admin, &id).await?;
    let pool = runtime.clone();
    let second = tokio::spawn(async move { dictionary_job_worker::run_once(&pool).await });
    wait_attempt(admin, &id, 2).await?;
    lock.commit().await?;
    let first_published = tokio::time::timeout(Duration::from_secs(5), first).await???;
    let second_published = tokio::time::timeout(Duration::from_secs(5), second).await???;
    ensure!(
        !first_published && second_published,
        "stale worker published"
    );
    let result = j::read(f, &f.org.browser, &format!("{}/{id}", j::base(f))).await?;
    http::expect(&result, 200, None)?;
    ensure!(
        result.body["status"] == "succeeded" && result.body["attempt_count"] == 2,
        "stale worker published"
    );
    Ok(())
}

async fn exhausted(
    f: &BusinessFixture,
    admin: &PgPool,
    runtime: &PgPool,
    version: &str,
) -> Result<()> {
    let id = enqueue(f, version).await?;
    let changed = sqlx::query(
        "UPDATE console_dictionary_jobs SET status = 'running', attempt_count = 3,
         processing_until = clock_timestamp() - interval '1 second' WHERE id = $1 AND status = 'queued'"
    ).bind(&id).execute(admin).await?.rows_affected();
    ensure!(changed == 1, "failed to prepare exhausted claim");
    let path = format!("{}/{id}", j::base(f));
    http::expect(
        &j::cancel(f, &f.org.browser, &id, &j::key()).await?,
        409,
        Some("job_not_cancellable"),
    )?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "exhausted claim was not handled"
    );
    let failed = j::read(f, &f.org.browser, &path).await?;
    http::expect(&failed, 200, None)?;
    ensure!(
        failed.body["status"] == "failed" && failed.body["error_code"] == "attempts_exhausted",
        "missing exhaustion result"
    );
    Ok(())
}
