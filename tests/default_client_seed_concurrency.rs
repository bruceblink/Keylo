//! Default client and principal records must become visible together at startup.

use anyhow::{ensure, Result};
use futures_util::FutureExt;
use keylo::db;
use sqlx::PgPool;
use std::panic::AssertUnwindSafe;
use tokio::time::{sleep, timeout, Duration};

#[path = "support/test_database.rs"]
mod test_database;

const PREFIX: &str = "keylo_client_seed";
const ADMIN_ID: &str = "cluster-test-admin";
const ADMIN_SECRET: &str = "synthetic-test-admin-secret";

async fn wait_for_seed_writers(pool: &PgPool) -> Result<()> {
    timeout(Duration::from_secs(10), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'
                   AND (query LIKE '%INSERT INTO principals%' OR query LIKE '%INSERT INTO clients%')",
            )
            .fetch_one(pool)
            .await?;
            if waiting >= 2 {
                return Ok::<(), anyhow::Error>(());
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    Ok(())
}

async fn scenario(pool: &PgPool) -> Result<()> {
    db::run_migrations(pool).await?;
    // Hold principal writes while both startup calls reach the database.
    let mut lock = pool.begin().await?;
    sqlx::query("LOCK TABLE principals IN SHARE MODE")
        .execute(&mut *lock)
        .await?;
    let (first, second, observation) = tokio::join!(
        db::seed_default_clients_with_admin(pool, Some(ADMIN_ID), Some(ADMIN_SECRET)),
        db::seed_default_clients_with_admin(pool, Some(ADMIN_ID), Some(ADMIN_SECRET)),
        async {
            let waiting = wait_for_seed_writers(pool).await;
            let visible: Result<i64, sqlx::Error> =
                sqlx::query_scalar("SELECT count(*) FROM clients WHERE id IN ('web', $1)")
                    .bind(ADMIN_ID)
                    .fetch_one(pool)
                    .await;
            lock.commit().await?;
            waiting?;
            Ok::<i64, anyhow::Error>(visible?)
        }
    );
    let visible = observation?;
    first?;
    second?;
    ensure!(visible == 0, "client became visible before its principal");

    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM clients WHERE id IN ('web', $1) AND active),
                (SELECT count(*) FROM principals WHERE principal_type = 'client'
                 AND ref_id IN ('web', $1) AND active),
                (SELECT count(*) FROM clients WHERE id = $1 AND is_admin_client)",
    )
    .bind(ADMIN_ID)
    .fetch_one(pool)
    .await?;
    ensure!(
        counts == (2, 2, 1),
        "seeded client identities are incomplete"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires PostgreSQL 17; run scripts/machine_revocation_outbox_acceptance.sh"]
async fn concurrent_default_client_seeding_commits_principals_with_clients() -> Result<()> {
    let (maintenance, name, _, pool) = test_database::fresh_database(PREFIX).await?;
    let result = AssertUnwindSafe(scenario(&pool)).catch_unwind().await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance, PREFIX, &name).await;
    match result {
        Ok(result) => {
            cleanup?;
            result
        }
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("isolated database cleanup failed: {error}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}
