//! Verify the running cleanup workers against an isolated PostgreSQL database.

use super::k1_postgres_security_state_support::test_database;
use anyhow::{ensure, Context, Result};
use keylo::{db, security_state_cleanup::SecurityStateCleanup};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};

async fn seed(pool: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO public.security_rate_buckets
         (scope, key_digest, bucket_start, count, expires_at)
         VALUES ('source', decode(repeat('11', 32), 'hex'), now() - interval '2 hours', 1, now() - interval '1 hour'),
                ('source', decode(repeat('22', 32), 'hex'), now(), 1, now() + interval '1 hour')",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO public.security_login_states
         (key_digest, failed_count, failure_expires_at, locked_until, created_at)
         VALUES (decode(repeat('11', 32), 'hex'), 1, now() - interval '1 hour', NULL, now() - interval '2 hours'),
                (decode(repeat('22', 32), 'hex'), 1, now() - interval '1 hour', now() + interval '1 hour', now() - interval '2 hours')",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO public.oauth_authorization_transactions
         (state, transaction, expires_at, created_at)
         VALUES ($1, '{}', now() - interval '1 hour', now() - interval '2 hours'),
                ($2, '{}', now() + interval '1 hour', now())",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .execute(pool)
    .await?;
    Ok(())
}

async fn check_cleanup(pool: &PgPool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let counts: (i64, i64, i64) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM public.security_rate_buckets),
                        (SELECT count(*) FROM public.security_login_states),
                        (SELECT count(*) FROM public.oauth_authorization_transactions)",
            )
            .fetch_one(pool)
            .await?;
            if counts == (1, 1, 1) {
                let active: (bool, bool, bool) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM public.security_rate_buckets WHERE expires_at > now()),
                            EXISTS (SELECT 1 FROM public.security_login_states WHERE locked_until > now()),
                            EXISTS (SELECT 1 FROM public.oauth_authorization_transactions WHERE expires_at > now())",
                )
                .fetch_one(pool)
                .await?;
                ensure!(active == (true, true, true), "Cleanup retained expired rows");
                break Ok::<(), anyhow::Error>(());
            }
            ensure!(
                counts.0 > 0 && counts.1 > 0 && counts.2 > 0,
                "Active rows were removed"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("cleanup did not finish within the test deadline")??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL test database with CREATE DATABASE permission"]
async fn workers_remove_expired_rows_and_preserve_active_state() -> Result<()> {
    const PREFIX: &str = "keylo_cleanup_test";
    let (maintenance, name, _, pool) = test_database::fresh_database(PREFIX).await?;
    let result = async {
        db::run_migrations(&pool).await?;
        seed(&pool).await?;
        let first = SecurityStateCleanup::start(Arc::new(pool.clone()));
        let second = SecurityStateCleanup::start(Arc::new(pool.clone()));
        let result = check_cleanup(&pool).await;
        first.shutdown().await;
        second.shutdown().await;
        result
    }
    .await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance, PREFIX, &name).await;
    result?;
    cleanup
}
