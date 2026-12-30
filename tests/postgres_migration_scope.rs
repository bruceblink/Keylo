//! Run with TEST_DATABASE_URL pointing to an isolated PostgreSQL 17+ server.
//! The maintenance identity must be able to create databases and roles.

use anyhow::{Context, Result};
use futures_util::FutureExt;
use keylo::db;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::panic::AssertUnwindSafe;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server with database and role creation"]
async fn restricted_owner_migrates_without_leaking_scope() -> Result<()> {
    let url = std::env::var("TEST_DATABASE_URL").context("TEST_DATABASE_URL is required")?;
    let mut database_url = url::Url::parse(&url).context("Invalid test database URL")?;
    anyhow::ensure!(
        matches!(database_url.scheme(), "postgres" | "postgresql"),
        "PostgreSQL URL required"
    );
    let maintenance = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .map_err(|_| anyhow::anyhow!("Could not connect to test server"))?;
    let suffix = Uuid::new_v4().simple();
    let role = format!("keylo_migration_role_{suffix}");
    let database = format!("keylo_migration_test_{suffix}");
    create_role(&maintenance, &role).await?;
    let create = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database}\" OWNER \"{role}\""
    )))
    .execute(&maintenance)
    .await;
    if let Err(error) = create {
        drop_role(&maintenance, &role).await?;
        return Err(error.into());
    }
    database_url.set_path(&format!("/{database}"));
    let outcome = AssertUnwindSafe(check_migrations(database_url.as_str(), &role))
        .catch_unwind()
        .await;
    let cleanup = cleanup(&maintenance, &database, &role).await;
    maintenance.close().await;
    match outcome {
        Ok(result) => {
            result?;
            cleanup
        }
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("Test cleanup failed: {error}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

async fn create_role(pool: &PgPool, role: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    // PostgreSQL 17 grants SET membership to the role creator for database ownership.
    sqlx::query("SET LOCAL createrole_self_grant = 'set'")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn check_migrations(url: &str, role: &str) -> Result<()> {
    let role_sql = format!("SET ROLE \"{role}\"");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |connection, _| {
            let statement = role_sql.clone();
            Box::pin(async move {
                sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .map_err(|_| anyhow::anyhow!("Could not connect to isolated test database"))?;
    let result = check_scope_and_retry(&pool, role).await;
    pool.close().await;
    result
}

async fn check_scope_and_retry(pool: &PgPool, role: &str) -> Result<()> {
    let identity: (bool, bool, bool) = sqlx::query_as(
        "SELECT current_user = $1, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .bind(role)
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        identity == (true, false, false),
        "Expected restricted owner"
    );
    db::run_migrations(pool).await?;
    assert_unscoped(pool).await?;
    // Force a migration validation failure, then restore the test ledger and retry.
    let (version, checksum): (i64, Vec<u8>) =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version LIMIT 1")
            .fetch_one(pool)
            .await?;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = $2")
        .bind(vec![0u8; 48])
        .bind(version)
        .execute(pool)
        .await?;
    anyhow::ensure!(
        db::run_migrations(pool).await.is_err(),
        "Expected checksum rejection"
    );
    assert_unscoped(pool).await?;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = $2")
        .bind(checksum)
        .bind(version)
        .execute(pool)
        .await?;
    db::run_migrations(pool).await?;
    assert_unscoped(pool).await
}

async fn assert_unscoped(pool: &PgPool) -> Result<()> {
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(pool)
            .await?;
    anyhow::ensure!(scope.is_none(), "Migration scope escaped into the pool");
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM scheduler_task_catalog")
        .fetch_one(pool)
        .await?;
    anyhow::ensure!(visible == 0, "Unscoped owner can read forced-RLS rows");
    Ok(())
}

async fn cleanup(pool: &PgPool, database: &str, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE \"{database}\"")))
        .execute(pool)
        .await?;
    drop_role(pool, role).await
}

async fn drop_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE \"{role}\"")))
        .execute(pool)
        .await?;
    Ok(())
}
