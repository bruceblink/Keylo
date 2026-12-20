use anyhow::{Context, Result};
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) fn database_url_for_name(database_url: &str, database_name: &str) -> Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_application_registration_")
        .expect("only generated rehearsal databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_role_name(name: &str) {
    let suffix = name
        .strip_prefix("migration_rehearsal_runtime_")
        .expect("only generated rehearsal roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

pub(crate) async fn fresh_database() -> Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_application_registration_{}", Uuid::new_v4().simple());
    assert_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_name, database_url, pool))
}

pub(crate) async fn drop_database(maintenance_url: &str, database_name: &str) -> Result<()> {
    assert_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

pub(crate) async fn drop_runtime_role(maintenance_url: &str, role_name: &str) -> Result<()> {
    assert_role_name(role_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(role_name)
            .fetch_one(&maintenance)
            .await?;
    if exists {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "REASSIGN OWNED BY \"{role_name}\" TO CURRENT_USER;
             DROP OWNED BY \"{role_name}\";
             DROP ROLE IF EXISTS \"{role_name}\""
        )))
        .execute(&maintenance)
        .await?;
    }
    maintenance.close().await;
    Ok(())
}
