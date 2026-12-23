use anyhow::Context;
use chrono::NaiveDateTime;
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_private_ca_crl_")
        .expect("only generated CRL databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

pub(crate) async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_private_ca_crl_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok((
        maintenance_url,
        database_name,
        db::init_db_pool(&database_url).await?,
    ))
}

pub(crate) async fn drop_database(
    maintenance_url: &str,
    database_name: &str,
) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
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

pub(crate) fn fixed_time(value: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S")
        .expect("fixed CRL acceptance timestamp must parse")
}
