use anyhow::{Context, Result};
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str, prefix: &str) -> Result<()> {
    anyhow::ensure!(
        !prefix.is_empty()
            && prefix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
        "test database prefix must contain only lowercase ASCII letters, digits, or underscores"
    );
    let suffix = name
        .strip_prefix(&format!("{prefix}_"))
        .context("only this test's generated database may be modified")?;
    anyhow::ensure!(
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "test database name must end in a 32 character UUID"
    );
    Ok(())
}

/// Create a UUID-named database and return its maintenance URL, name, URL, and pool.
/// The caller owns the database and must remove it after the test, including on failure.
pub(crate) async fn fresh_database(prefix: &str) -> Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("{prefix}_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name, prefix)?;
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;

    match db::init_db_pool(&database_url).await {
        Ok(pool) => Ok((maintenance_url, database_name, database_url, pool)),
        Err(error) => match drop_database(&maintenance_url, prefix, &database_name).await {
            Ok(()) => Err(error.context("new test database should be reachable")),
            Err(cleanup_error) => Err(error.context(format!(
                "new test database connection and cleanup both failed: {cleanup_error:#}"
            ))),
        },
    }
}

/// Terminate connections and remove only the generated database for this prefix.
pub(crate) async fn drop_database(
    maintenance_url: &str,
    prefix: &str,
    database_name: &str,
) -> Result<()> {
    assert_generated_database_name(database_name, prefix)?;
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
