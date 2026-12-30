//! Local deployment bootstrap and PostgreSQL role provisioning.

mod secrets;

use anyhow::{Context, Result};
use keylo::config::{build_database_url, database_password_from_env_result, Config};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};
use std::str::FromStr;

pub fn bootstrap() -> Result<()> {
    secrets::bootstrap()
}

/// Create or verify the restricted runtime role before applying migrations.
/// The connection must target the intended database with migration privileges.
pub async fn provision_and_migrate() -> Result<()> {
    keylo::config::load_dotenv();
    let config = Config::from_env_checked().map_err(anyhow::Error::msg)?;
    config
        .validate_for_database_startup()
        .map_err(anyhow::Error::msg)?;
    let role =
        std::env::var("DATABASE_RUNTIME_ROLE").context("DATABASE_RUNTIME_ROLE is required")?;
    anyhow::ensure!(valid_role(&role), "Invalid DATABASE_RUNTIME_ROLE");
    let password_path = std::env::var("DATABASE_RUNTIME_PASSWORD_FILE")
        .context("DATABASE_RUNTIME_PASSWORD_FILE is required")?;
    let password =
        std::fs::read_to_string(password_path).context("Could not read runtime password file")?;
    let password = password.trim();
    anyhow::ensure!(!password.is_empty(), "Runtime password file is empty");
    let url = build_database_url(
        config.database_url,
        database_password_from_env_result().map_err(anyhow::Error::msg)?,
    );
    // DDL contains a password literal. Disable client-side statement logging.
    let options = PgConnectOptions::from_str(&url)
        .map_err(|_| anyhow::anyhow!("Invalid migration database URL"))?
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .map_err(|_| anyhow::anyhow!("Could not connect to the migration database"))?;
    ensure_runtime_role(&pool, &role, password).await?;
    pool.close().await;
    let runtime_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.username(&role).password(password))
        .await
        .map_err(|_| anyhow::anyhow!("Runtime role authentication failed; check its password"))?;
    runtime_pool.close().await;
    keylo::startup::run_database_migrations().await
}

fn valid_role(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= 63
        && role.as_bytes()[0].is_ascii_alphabetic()
        && role
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !role.to_ascii_lowercase().starts_with("pg_")
}

async fn ensure_runtime_role(pool: &PgPool, role: &str, password: &str) -> Result<()> {
    let existing: Option<bool> = sqlx::query_scalar(
        "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
            AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit
            AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid)
            AND NOT EXISTS (SELECT 1 FROM pg_shdepend WHERE refobjid = r.oid
                AND refclassid = 'pg_authid'::regclass AND deptype = 'o')
         FROM pg_roles r WHERE rolname = $1",
    )
    .bind(role)
    .fetch_optional(pool)
    .await
    .map_err(|_| anyhow::anyhow!("Could not inspect runtime role"))?;
    if let Some(safe) = existing {
        anyhow::ensure!(
            safe,
            "Existing runtime role has unsafe privileges or owns objects"
        );
        return Ok(());
    }
    // PostgreSQL quotes both values. Never include this statement in diagnostics.
    let statement: String = sqlx::query_scalar(
        "SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION', $1::text, $2::text)",
    )
    .bind(role)
    .bind(password)
    .fetch_one(pool)
    .await
    .map_err(|_| anyhow::anyhow!("Could not prepare runtime role"))?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await
        .map_err(|_| {
            anyhow::anyhow!("Could not create runtime role; check migration identity permissions")
        })?;
    tracing::info!(runtime_role = role, "Restricted database role created");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::valid_role;

    #[test]
    fn role_names_are_restricted_to_safe_identifiers() {
        assert!(valid_role("keylo_runtime"));
        for role in ["", "pg_admin", "1role", "a;b", "a\"b", &"a".repeat(64)] {
            assert!(!valid_role(role));
        }
    }
}
