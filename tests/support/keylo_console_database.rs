//! Disposable databases on the explicitly configured PostgreSQL test server.

use anyhow::{bail, ensure, Context, Result};
use futures_util::FutureExt;
use keylo::db;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{future::Future, panic::AssertUnwindSafe};
use uuid::Uuid;

const PREFIX: &str = "keylo_console_install";

/// Use the supplied database as the maintenance connection. Drop the isolated
/// database before its role because database grants depend on that role.
pub(crate) async fn with_database<F, Fut>(test: F) -> Result<()>
where
    F: FnOnce(PgPool, PgPool) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let configured = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL is required for PostgreSQL acceptance")?;
    let mut url = url::Url::parse(&configured).context("invalid TEST_DATABASE_URL")?;
    ensure!(
        matches!(url.scheme(), "postgres" | "postgresql") && url.path().len() > 1,
        "TEST_DATABASE_URL must specify a PostgreSQL database"
    );
    let maintenance = connect(&configured).await?;
    let name = format!("{PREFIX}_{}", Uuid::new_v4().simple());
    validate_name(&name)?;
    let create = format!("CREATE DATABASE \"{name}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(create))
        .execute(&maintenance)
        .await
        .map_err(|_| anyhow::anyhow!("could not create isolated test database"))?;

    url.set_path(&format!("/{name}"));
    let role = format!("keylo_console_rt_{}", Uuid::new_v4().simple());
    let mut role_created = false;
    let result = AssertUnwindSafe(async {
        let admin = connect(url.as_str()).await?;
        let outcome = AssertUnwindSafe(run_with_role(
            &admin,
            &maintenance,
            &role,
            &mut role_created,
            test,
        ))
        .catch_unwind()
        .await;
        admin.close().await;
        match outcome {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
    .catch_unwind()
    .await;
    let cleanup = cleanup_resources(&maintenance, &name, role_created.then_some(&role)).await;
    maintenance.close().await;
    match (result, cleanup) {
        (Ok(Ok(())), cleanup) => cleanup,
        (Ok(Err(error)), Ok(())) => Err(error),
        (Ok(Err(error)), Err(cleanup)) => Err(anyhow::anyhow!(
            "test failed: {error:#}; cleanup failed: {cleanup:#}"
        )),
        (Err(panic), cleanup) => {
            if let Err(error) = cleanup {
                eprintln!("isolated test cleanup failed: {error:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

async fn cleanup_resources(maintenance: &PgPool, name: &str, role: Option<&String>) -> Result<()> {
    drop_database(maintenance, name)
        .await
        .with_context(|| format!("remove isolated database {name}; role {role:?} remains"))?;
    if let Some(role) = role {
        validate_role(role)?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE \"{role}\"")))
            .execute(maintenance)
            .await
            .with_context(|| format!("remove isolated role {role}"))?;
    }
    Ok(())
}

async fn connect(url: &str) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(4)
        .connect(url)
        .await
        .map_err(|_| anyhow::anyhow!("could not connect to PostgreSQL test database"))
}

fn validate_name(name: &str) -> Result<()> {
    let Some(suffix) = name.strip_prefix(&format!("{PREFIX}_")) else {
        bail!("refusing to modify an unrelated database");
    };
    ensure!(
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "refusing to modify a database without a generated UUID"
    );
    Ok(())
}

async fn drop_database(maintenance: &PgPool, name: &str) -> Result<()> {
    validate_name(name)?;
    // Close only this account's client connections; PostgreSQL manages its own workers.
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()
           AND backend_type = 'client backend' AND usename = session_user",
    )
    .bind(name)
    .execute(maintenance)
    .await
    .map_err(|_| anyhow::anyhow!("could not close isolated database connections"))?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{name}\""
    )))
    .execute(maintenance)
    .await
    .map_err(|_| anyhow::anyhow!("could not drop isolated test database"))?;
    Ok(())
}

/// Migrate the isolated database and run requests through a restricted role.
async fn run_with_role<F, Fut>(
    admin: &PgPool,
    maintenance: &PgPool,
    role: &str,
    role_created: &mut bool,
    test: F,
) -> Result<()>
where
    F: FnOnce(PgPool, PgPool) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    db::run_migrations(admin).await?;
    validate_role(role)?;
    let mut transaction = maintenance.begin().await?;
    sqlx::query("SET LOCAL createrole_self_grant = 'set'")
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    *role_created = true;

    db::grant_runtime_database_permissions(admin, role).await?;
    let switch_role = format!("SET ROLE \"{role}\"");
    let runtime = PgPoolOptions::new()
        .min_connections(2)
        .max_connections(2)
        .after_connect(move |connection, _| {
            let sql = switch_role.clone();
            Box::pin(async move {
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SELECT set_config('keylo.scope', '', false)")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with((*admin.connect_options()).clone())
        .await?;
    let outcome = AssertUnwindSafe(async {
        // Hold both connections at once to confirm they are ready before the
        // two concurrent installation requests acquire them.
        let first = runtime.acquire().await?;
        let second = runtime.acquire().await?;
        drop((first, second));
        let identity: (bool, bool, bool) = sqlx::query_as(
            "SELECT current_user = $1, rolsuper, rolbypassrls
                 FROM pg_roles WHERE rolname = current_user",
        )
        .bind(role)
        .fetch_one(&runtime)
        .await?;
        ensure!(
            identity == (true, false, false),
            "incorrect runtime identity"
        );
        test(admin.clone(), runtime.clone()).await
    })
    .catch_unwind()
    .await;
    runtime.close().await;
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn validate_role(role: &str) -> Result<()> {
    let suffix = role
        .strip_prefix("keylo_console_rt_")
        .context("refusing to modify an unrelated role")?;
    ensure!(
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "refusing to modify a role without a generated UUID"
    );
    Ok(())
}
