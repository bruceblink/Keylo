//! Application registration acceptance against a disposable PostgreSQL 17 database.
//!
//! The test exercises the organization-manager API boundary, tenant isolation,
//! lifecycle transitions, audit redaction, and the non-bypass RLS policy.

use anyhow::{Context, Result};
use axum_test::TestServer;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) const ADMIN_CLIENT_ID: &str = "application-registration-admin";
pub(crate) const ADMIN_CLIENT_SECRET: &str = "ApplicationRegistrationAdmin#123";
pub(crate) const USER_PASSWORD: &str = "ApplicationRegistrationUser#123";

pub(crate) fn database_url_for_name(database_url: &str, database_name: &str) -> Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

pub(crate) fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_application_registration_")
        .expect("only generated application registration databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

pub(crate) fn assert_generated_role_name(name: &str) {
    let suffix = name
        .strip_prefix("application_registration_runtime_")
        .expect("only generated application registration roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

pub(crate) async fn fresh_database() -> Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_application_registration_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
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

pub(crate) async fn create_runtime_role(pool: &PgPool, role_name: &str) -> Result<()> {
    assert_generated_role_name(role_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role_name}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;
         GRANT USAGE ON SCHEMA public TO \"{role_name}\";
         GRANT SELECT ON public.applications TO \"{role_name}\";"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn drop_runtime_role(maintenance_url: &str, role_name: &str) -> Result<()> {
    assert_generated_role_name(role_name);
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

pub(crate) async fn create_tenant_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> Result<(String, String)> {
    let tenant_id = format!("application-registration-tenant-{label}-{suffix}");
    let organization_id = format!("application-registration-org-{label}-{suffix}");
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("Application registration Tenant {label}"))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("Application registration Organization {label}"))
    .bind(&tenant_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((tenant_id, organization_id))
}

pub(crate) async fn create_member(
    pool: &PgPool,
    organization_id: &str,
    suffix: &str,
    label: &str,
    management_role: &str,
) -> Result<(keylo::models::User, keylo::models::Principal)> {
    let user = db::create_user(
        pool,
        &format!("application-registration-{label}-{suffix}"),
        &format!("application-registration-{label}-{suffix}@example.test"),
        Some(USER_PASSWORD),
    )
    .await?;
    let principal = db::get_principal_by_ref(pool, "user", &user.id)
        .await?
        .context("created user principal")?;
    db::upsert_organization_membership(
        pool,
        organization_id,
        &principal.id,
        "active",
        None,
        Some(management_role),
    )
    .await?;
    Ok((user, principal))
}

pub(crate) fn test_config(database_url: &str) -> Config {
    Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        ..Config::default()
    }
}

pub(crate) async fn test_server(database_url: &str) -> Result<TestServer> {
    let app = startup::init_app_router_with_db_and_admin(
        test_config(database_url),
        database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await?;
    Ok(TestServer::new(app))
}

pub(crate) async fn login_user(
    server: &TestServer,
    username: &str,
    organization_id: &str,
) -> Result<String> {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": username,
            "client_secret": USER_PASSWORD,
            "organization_id": organization_id,
        }))
        .await;
    assert_eq!(response.status_code(), 200);
    Ok(response.json::<Value>()["access_token"]
        .as_str()
        .context("organization access token")?
        .to_owned())
}

pub(crate) async fn login_platform_admin(server: &TestServer) -> Result<String> {
    let response = server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET,
        }))
        .await;
    assert_eq!(response.status_code(), 200);
    Ok(response.json::<Value>()["access_token"]
        .as_str()
        .context("platform access token")?
        .to_owned())
}

pub(crate) async fn application_count_with_scope(
    pool: &PgPool,
    role_name: &str,
    scope: &str,
    tenant_id: Option<&str>,
) -> Result<i64> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET LOCAL ROLE \"{role_name}\""
    )))
    .execute(&mut *transaction)
    .await?;
    sqlx::query("SELECT set_config('keylo.scope', $1, true)")
        .bind(scope)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(tenant_id.unwrap_or_default())
        .execute(&mut *transaction)
        .await?;
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM applications")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok(count)
}
