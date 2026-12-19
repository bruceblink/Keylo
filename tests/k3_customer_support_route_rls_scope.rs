//! K3 customer-support route Tenant claim lookup under FORCE RLS.
//!
//! The route resolves a grant's active Organization after the support decision
//! and must use explicit Global scope before reading the organization mapping.

use keylo::db::{get_active_organization_tenant_id, init_db_pool, run_migrations};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
    status: &str,
) -> (String, String) {
    let tenant_id = format!("k3-customer-support-route-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 customer-support route Tenant {label}"))
    .execute(pool)
    .await
    .expect("create customer-support route Tenant");

    let organization_id = format!("k3-customer-support-route-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', $4, $5)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("K3 customer-support route Organization {label}"))
    .bind(status)
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create customer-support route Organization");
    (tenant_id, organization_id)
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("create non-bypass RLS fixture role");
    let grant_sql = format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT ON public.organizations TO \"{role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_sql))
        .execute(pool)
        .await
        .expect("grant organization lookup access");
}

async fn fixture_pool(database_url: &str, role: &str) -> PgPool {
    let options = PgConnectOptions::from_str(database_url)
        .expect("parse acceptance database URL")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect through non-bypass fixture role")
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await
    .expect("read customer-support route pool scope");
    assert!(
        scope.is_none(),
        "route lookup scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "route lookup Tenant setting must clear after commit"
    );
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn customer_support_tenant_lookup_bootstraps_global_scope_under_forced_rls() {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_id, active_organization_id) =
        create_organization(&pool, &suffix, "active", "active").await;
    let (disabled_tenant_id, disabled_organization_id) =
        create_organization(&pool, &suffix, "disabled", "disabled").await;

    let role = format!("k3_customer_support_route_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let fixture = fixture_pool(&database_url, &role).await;

    assert_eq!(
        get_active_organization_tenant_id(&fixture, &active_organization_id)
            .await
            .expect("active Organization Tenant lookup must succeed"),
        Some(tenant_id.clone())
    );
    assert_pool_scope_is_clear(&fixture).await;
    assert_eq!(
        get_active_organization_tenant_id(&fixture, &disabled_organization_id)
            .await
            .expect("disabled Organization lookup must succeed"),
        None,
        "disabled Organization must not mint a support Tenant claim"
    );
    assert_pool_scope_is_clear(&fixture).await;
    assert_eq!(
        get_active_organization_tenant_id(&fixture, "k3-customer-support-route-missing")
            .await
            .expect("unknown Organization lookup must succeed"),
        None,
        "unknown Organization must not mint a support Tenant claim"
    );
    assert_pool_scope_is_clear(&fixture).await;
    fixture.close().await;

    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![active_organization_id, disabled_organization_id])
        .execute(&pool)
        .await
        .expect("clean customer-support route Organizations");
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_id, disabled_tenant_id])
        .execute(&pool)
        .await
        .expect("clean customer-support route Tenants");
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(&pool)
        .await
        .expect("drop non-bypass RLS fixture role");
}
