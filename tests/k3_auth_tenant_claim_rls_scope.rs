//! K3 acceptance for the authenticated tenant claim lookup under FORCE RLS.
//!
//! The handler resolves an Organization selected by a user and derives the
//! Tenant from the same active membership. The lookup must select explicit
//! Global scope before reading the RLS-protected organization row.

use keylo::config::Config;
use keylo::db::{
    create_user, get_principal_by_ref, init_db_pool, run_migrations, upsert_organization_membership,
};
use keylo::errors::AuthError;
use keylo::handlers::issue_external_user_session;
use keylo::models::Organization;
use keylo::state::AppState;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use std::sync::Arc;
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

async fn create_isolated_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> (String, Organization) {
    let tenant_id = format!("k3-auth-tenant-claim-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 auth tenant claim Tenant {label}"))
    .execute(pool)
    .await
    .expect("create auth tenant claim Tenant");

    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-auth-tenant-claim-org-{label}-{suffix}"))
    .bind(format!("k3-auth-tenant-claim-org-{label}-{suffix}-slug"))
    .bind(format!("K3 auth tenant claim Organization {label}"))
    .bind(&tenant_id)
    .fetch_one(pool)
    .await
    .expect("create auth tenant claim Organization");
    (tenant_id, organization)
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
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_sql))
        .execute(pool)
        .await
        .expect("grant fixture role database access");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("drop non-bypass RLS fixture role");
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
    .expect("read fixture pool scope settings");
    assert!(
        scope.is_none(),
        "auth tenant claim scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "auth tenant claim Tenant setting must clear after commit"
    );
}

fn test_config(database_url: &str) -> Config {
    Config {
        environment: "test".to_string(),
        database_url: database_url.to_string(),
        redis_url: None,
        oauth_state_backend: "local".to_string(),
        security_state_backend: "local".to_string(),
        session_policy: "multi_session".to_string(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: false,
        ..Config::default()
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn auth_tenant_claim_lookup_bootstraps_global_scope_under_forced_rls() {
    let pool = admin_pool().await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, organization_a) = create_isolated_organization(&pool, &suffix, "a").await;
    let (tenant_b, organization_b) = create_isolated_organization(&pool, &suffix, "b").await;
    let user = create_user(
        &pool,
        &format!("k3-auth-tenant-claim-user-{suffix}"),
        &format!("k3-auth-tenant-claim-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create auth tenant claim user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read auth tenant claim principal")
        .expect("auth tenant claim principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal.id,
        "active",
        None,
        Some("member"),
    )
    .await
    .expect("activate auth tenant claim membership");

    let role = format!("k3_auth_tenant_claim_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let fixture = fixture_pool(&database_url, &role).await;
    let state = AppState::new(test_config(&database_url), Some(Arc::new(fixture.clone())))
        .expect("initialize auth tenant claim AppState");

    let response = issue_external_user_session(
        &state,
        &fixture,
        &user,
        "k3-auth-tenant-claim-client",
        Some(&organization_a.id),
    )
    .await
    .expect("Tenant A login must derive its Tenant claim");
    let claims = state
        .jwt_keys
        .decode_token(&response.access_token)
        .expect("decode Tenant A access token");
    assert_eq!(
        claims.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert_eq!(claims.tenant_id.as_deref(), Some(tenant_a.as_str()));
    assert_pool_scope_is_clear(&fixture).await;

    let cross_tenant = issue_external_user_session(
        &state,
        &fixture,
        &user,
        "k3-auth-tenant-claim-client",
        Some(&organization_b.id),
    )
    .await;
    assert!(matches!(cross_tenant, Err(AuthError::Forbidden)));
    assert_pool_scope_is_clear(&fixture).await;

    let unknown_organization = issue_external_user_session(
        &state,
        &fixture,
        &user,
        "k3-auth-tenant-claim-client",
        Some("k3-auth-tenant-claim-unknown-organization"),
    )
    .await;
    assert!(matches!(unknown_organization, Err(AuthError::Forbidden)));
    assert_pool_scope_is_clear(&fixture).await;

    drop(state);
    fixture.close().await;
    sqlx::query("DELETE FROM audit_logs WHERE actor = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean auth tenant claim audit rows");
    assert!(keylo::db::delete_user(&pool, &user.id, None)
        .await
        .expect("delete auth tenant claim user"));
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await
        .expect("clean auth tenant claim organizations");
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_a, tenant_b])
        .execute(&pool)
        .await
        .expect("clean auth tenant claim Tenants");
    drop_fixture_role(&pool, &role).await;
}
