//! K3 RLS acceptance for organization service and OIDC registration locks.
//!
//! The application functions run through a NOSUPERUSER/NOBYPASSRLS role. Their
//! first organization lookup must bootstrap an explicit Global scope before
//! FORCE RLS evaluates the lock query.

use keylo::db::{
    create_oidc_client_as_organization_manager, create_organization, create_service_client,
    create_user, get_principal_by_ref, init_db_pool, run_migrations, set_organization_status,
    set_user_class, upsert_organization_membership, CreateServiceClientParams,
};
use keylo::models::{
    CreateOidcClientRequest, ORGANIZATION_STATUS_DISABLED, USER_CLASS_INTERNAL_EMPLOYEE,
};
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

async fn assert_fixture_identity(pool: &PgPool, role: &str) {
    let (session_user, current_user): (String, String) =
        sqlx::query_as("SELECT session_user, current_user")
            .fetch_one(pool)
            .await
            .expect("read fixture role identity");
    assert_ne!(
        session_user, role,
        "the fixture must use SET ROLE at startup"
    );
    assert_eq!(current_user, role);
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await
    .expect("read fixture pool scope settings");
    assert!(scope.is_none(), "scope must clear after lock transaction");
    assert!(
        tenant.is_none(),
        "tenant id must clear after lock transaction"
    );
}

fn service_params<'a>(
    service_id: &'a str,
    organization_id: &'a str,
) -> CreateServiceClientParams<'a> {
    CreateServiceClientParams {
        service_id,
        service_secret: "K3-Service-Lock-Secret-123456",
        name: "K3 lock service",
        description: None,
        organization_id: Some(organization_id),
        allowed_scopes: &[],
        allowed_audiences: &[],
        integration_type: "internal",
        introspection_allowed: false,
        token_ttl_seconds: None,
        owner: None,
        contact: None,
    }
}

fn oidc_request(client_id: String) -> CreateOidcClientRequest {
    CreateOidcClientRequest {
        client_id,
        client_secret: Some("K3-OIDC-Lock-Secret-123456".to_string()),
        name: "K3 lock OIDC client".to_string(),
        description: None,
        client_type: "confidential".to_string(),
        redirect_uris: vec!["https://client.example.test/callback".to_string()],
        grant_types: None,
        scopes: None,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn organization_registration_locks_bootstrap_global_scope_under_forced_rls() {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let active = create_organization(
        &pool,
        &format!("k3-lock-active-{suffix}"),
        "K3 lock active organization",
        "customer",
    )
    .await
    .expect("create active organization");
    let disabled = create_organization(
        &pool,
        &format!("k3-lock-disabled-{suffix}"),
        "K3 lock disabled organization",
        "customer",
    )
    .await
    .expect("create disabled organization");
    set_organization_status(&pool, &disabled.id, ORGANIZATION_STATUS_DISABLED)
        .await
        .expect("disable organization")
        .expect("disabled organization must exist");
    let manager = create_user(
        &pool,
        &format!("k3-lock-manager-{suffix}"),
        &format!("k3-lock-manager-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create organization manager");
    set_user_class(
        &pool,
        &manager.id,
        USER_CLASS_INTERNAL_EMPLOYEE,
        Some("k3 organization lock acceptance"),
    )
    .await
    .expect("classify organization manager")
    .expect("organization manager must exist");
    let manager_principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await
        .expect("read organization manager principal")
        .expect("organization manager principal must exist");
    upsert_organization_membership(
        &pool,
        &active.id,
        &manager_principal.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("activate organization manager membership");

    let role = format!("k3_lock_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let fixture = fixture_pool(&database_url, &role).await;
    assert_fixture_identity(&fixture, &role).await;

    let service_id = format!("k3-lock-service-{suffix}");
    create_service_client(&fixture, service_params(&service_id, &active.id))
        .await
        .expect("service registration must lock through explicit Global scope");
    let oidc_id = format!("k3-lock-oidc-{suffix}");
    create_oidc_client_as_organization_manager(
        &fixture,
        &active.id,
        &manager_principal.id,
        &oidc_request(oidc_id.clone()),
    )
    .await
    .expect("OIDC organization registration must lock through explicit scope");

    let disabled_service = format!("k3-lock-disabled-service-{suffix}");
    let error = create_service_client(&fixture, service_params(&disabled_service, &disabled.id))
        .await
        .expect_err("disabled organization must reject service registration");
    assert!(error
        .to_string()
        .contains("organization_service_client_context_inactive"));
    let disabled_oidc = format!("k3-lock-disabled-oidc-{suffix}");
    let error = create_oidc_client_as_organization_manager(
        &fixture,
        &disabled.id,
        &manager_principal.id,
        &oidc_request(disabled_oidc),
    )
    .await
    .expect_err("disabled organization must reject OIDC registration");
    assert!(error.to_string().contains("organization_not_active"));

    let unknown_organization = format!("k3-lock-unknown-org-{suffix}");
    let unknown_service = format!("k3-lock-unknown-service-{suffix}");
    let error = create_service_client(
        &fixture,
        service_params(&unknown_service, &unknown_organization),
    )
    .await
    .expect_err("unknown organization must reject service registration");
    assert!(error
        .to_string()
        .contains("organization_service_client_context_inactive"));
    let unknown_oidc = format!("k3-lock-unknown-oidc-{suffix}");
    let error = create_oidc_client_as_organization_manager(
        &fixture,
        &unknown_organization,
        &manager_principal.id,
        &oidc_request(unknown_oidc),
    )
    .await
    .expect_err("unknown organization must reject OIDC registration");
    assert!(error.to_string().contains("organization_not_found"));

    assert_pool_scope_is_clear(&fixture).await;
    fixture.close().await;

    sqlx::query("DELETE FROM service_clients WHERE service_id = $1 OR service_id = $2")
        .bind(&service_id)
        .bind(&unknown_service)
        .execute(&pool)
        .await
        .expect("clean service clients");
    sqlx::query("DELETE FROM oidc_clients WHERE client_id = ANY($1)")
        .bind(vec![oidc_id])
        .execute(&pool)
        .await
        .expect("clean OIDC clients");
    sqlx::query(
        "DELETE FROM organization_memberships
         WHERE principal_id IN (
             SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = $1
         )",
    )
    .bind(&service_id)
    .execute(&pool)
    .await
    .expect("clean service memberships");
    sqlx::query("DELETE FROM principals WHERE principal_type = 'service' AND ref_id = $1")
        .bind(&service_id)
        .execute(&pool)
        .await
        .expect("clean service principal");
    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = $1")
        .bind(&manager_principal.id)
        .execute(&pool)
        .await
        .expect("clean manager membership");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&manager.id)
        .execute(&pool)
        .await
        .expect("clean organization manager");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![active.id, disabled.id])
        .execute(&pool)
        .await
        .expect("clean test organizations");
    drop_fixture_role(&pool, &role).await;
    pool.close().await;
}
