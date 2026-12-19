//! K3 acceptance for the legacy identity-source creator under forced RLS.
//!
//! The compatibility creator has no authenticated Tenant actor. It must use
//! explicit Global scope while validating a fixed Organization, then leave the
//! pooled connection clean for the next request.

use keylo::db::{create_identity_source, init_db_pool, run_migrations, CreateIdentitySourceParams};
use serde_json::{json, Value};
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
    let tenant_id = format!("k3-identity-bootstrap-tenant-{label}-{suffix}");
    let organization_id = format!("k3-identity-bootstrap-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 identity bootstrap Tenant {label}"))
    .execute(pool)
    .await
    .expect("create identity bootstrap Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'internal', $4, $5)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("K3 identity bootstrap Organization {label}"))
    .bind(status)
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create identity bootstrap Organization");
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
        "identity source scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "identity source Tenant setting must clear after commit"
    );
}

fn source_params<'a>(
    name: &'a str,
    organization_id: Option<&'a str>,
    active: bool,
    config: &'a Value,
    claim_mapping: &'a Value,
) -> CreateIdentitySourceParams<'a> {
    CreateIdentitySourceParams {
        name,
        source_type: "oidc_upstream",
        display_name: "K3 identity RLS bootstrap source",
        description: None,
        config,
        claim_mapping,
        jit_enabled: true,
        auto_link_enabled: true,
        active,
        allowed_user_class: "internal_employee",
        organization_strategy: if organization_id.is_some() {
            "fixed"
        } else {
            "none"
        },
        organization_id,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_source_creator_bootstraps_global_scope_under_forced_rls() {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_id, organization_id) =
        create_organization(&pool, &suffix, "active", "active").await;
    let (disabled_tenant_id, disabled_organization_id) =
        create_organization(&pool, &suffix, "disabled", "disabled").await;
    let config = json!({
        "issuer": "https://idp.example.test/",
        "client_id": "k3-identity-bootstrap-client",
        "client_secret": "k3-identity-bootstrap-secret",
        "redirect_uri": "https://keylo.example.test/callback"
    });
    let claim_mapping = json!({});
    let role = format!("k3_identity_source_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let fixture = fixture_pool(&database_url, &role).await;

    let platform_source = create_identity_source(
        &fixture,
        source_params(
            &format!("k3-identity-bootstrap-platform-{suffix}"),
            None,
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("platform source must use explicit Global scope");
    assert_pool_scope_is_clear(&fixture).await;

    let organization_source = create_identity_source(
        &fixture,
        source_params(
            &format!("k3-identity-bootstrap-organization-{suffix}"),
            Some(&organization_id),
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("fixed Organization source must validate through Global scope");
    assert_eq!(
        organization_source.organization_id.as_deref(),
        Some(organization_id.as_str())
    );
    assert_pool_scope_is_clear(&fixture).await;

    let unknown_organization_id = format!("k3-identity-bootstrap-unknown-{suffix}");
    let unknown_error = create_identity_source(
        &fixture,
        source_params(
            &format!("k3-identity-bootstrap-unknown-source-{suffix}"),
            Some(&unknown_organization_id),
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect_err("unknown Organization must fail closed");
    assert!(
        unknown_error
            .to_string()
            .contains("identity_source_organization_not_found"),
        "unexpected unknown Organization error: {unknown_error:#}"
    );
    assert_pool_scope_is_clear(&fixture).await;

    let disabled_error = create_identity_source(
        &fixture,
        source_params(
            &format!("k3-identity-bootstrap-disabled-source-{suffix}"),
            Some(&disabled_organization_id),
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect_err("disabled Organization must fail closed");
    assert!(
        disabled_error
            .to_string()
            .contains("identity_source_organization_not_active"),
        "unexpected disabled Organization error: {disabled_error:#}"
    );
    assert_pool_scope_is_clear(&fixture).await;
    fixture.close().await;

    sqlx::query("DELETE FROM identity_sources WHERE id = ANY($1)")
        .bind(vec![platform_source.id, organization_source.id])
        .execute(&pool)
        .await
        .expect("clean identity bootstrap sources");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_id, disabled_organization_id])
        .execute(&pool)
        .await
        .expect("clean identity bootstrap organizations");
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_id, disabled_tenant_id])
        .execute(&pool)
        .await
        .expect("clean identity bootstrap Tenants");
    drop_fixture_role(&pool, &role).await;
}
