//! K3 acceptance for browser-session lookups that start without a Tenant scope.
//!
//! The opaque cookie is the only locator available before the user is known.
//! These checks run through a NOSUPERUSER/NOBYPASSRLS role to prove that the
//! lookup uses explicit Global scope before narrowing to the user's Tenant.

use anyhow::Result;
use keylo::db::{
    create_browser_session, create_user, get_principal_by_ref, init_db_pool,
    resolve_browser_session, revoke_browser_session, run_migrations,
    upsert_organization_membership,
};
use keylo::models::{OidcBrowserSession, Organization};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

struct BrowserFixture {
    tenant_ids: [String; 2],
    organization_ids: [String; 2],
    user_ids: [String; 2],
    principal_ids: [String; 2],
}

async fn admin_pool() -> Result<PgPool> {
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let pool = init_db_pool(&database_url).await?;
    run_migrations(&pool).await?;
    Ok(pool)
}

async fn create_isolated_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> Result<(String, Organization)> {
    let tenant_id = format!("k3-browser-bootstrap-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 browser bootstrap Tenant {label}"))
    .execute(pool)
    .await?;

    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-browser-bootstrap-org-{label}-{suffix}"))
    .bind(format!("k3-browser-bootstrap-org-{label}-{suffix}-slug"))
    .bind(format!("K3 browser bootstrap Organization {label}"))
    .bind(&tenant_id)
    .fetch_one(pool)
    .await?;
    Ok((tenant_id, organization))
}

async fn create_user_with_principal(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> Result<(String, String)> {
    let user = create_user(
        pool,
        &format!("k3-browser-bootstrap-user-{label}-{suffix}"),
        &format!("k3-browser-bootstrap-user-{label}-{suffix}@example.test"),
        None,
    )
    .await?;
    let principal = get_principal_by_ref(pool, "user", &user.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("browser bootstrap principal missing"))?;
    Ok((user.id, principal.id))
}

async fn prepare_fixture(pool: &PgPool, suffix: &str) -> Result<BrowserFixture> {
    let (tenant_a, organization_a) = create_isolated_organization(pool, suffix, "a").await?;
    let (tenant_b, organization_b) = create_isolated_organization(pool, suffix, "b").await?;
    let (user_a, principal_a) = create_user_with_principal(pool, suffix, "a").await?;
    let (user_b, principal_b) = create_user_with_principal(pool, suffix, "b").await?;
    upsert_organization_membership(
        pool,
        &organization_a.id,
        &principal_a,
        "active",
        None,
        Some("member"),
    )
    .await?;
    upsert_organization_membership(
        pool,
        &organization_b.id,
        &principal_b,
        "active",
        None,
        Some("member"),
    )
    .await?;
    Ok(BrowserFixture {
        tenant_ids: [tenant_a, tenant_b],
        organization_ids: [organization_a.id, organization_b.id],
        user_ids: [user_a, user_b],
        principal_ids: [principal_a, principal_b],
    })
}

async fn create_fixture_role(pool: &PgPool, role: &str) -> Result<()> {
    let role_sql = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await?;
    let grant_sql = format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_sql))
        .execute(pool)
        .await?;
    Ok(())
}

async fn drop_fixture_role(pool: &PgPool, role: &str) -> Result<()> {
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await?;
    Ok(())
}

async fn fixture_pool(database_url: &str, role: &str) -> Result<PgPool> {
    let options = PgConnectOptions::from_str(database_url)?.options([("role", role)]);
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?)
}

async fn assert_pool_scope_is_clear(pool: &PgPool) -> Result<()> {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await?;
    assert!(
        scope.is_none(),
        "browser session scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "browser session Tenant setting must clear after commit"
    );
    Ok(())
}

async fn cleanup_fixture(pool: &PgPool, fixture: &BrowserFixture) -> Result<()> {
    sqlx::query("DELETE FROM oidc_browser_sessions WHERE user_id = ANY($1)")
        .bind(fixture.user_ids.to_vec())
        .execute(pool)
        .await?;
    sqlx::query(
        "DELETE FROM organization_memberships
         WHERE organization_id = ANY($1) OR principal_id = ANY($2)",
    )
    .bind(fixture.organization_ids.to_vec())
    .bind(fixture.principal_ids.to_vec())
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM principals WHERE id = ANY($1)")
        .bind(fixture.principal_ids.to_vec())
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(fixture.user_ids.to_vec())
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(fixture.organization_ids.to_vec())
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(fixture.tenant_ids.to_vec())
        .execute(pool)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn browser_session_entry_points_bootstrap_scope_under_forced_rls() -> Result<()> {
    let pool = admin_pool().await?;
    let suffix = Uuid::new_v4().simple().to_string();
    let fixture = prepare_fixture(&pool, &suffix).await?;
    let role = format!("k3_browser_session_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await?;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture_pool = fixture_pool(&database_url, &role).await?;
    let cookie_a = format!("k3-browser-bootstrap-cookie-a-{suffix}");
    let cookie_b = format!("k3-browser-bootstrap-cookie-b-{suffix}");
    let expires_at = 4_102_444_800;

    create_browser_session(
        &fixture_pool,
        &cookie_a,
        &OidcBrowserSession {
            user_id: fixture.user_ids[0].clone(),
            expires_at,
        },
    )
    .await?;
    create_browser_session(
        &fixture_pool,
        &cookie_b,
        &OidcBrowserSession {
            user_id: fixture.user_ids[1].clone(),
            expires_at,
        },
    )
    .await?;
    assert_eq!(
        resolve_browser_session(&fixture_pool, &cookie_a)
            .await?
            .map(|session| session.user_id),
        Some(fixture.user_ids[0].clone())
    );
    assert_eq!(
        resolve_browser_session(&fixture_pool, &cookie_b)
            .await?
            .map(|session| session.user_id),
        Some(fixture.user_ids[1].clone())
    );
    assert!(revoke_browser_session(&fixture_pool, &cookie_a).await?);
    assert!(resolve_browser_session(&fixture_pool, &cookie_a)
        .await?
        .is_none());
    assert_eq!(
        resolve_browser_session(&fixture_pool, &cookie_b)
            .await?
            .map(|session| session.user_id),
        Some(fixture.user_ids[1].clone()),
        "revoking Tenant A must not hide Tenant B"
    );
    assert!(revoke_browser_session(&fixture_pool, &cookie_b).await?);
    assert!(!revoke_browser_session(&fixture_pool, "missing-browser-cookie").await?);
    assert!(
        resolve_browser_session(&fixture_pool, "missing-browser-cookie")
            .await?
            .is_none()
    );
    assert_pool_scope_is_clear(&fixture_pool).await?;
    fixture_pool.close().await;
    cleanup_fixture(&pool, &fixture).await?;
    drop_fixture_role(&pool, &role).await?;
    Ok(())
}
