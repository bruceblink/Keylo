//! K3 acceptance for the security-state recheck audit write under FORCE RLS.
//!
//! The recheck transaction starts without a Tenant selector. It must resolve
//! the verified user's single active Tenant, or select explicit Global scope
//! for a platform-only user, before the audit trigger and policy inspect the
//! inserted row.

use keylo::db::{
    create_user, get_principal_by_ref, init_db_pool, run_migrations, LoginRecheckDecision,
    PostgresSecurityStateStore,
};
use keylo::models::Organization;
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

async fn create_isolated_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> (String, Organization) {
    let tenant_id = format!("k3-security-audit-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 security audit Tenant {label}"))
    .execute(pool)
    .await
    .expect("create security audit Tenant");

    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-security-audit-org-{label}-{suffix}"))
    .bind(format!("k3-security-audit-org-{label}-{suffix}-slug"))
    .bind(format!("K3 security audit Organization {label}"))
    .bind(&tenant_id)
    .fetch_one(pool)
    .await
    .expect("create security audit Organization");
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
        .expect("grant security-state fixture role access");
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
        "security-state scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "security-state Tenant setting must clear after commit"
    );
}

async fn recheck_audit_count(pool: &PgPool, user_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE event_type = 'auth.login.recheck' AND actor = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read security-state recheck audit count")
}

async fn attach_recheck_memberships(
    pool: &PgPool,
    organization_a: &keylo::models::Organization,
    organization_b: &keylo::models::Organization,
    tenant_principal: &keylo::models::Principal,
    ambiguous_principal: &keylo::models::Principal,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO organization_memberships
            (organization_id, principal_id, status, management_role)
         VALUES ($1, $2, 'active', 'member'),
                ($1, $3, 'active', 'member'),
                ($4, $3, 'active', 'member')",
    )
    .bind(&organization_a.id)
    .bind(&tenant_principal.id)
    .bind(&ambiguous_principal.id)
    .bind(&organization_b.id)
    .execute(pool)
    .await?;

    Ok(())
}

async fn create_recheck_users(
    pool: &PgPool,
    suffix: &str,
) -> anyhow::Result<(
    keylo::models::User,
    keylo::models::User,
    keylo::models::User,
)> {
    let tenant_user = create_user(
        pool,
        &format!("k3-security-audit-tenant-user-{suffix}"),
        &format!("k3-security-audit-tenant-user-{suffix}@example.test"),
        Some("K3-Security-Audit-Password-42!"),
    )
    .await?;
    let platform_user = create_user(
        pool,
        &format!("k3-security-audit-platform-user-{suffix}"),
        &format!("k3-security-audit-platform-user-{suffix}@example.test"),
        Some("K3-Security-Audit-Password-42!"),
    )
    .await?;
    let ambiguous_user = create_user(
        pool,
        &format!("k3-security-audit-ambiguous-user-{suffix}"),
        &format!("k3-security-audit-ambiguous-user-{suffix}@example.test"),
        Some("K3-Security-Audit-Password-42!"),
    )
    .await?;

    Ok((tenant_user, platform_user, ambiguous_user))
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn security_state_recheck_bootstraps_audit_scope_under_forced_rls() -> anyhow::Result<()> {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, organization_a) = create_isolated_organization(&pool, &suffix, "a").await;
    let (tenant_b, organization_b) = create_isolated_organization(&pool, &suffix, "b").await;

    let (tenant_user, platform_user, ambiguous_user) = create_recheck_users(&pool, &suffix).await?;

    let tenant_principal = get_principal_by_ref(&pool, "user", &tenant_user.id)
        .await?
        .expect("Tenant security audit Principal exists");
    let ambiguous_principal = get_principal_by_ref(&pool, "user", &ambiguous_user.id)
        .await?
        .expect("ambiguous security audit Principal exists");
    attach_recheck_memberships(
        &pool,
        &organization_a,
        &organization_b,
        &tenant_principal,
        &ambiguous_principal,
    )
    .await?;

    let role = format!("k3_security_audit_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let fixture = fixture_pool(&database_url, &role).await;
    let store = PostgresSecurityStateStore::new(&fixture);

    let tenant_digest = [0xD1; 32];
    assert_eq!(
        store
            .recheck_verified_user(&tenant_user, &tenant_digest, 3)
            .await,
        LoginRecheckDecision::Cleared,
        "Tenant user recheck must write its audit row under verified Tenant scope"
    );
    assert_eq!(recheck_audit_count(&pool, &tenant_user.id).await, 1);
    assert_pool_scope_is_clear(&fixture).await;

    let platform_digest = [0xD2; 32];
    assert_eq!(
        store
            .recheck_verified_user(&platform_user, &platform_digest, 3)
            .await,
        LoginRecheckDecision::Cleared,
        "platform-only user recheck must write its audit row under Global scope"
    );
    assert_eq!(recheck_audit_count(&pool, &platform_user.id).await, 1);
    assert_pool_scope_is_clear(&fixture).await;

    let ambiguous_digest = [0xD3; 32];
    assert_eq!(
        store
            .recheck_verified_user(&ambiguous_user, &ambiguous_digest, 3)
            .await,
        LoginRecheckDecision::Unavailable,
        "ambiguous user Tenant membership must fail closed"
    );
    assert_eq!(recheck_audit_count(&pool, &ambiguous_user.id).await, 0);
    assert_pool_scope_is_clear(&fixture).await;

    check_account_login_scopes(
        &store,
        &pool,
        &fixture,
        &ambiguous_user,
        &ambiguous_principal,
        &organization_a,
        &suffix,
    )
    .await?;
    fixture.close().await;

    sqlx::query("DELETE FROM audit_logs WHERE actor = ANY($1)")
        .bind(vec![
            tenant_user.id.clone(),
            platform_user.id.clone(),
            ambiguous_user.id.clone(),
        ])
        .execute(&pool)
        .await?;
    for digest in [tenant_digest, platform_digest, ambiguous_digest] {
        sqlx::query("DELETE FROM security_login_states WHERE key_digest = $1")
            .bind(digest.as_slice())
            .execute(&pool)
            .await?;
    }
    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = ANY($1)")
        .bind(vec![
            tenant_principal.id.clone(),
            ambiguous_principal.id.clone(),
        ])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM principals WHERE id = ANY($1)")
        .bind(vec![tenant_principal.id, ambiguous_principal.id])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![tenant_user.id, platform_user.id, ambiguous_user.id])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_a, tenant_b])
        .execute(&pool)
        .await?;
    drop_fixture_role(&pool, &role).await;
    pool.close().await;
    Ok(())
}

/// 验证账号级和组织级登录审计的读取范围及撤权。
async fn check_account_login_scopes(
    store: &PostgresSecurityStateStore<'_>,
    pool: &PgPool,
    fixture: &PgPool,
    ambiguous_user: &keylo::models::User,
    ambiguous_principal: &keylo::models::Principal,
    organization_a: &Organization,
    suffix: &str,
) -> anyhow::Result<()> {
    // 仅账号登录入口允许无组织的多租户复核。租户读取不能看到全局事件。
    let global_key = keylo::security_state_key::SecurityStateKey::lock(suffix, "account-login")
        .map_err(|_| anyhow::anyhow!("invalid test security key"))?;
    assert_eq!(
        store
            .recheck_account_login_typed(ambiguous_user, &global_key, 3, None)
            .await,
        LoginRecheckDecision::Cleared
    );
    let global_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'auth.login.recheck'
         AND actor = $1 AND tenant_id IS NULL",
    )
    .bind(&ambiguous_user.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(global_count, 1);
    let scoped_key =
        keylo::security_state_key::SecurityStateKey::lock(suffix, "organization-login")
            .map_err(|_| anyhow::anyhow!("invalid test security key"))?;
    assert_eq!(
        store
            .recheck_account_login_typed(ambiguous_user, &scoped_key, 3, Some(&organization_a.id))
            .await,
        LoginRecheckDecision::Cleared
    );
    let mut tx = fixture.begin().await?;
    keylo::db::set_tenant_context_for_organization(
        &mut tx,
        &ambiguous_principal.id,
        &organization_a.id,
    )
    .await?;
    let visible: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'auth.login.recheck' AND actor = $1",
    )
    .bind(&ambiguous_user.id)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(visible, 1, "tenant may see only its own scoped login event");
    tx.commit().await?;
    sqlx::query(
        "UPDATE organization_memberships SET status = 'removed'
        WHERE organization_id = $1 AND principal_id = $2",
    )
    .bind(&organization_a.id)
    .bind(&ambiguous_principal.id)
    .execute(pool)
    .await?;
    let revoked_key = keylo::security_state_key::SecurityStateKey::lock(suffix, "revoked-login")
        .map_err(|_| anyhow::anyhow!("invalid test security key"))?;
    assert_eq!(
        store
            .recheck_account_login_typed(ambiguous_user, &revoked_key, 3, Some(&organization_a.id))
            .await,
        LoginRecheckDecision::Unavailable
    );
    assert_pool_scope_is_clear(fixture).await;
    Ok(())
}
