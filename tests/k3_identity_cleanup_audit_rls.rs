//! K3 identity cleanup and audit scope acceptance under FORCE RLS.
//!
//! Identity source reconfiguration and unlink cleanup use the same verified
//! Tenant transaction. Platform source maintenance uses explicit Global scope.
//! This test runs through a NOSUPERUSER/NOBYPASSRLS role so an omitted scope
//! cannot be hidden by a privileged database connection.

use chrono::Utc;
use keylo::db::{
    create_external_user_mapping, create_identity_source_scoped, create_refresh_session,
    create_user, get_principal_by_ref, init_db_pool, run_migrations,
    unlink_external_user_mapping_and_revoke_sessions_scoped, update_identity_source,
    upsert_organization_membership, CreateIdentitySourceParams, CreateRefreshSessionParams,
    ExternalIdentityUnlinkAudit, UpdateIdentitySourceParams,
};
use serde_json::json;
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

fn source_params<'a>(
    name: &'a str,
    organization_id: Option<&'a str>,
    config: &'a serde_json::Value,
) -> CreateIdentitySourceParams<'a> {
    CreateIdentitySourceParams {
        name,
        source_type: "oidc_upstream",
        display_name: "K3 identity cleanup source",
        description: None,
        config,
        claim_mapping: &serde_json::Value::Null,
        jit_enabled: true,
        auto_link_enabled: true,
        active: true,
        allowed_user_class: "external_customer",
        organization_strategy: if organization_id.is_some() {
            "fixed"
        } else {
            "none"
        },
        organization_id,
    }
}

async fn create_fixture_organization(pool: &PgPool, suffix: &str) -> (String, String, String) {
    let tenant_id = format!("k3-identity-cleanup-tenant-{suffix}");
    let organization_id = format!("k3-identity-cleanup-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("K3 identity cleanup Tenant")
    .execute(pool)
    .await
    .expect("create identity cleanup Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("K3 identity cleanup Organization")
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create identity cleanup Organization");
    (
        tenant_id,
        organization_id,
        format!("k3-identity-cleanup-user-{suffix}"),
    )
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
        .expect("grant identity cleanup fixture access");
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

async fn assert_scope_is_clear(pool: &PgPool) {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await
    .expect("read identity cleanup scope settings");
    assert!(
        scope.is_none(),
        "identity cleanup scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "identity cleanup Tenant setting must clear after commit"
    );
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_cleanup_and_audit_keep_tenant_and_global_scope_under_forced_rls(
) -> anyhow::Result<()> {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_id, organization_id, username) = create_fixture_organization(&pool, &suffix).await;
    let user = create_user(
        &pool,
        &username,
        &format!("{username}@example.test"),
        Some("K3-Identity-Cleanup-Password#42"),
    )
    .await?;
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await?
        .expect("identity cleanup Principal exists");
    upsert_organization_membership(
        &pool,
        &organization_id,
        &principal.id,
        "active",
        None,
        Some("member"),
    )
    .await?;

    let tenant_config = json!({
        "issuer": "https://identity.example.test/tenant",
        "client_id": "k3-identity-cleanup-tenant",
        "client_secret": "k3-identity-cleanup-secret",
        "redirect_uri": "https://keylo.example.test/identity/callback"
    });
    let tenant_source = create_identity_source_scoped(
        &pool,
        Some(&principal.id),
        Some(&organization_id),
        source_params(
            &format!("k3-identity-cleanup-tenant-source-{suffix}"),
            Some(&organization_id),
            &tenant_config,
        ),
    )
    .await?;
    let provider = format!("oidc_upstream:{}", tenant_source.id);
    create_external_user_mapping(&pool, &provider, "k3-cleanup-subject", &user.id, None).await?;

    let session_id = format!("k3-identity-cleanup-session-{suffix}");
    let refresh_token_id = format!("k3-identity-cleanup-token-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal.id,
            client_id: &provider,
            organization_id: Some(&organization_id),
            refresh_token_id: &refresh_token_id,
            refresh_token: &format!("k3-identity-cleanup-refresh-{suffix}"),
            access_jti: &format!("k3-identity-cleanup-access-{suffix}"),
            login_ip: None,
            user_agent: Some("k3-identity-cleanup"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await?;

    let platform_config = json!({
        "issuer": "https://identity.example.test/platform",
        "client_id": "k3-identity-cleanup-platform",
        "client_secret": "k3-identity-cleanup-platform-secret",
        "redirect_uri": "https://keylo.example.test/platform/callback"
    });
    let platform_source = create_identity_source_scoped(
        &pool,
        None,
        None,
        source_params(
            &format!("k3-identity-cleanup-platform-source-{suffix}"),
            None,
            &platform_config,
        ),
    )
    .await?;

    let role = format!("k3_identity_cleanup_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture = fixture_pool(&database_url, &role).await;

    let tenant_updated_config = json!({
        "issuer": "https://identity.example.test/tenant-updated",
        "client_id": "k3-identity-cleanup-tenant-updated",
        "client_secret": "k3-identity-cleanup-secret-updated",
        "redirect_uri": "https://keylo.example.test/identity/callback"
    });
    update_identity_source(
        &fixture,
        UpdateIdentitySourceParams {
            id: &tenant_source.id,
            display_name: Some("K3 identity cleanup tenant updated"),
            description: None,
            config: Some(&tenant_updated_config),
            claim_mapping: None,
            jit_enabled: None,
            auto_link_enabled: None,
            active: None,
            allowed_user_class: None,
            organization_strategy: None,
            organization_id: None,
        },
        Some(&principal.id),
        Some(&principal.id),
        Some(&organization_id),
    )
    .await?
    .expect("Tenant identity source update must succeed");
    assert_scope_is_clear(&fixture).await;

    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM refresh_sessions WHERE id = $1")
            .bind(&session_id)
            .fetch_one(&pool)
            .await?;
    assert!(
        revoked,
        "source reconfiguration must revoke its refresh session"
    );
    let tenant_reconfigure_audit: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'identity_source.reconfigured'
           AND detail LIKE $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(format!("%source_id={}%", tenant_source.id))
    .fetch_optional(&pool)
    .await?;
    assert_eq!(
        tenant_reconfigure_audit.as_deref(),
        Some(tenant_id.as_str())
    );

    let unlink_result = unlink_external_user_mapping_and_revoke_sessions_scoped(
        &fixture,
        Some(&principal.id),
        Some(&organization_id),
        &provider,
        &user.id,
        ExternalIdentityUnlinkAudit {
            revoke_reason: "k3_identity_cleanup_unlinked",
            audit_event: "identity_source.account.k3_cleanup_unlinked",
            audit_actor: Some(&principal.id),
            audit_detail: Some("k3_identity_cleanup_unlink"),
        },
    )
    .await?;
    assert_eq!(
        unlink_result,
        keylo::db::ExternalUserMappingUnlinkResult::Unlinked
    );
    assert_scope_is_clear(&fixture).await;

    let tenant_unlink_audit: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'identity_source.account.k3_cleanup_unlinked'
           AND detail = 'k3_identity_cleanup_unlink; revoked_refresh_sessions=0'
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&pool)
    .await?;
    assert_eq!(tenant_unlink_audit.as_deref(), Some(tenant_id.as_str()));

    let platform_updated_config = json!({
        "issuer": "https://identity.example.test/platform-updated",
        "client_id": "k3-identity-cleanup-platform-updated",
        "client_secret": "k3-identity-cleanup-platform-secret-updated",
        "redirect_uri": "https://keylo.example.test/platform/callback"
    });
    update_identity_source(
        &fixture,
        UpdateIdentitySourceParams {
            id: &platform_source.id,
            display_name: Some("K3 identity cleanup platform updated"),
            description: None,
            config: Some(&platform_updated_config),
            claim_mapping: None,
            jit_enabled: None,
            auto_link_enabled: None,
            active: None,
            allowed_user_class: None,
            organization_strategy: None,
            organization_id: None,
        },
        None,
        None,
        None,
    )
    .await?
    .expect("Global platform identity source update must succeed");
    assert_scope_is_clear(&fixture).await;
    let global_reconfigure_audit: Option<Option<String>> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'identity_source.reconfigured'
           AND actor IS NULL
           AND detail LIKE $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(format!("%source_id={}%", platform_source.id))
    .fetch_optional(&pool)
    .await?;
    assert_eq!(global_reconfigure_audit, Some(None));

    fixture.close().await;
    sqlx::query("DELETE FROM audit_logs WHERE detail LIKE ANY($1)")
        .bind(vec![
            format!("%source_id={}%", tenant_source.id),
            format!("%source_id={}%", platform_source.id),
            "%k3_identity_cleanup_unlink%".to_string(),
        ])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM refresh_sessions WHERE id = $1")
        .bind(&session_id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM external_user_mappings WHERE user_id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM identity_sources WHERE id = ANY($1)")
        .bind(vec![tenant_source.id, platform_source.id])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_id)
        .execute(&pool)
        .await?;
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(&pool)
        .await?;
    pool.close().await;
    Ok(())
}
