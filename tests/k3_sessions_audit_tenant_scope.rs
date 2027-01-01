//! K3 browser sessions and audit Tenant scope 验收。
//!
//! This PostgreSQL 17 test covers session/audit backfill, platform NULL scope,
//! cross-Tenant rejection, migration idempotence, and transaction context reuse.

use chrono::Utc;
use keylo::db::{
    create_audit_log, create_authorization_audit_log_in_organization, create_browser_session,
    create_organization, create_refresh_session, create_user, current_tenant_context, delete_user,
    get_principal_by_ref, init_db_pool, require_tenant_context, resolve_browser_session,
    revoke_browser_session, revoke_refresh_session, run_migrations, set_tenant_context_for_user,
    set_user_active, upsert_organization_membership, CreateRefreshSessionParams,
};
use keylo::models::OidcBrowserSession;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for the K3 PostgreSQL acceptance test");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    // 旧 sessions 的迁移重放在 keylo_legacy_session_retirement 的历史结构测试中执行。
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn sessions_and_audit_objects_keep_tenant_scope_and_context_boundary() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-audit-org-{suffix}"),
        "K3 Audit Tenant Organization",
        "customer",
    )
    .await
    .expect("create audit organization fixture");
    let other_tenant_id = format!("k3-audit-other-tenant-{suffix}");
    let other_organization_id = format!("k3-audit-other-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 Other Audit Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("k3-audit-other-tenant-{suffix}"))
    .execute(&pool)
    .await
    .expect("create second Tenant fixture");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Other Audit Organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("k3-audit-other-org-{suffix}"))
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .expect("create second Organization fixture");

    let tenant_user = create_user(
        &pool,
        &format!("k3-audit-user-{suffix}"),
        &format!("k3-audit-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create tenant user");
    let tenant_principal = get_principal_by_ref(&pool, "user", &tenant_user.id)
        .await
        .expect("read tenant user Principal")
        .expect("tenant user Principal must exist");
    upsert_organization_membership(
        &pool,
        &organization.id,
        &tenant_principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create tenant user membership");

    let platform_user = create_user(
        &pool,
        &format!("k3-platform-user-{suffix}"),
        &format!("k3-platform-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create platform user");

    let tenant_session_id = format!("k3-tenant-session-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &tenant_session_id,
            principal_id: &tenant_principal.id,
            client_id: "k3-tenant",
            organization_id: Some(&organization.id),
            refresh_token_id: &tenant_session_id,
            refresh_token: &format!("k3-session-token-{suffix}"),
            access_jti: &tenant_session_id,
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create tenant session");
    let tenant_session_scope: String =
        sqlx::query_scalar("SELECT tenant_id FROM refresh_sessions WHERE id = $1")
            .bind(&tenant_session_id)
            .fetch_one(&pool)
            .await
            .expect("read tenant session scope");
    assert_eq!(tenant_session_scope, "tenant-default");

    let platform_session_id = format!("k3-platform-session-{suffix}");
    let platform_principal = get_principal_by_ref(&pool, "user", &platform_user.id)
        .await
        .expect("read platform principal")
        .expect("platform principal exists");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &platform_session_id,
            principal_id: &platform_principal.id,
            client_id: "k3-platform",
            organization_id: None,
            refresh_token_id: &platform_session_id,
            refresh_token: &format!("k3-platform-session-token-{suffix}"),
            access_jti: &platform_session_id,
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create platform session");
    let platform_session_scope: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM refresh_sessions WHERE id = $1")
            .bind(&platform_session_id)
            .fetch_one(&pool)
            .await
            .expect("read platform session scope");
    assert!(platform_session_scope.is_none());

    let browser_cookie = format!("k3-browser-cookie-{suffix}");
    create_browser_session(
        &pool,
        &browser_cookie,
        &OidcBrowserSession {
            user_id: tenant_user.id.clone(),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create tenant browser session");
    let browser_scope: String =
        sqlx::query_scalar("SELECT tenant_id FROM oidc_browser_sessions WHERE session_hash = $1")
            .bind(keylo::models::browser_session_hash(&browser_cookie))
            .fetch_one(&pool)
            .await
            .expect("read browser session scope");
    assert_eq!(browser_scope, "tenant-default");

    let platform_browser_cookie = format!("k3-platform-browser-cookie-{suffix}");
    create_browser_session(
        &pool,
        &platform_browser_cookie,
        &OidcBrowserSession {
            user_id: platform_user.id.clone(),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create platform browser session");
    let platform_browser_scope: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM oidc_browser_sessions WHERE session_hash = $1")
            .bind(keylo::models::browser_session_hash(
                &platform_browser_cookie,
            ))
            .fetch_one(&pool)
            .await
            .expect("read platform browser session scope");
    assert!(platform_browser_scope.is_none());

    create_audit_log(
        &pool,
        "k3.audit.tenant",
        Some(&tenant_user.id),
        Some("tenant audit event"),
    )
    .await
    .expect("create tenant audit event");
    let audit_scope: String = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs WHERE event_type = 'k3.audit.tenant' AND actor = $1",
    )
    .bind(&tenant_user.id)
    .fetch_one(&pool)
    .await
    .expect("read tenant audit scope");
    assert_eq!(audit_scope, "tenant-default");

    create_audit_log(
        &pool,
        "k3.audit.platform",
        Some("cli"),
        Some("platform audit event"),
    )
    .await
    .expect("create platform audit event");
    let platform_audit_scope: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs WHERE event_type = 'k3.audit.platform' AND actor = 'cli'",
    )
    .fetch_one(&pool)
    .await
    .expect("read platform audit scope");
    assert!(platform_audit_scope.is_none());

    let authorization_audit_id: String = {
        create_authorization_audit_log_in_organization(
            &pool,
            Some(&organization.id),
            Some(&tenant_principal.id),
            "allow",
            Some("k3:read"),
            None,
            Some("tenant authorization audit"),
        )
        .await
        .expect("create tenant authorization audit");
        sqlx::query_scalar(
            "SELECT id FROM authorization_audit_logs
             WHERE organization_id = $1 AND principal_id = $2
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&organization.id)
        .bind(&tenant_principal.id)
        .fetch_one(&pool)
        .await
        .expect("read tenant authorization audit id")
    };
    let authorization_scope: String =
        sqlx::query_scalar("SELECT tenant_id FROM authorization_audit_logs WHERE id = $1")
            .bind(&authorization_audit_id)
            .fetch_one(&pool)
            .await
            .expect("read tenant authorization audit scope");
    assert_eq!(authorization_scope, "tenant-default");

    // Direct scope changes cannot move a persisted record to another Tenant.
    assert!(
        sqlx::query("UPDATE refresh_sessions SET tenant_id = $1 WHERE id = $2")
            .bind(&other_tenant_id)
            .bind(&tenant_session_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE oidc_browser_sessions SET tenant_id = $1 WHERE session_hash = $2",)
            .bind(&other_tenant_id)
            .bind(keylo::models::browser_session_hash(&browser_cookie))
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(sqlx::query(
        "UPDATE audit_logs SET tenant_id = $1 WHERE event_type = 'k3.audit.tenant'"
    )
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .is_err());
    assert!(
        sqlx::query("UPDATE authorization_audit_logs SET organization_id = $1 WHERE id = $2",)
            .bind(&other_organization_id)
            .bind(&authorization_audit_id)
            .execute(&pool)
            .await
            .is_err()
    );

    // The helper sets SET LOCAL only for the current transaction. A returned
    // pool connection must not retain the Tenant after commit.
    let mut transaction = pool
        .begin()
        .await
        .expect("begin Tenant context transaction");
    let verified = set_tenant_context_for_user(&mut transaction, &tenant_user.id)
        .await
        .expect("set Tenant context from user membership")
        .expect("tenant user must resolve one Tenant");
    assert_eq!(verified.as_str(), "tenant-default");
    let current = current_tenant_context(&mut transaction)
        .await
        .expect("read current Tenant context")
        .expect("Tenant context must be present");
    assert_eq!(current.as_str(), "tenant-default");
    transaction.commit().await.expect("commit Tenant context");
    let mut reused = pool.begin().await.expect("begin reused transaction");
    assert!(require_tenant_context(&mut reused).await.is_err());
    reused
        .rollback()
        .await
        .expect("rollback reused transaction");

    sqlx::query("DELETE FROM refresh_sessions WHERE id IN ($1, $2)")
        .bind(&tenant_session_id)
        .bind(&platform_session_id)
        .execute(&pool)
        .await
        .expect("clean sessions");
    sqlx::query("DELETE FROM oidc_browser_sessions WHERE session_hash IN ($1, $2)")
        .bind(keylo::models::browser_session_hash(&browser_cookie))
        .bind(keylo::models::browser_session_hash(
            &platform_browser_cookie,
        ))
        .execute(&pool)
        .await
        .expect("clean browser sessions");
    sqlx::query(
        "DELETE FROM authorization_audit_logs
         WHERE id = $1",
    )
    .bind(&authorization_audit_id)
    .execute(&pool)
    .await
    .expect("clean authorization audit");
    sqlx::query(
        "DELETE FROM audit_logs WHERE event_type IN ('k3.audit.tenant', 'k3.audit.platform')",
    )
    .execute(&pool)
    .await
    .expect("clean audit events");
    sqlx::query("DELETE FROM principals WHERE id IN ($1, $2)")
        .bind(&tenant_principal.id)
        .bind(
            &get_principal_by_ref(&pool, "user", &platform_user.id)
                .await
                .expect("read platform Principal for cleanup")
                .expect("platform Principal must exist")
                .id,
        )
        .execute(&pool)
        .await
        .expect("clean user Principals");
    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&tenant_user.id)
        .bind(&platform_user.id)
        .execute(&pool)
        .await
        .expect("clean users");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization.id)
        .bind(&other_organization_id)
        .execute(&pool)
        .await
        .expect("clean organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean second Tenant");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn legacy_session_resolve_revoke_and_cleanup_use_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-session-path-org-{suffix}"),
        "K3 Session Path Organization",
        "customer",
    )
    .await
    .expect("create session path organization");
    let user = create_user(
        &pool,
        &format!("k3-session-path-user-{suffix}"),
        &format!("k3-session-path-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create session path user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read session path principal")
        .expect("session path principal must exist");
    upsert_organization_membership(&pool, &organization.id, &principal.id, "active", None, None)
        .await
        .expect("create session path membership");

    let browser_cookie = format!("k3-session-path-cookie-{suffix}");
    create_browser_session(
        &pool,
        &browser_cookie,
        &OidcBrowserSession {
            user_id: user.id.clone(),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create scoped browser session");
    assert_eq!(
        resolve_browser_session(&pool, &browser_cookie)
            .await
            .expect("resolve scoped browser session")
            .map(|session| session.user_id),
        Some(user.id.clone())
    );
    assert!(revoke_browser_session(&pool, &browser_cookie)
        .await
        .expect("revoke scoped browser session"));
    assert!(resolve_browser_session(&pool, &browser_cookie)
        .await
        .expect("resolve revoked browser session")
        .is_none());

    let session_id = format!("k3-session-path-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal.id,
            client_id: "k3-path",
            organization_id: Some(&organization.id),
            refresh_token_id: &session_id,
            refresh_token: &format!("k3-session-path-token-{suffix}"),
            access_jti: &session_id,
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create scoped legacy session");
    assert!(revoke_refresh_session(&pool, &session_id, Some("test"))
        .await
        .expect("revoke scoped refresh session"));
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM refresh_sessions WHERE id = $1")
            .bind(&session_id)
            .fetch_one(&pool)
            .await
            .expect("read revoked session");
    assert!(revoked);

    let cleanup_cookie = format!("k3-session-path-cleanup-{suffix}");
    create_browser_session(
        &pool,
        &cleanup_cookie,
        &OidcBrowserSession {
            user_id: user.id.clone(),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create cleanup browser session");
    set_user_active(&pool, &user.id, false)
        .await
        .expect("disable user and revoke scoped sessions");
    assert!(resolve_browser_session(&pool, &cleanup_cookie)
        .await
        .expect("resolve cleaned browser session")
        .is_none());

    delete_user(&pool, &user.id, None)
        .await
        .expect("delete scoped session user");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean session path organization");
    pool.close().await;
}
