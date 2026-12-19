//! K3 refresh-session legacy-pool scope acceptance.
//!
//! Compatibility refresh-session helpers do not always receive an
//! organization selector. They must select explicit Global scope before
//! locating a source organization, then narrow Tenant writes to that source.
//! Temporary triggers make an omitted or incorrect scope fail closed.

use chrono::Utc;
use keylo::db::{
    consume_and_rotate_refresh_session, create_organization, create_refresh_session, create_user,
    get_principal_by_ref, has_active_refresh_session_for_principal, init_db_pool,
    list_refresh_sessions_for_principal_page, list_refresh_sessions_in_organization_page,
    revoke_client_refresh_sessions, revoke_organization_refresh_sessions,
    revoke_principal_client_refresh_sessions, revoke_principal_refresh_sessions,
    revoke_refresh_session, revoke_refresh_session_by_token, run_migrations,
    upsert_organization_membership, ConsumeRefreshSessionResult, CreateRefreshSessionParams,
};
use keylo::models::Organization;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_isolated_organization(pool: &PgPool, suffix: &str) -> Organization {
    let tenant_id = format!("k3-refresh-legacy-tenant-{suffix}");
    let slug = format!("k3-refresh-legacy-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{slug}-tenant"))
    .bind("K3 refresh legacy Tenant B")
    .execute(pool)
    .await
    .expect("create isolated refresh Tenant");
    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(&slug)
    .bind(&slug)
    .bind("K3 refresh legacy Organization B")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated refresh organization")
}

async fn install_refresh_scope_guards(pool: &PgPool) {
    sqlx::query("DROP TRIGGER IF EXISTS k3_refresh_session_scope ON refresh_sessions")
        .execute(pool)
        .await
        .expect("drop old refresh session scope guard");
    sqlx::query("DROP TRIGGER IF EXISTS k3_refresh_token_scope ON refresh_session_tokens")
        .execute(pool)
        .await
        .expect("drop old refresh token scope guard");
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_refresh_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        DECLARE
            expected_organization_id TEXT;
            expected_tenant_id TEXT;
        BEGIN
            IF TG_TABLE_NAME = 'refresh_session_tokens' THEN
                SELECT organization_id
                INTO expected_organization_id
                FROM refresh_sessions
                WHERE id = NEW.session_id;
            ELSE
                expected_organization_id := NEW.organization_id;
            END IF;

            IF expected_organization_id IS NULL THEN
                IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global'
                   OR NULLIF(current_setting('keylo.tenant_id', true), '') IS NOT NULL THEN
                    RAISE EXCEPTION 'k3_refresh_global_scope_required';
                END IF;
                RETURN NEW;
            END IF;

            SELECT tenant_id
            INTO expected_tenant_id
            FROM organizations
            WHERE id = expected_organization_id;
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'tenant'
               OR current_setting('keylo.tenant_id', true) IS DISTINCT FROM expected_tenant_id THEN
                RAISE EXCEPTION 'k3_refresh_tenant_scope_required';
            END IF;
            RETURN NEW;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create refresh scope guard function");
    sqlx::query(
        "CREATE TRIGGER k3_refresh_session_scope
         BEFORE INSERT OR UPDATE ON refresh_sessions
         FOR EACH ROW EXECUTE FUNCTION k3_require_refresh_scope()",
    )
    .execute(pool)
    .await
    .expect("create refresh session scope guard");
    sqlx::query(
        "CREATE TRIGGER k3_refresh_token_scope
         BEFORE INSERT OR UPDATE ON refresh_session_tokens
         FOR EACH ROW EXECUTE FUNCTION k3_require_refresh_scope()",
    )
    .execute(pool)
    .await
    .expect("create refresh token scope guard");
}

async fn remove_refresh_scope_guards(pool: &PgPool) {
    sqlx::query("DROP TRIGGER IF EXISTS k3_refresh_session_scope ON refresh_sessions")
        .execute(pool)
        .await
        .expect("remove refresh session scope guard");
    sqlx::query("DROP TRIGGER IF EXISTS k3_refresh_token_scope ON refresh_session_tokens")
        .execute(pool)
        .await
        .expect("remove refresh token scope guard");
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_refresh_scope()")
        .execute(pool)
        .await
        .expect("remove refresh scope guard function");
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read refresh scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read refresh Tenant setting");
    assert!(
        scope.is_none(),
        "refresh scope must clear after transaction commit"
    );
    assert!(
        tenant.is_none(),
        "refresh Tenant must clear after transaction commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

async fn create_session(
    pool: &PgPool,
    session_id: &str,
    principal_id: &str,
    client_id: &str,
    organization_id: Option<&str>,
    suffix: &str,
) {
    create_refresh_session(
        pool,
        CreateRefreshSessionParams {
            session_id,
            principal_id,
            client_id,
            organization_id,
            refresh_token_id: &format!("k3-refresh-token-{suffix}"),
            refresh_token: &format!("k3-refresh-secret-{suffix}"),
            access_jti: &format!("k3-refresh-access-{suffix}"),
            login_ip: None,
            user_agent: Some("k3-refresh-legacy-scope"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create refresh session");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn refresh_session_legacy_pool_paths_keep_global_and_source_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-refresh-legacy-a-{suffix}"),
        "K3 refresh legacy Organization A",
        "customer",
    )
    .await
    .expect("create refresh Organization A");
    let organization_b = create_isolated_organization(&pool, &suffix).await;
    let user_a = create_user(
        &pool,
        &format!("k3-refresh-legacy-user-a-{suffix}"),
        &format!("k3-refresh-legacy-user-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create refresh user A");
    let user_b = create_user(
        &pool,
        &format!("k3-refresh-legacy-user-b-{suffix}"),
        &format!("k3-refresh-legacy-user-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create refresh user B");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read refresh principal A")
        .expect("refresh principal A exists");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read refresh principal B")
        .expect("refresh principal B exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        None,
    )
    .await
    .expect("activate refresh membership A");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &principal_b.id,
        "active",
        None,
        None,
    )
    .await
    .expect("activate refresh membership B");

    install_refresh_scope_guards(&pool).await;
    let session_a = format!("k3-refresh-session-a-{suffix}");
    let session_b = format!("k3-refresh-session-b-{suffix}");
    let session_platform = format!("k3-refresh-session-platform-{suffix}");
    create_session(
        &pool,
        &session_a,
        &principal_a.id,
        "k3-refresh-client-a",
        Some(&organization_a.id),
        &format!("a-{suffix}"),
    )
    .await;
    assert_pool_scope_is_clear(&pool).await;
    create_session(
        &pool,
        &session_b,
        &principal_b.id,
        "k3-refresh-client-b",
        Some(&organization_b.id),
        &format!("b-{suffix}"),
    )
    .await;
    assert_pool_scope_is_clear(&pool).await;
    create_session(
        &pool,
        &session_platform,
        &principal_a.id,
        "k3-refresh-client-platform",
        None,
        &format!("platform-{suffix}"),
    )
    .await;
    assert_pool_scope_is_clear(&pool).await;

    let (tenant_sessions, has_more) = list_refresh_sessions_in_organization_page(
        &pool,
        Some(&organization_a.id),
        false,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("list source Tenant refresh sessions");
    assert!(!has_more);
    assert_eq!(tenant_sessions.len(), 1);
    assert_eq!(tenant_sessions[0].id, session_a);
    assert_pool_scope_is_clear(&pool).await;
    assert!(list_refresh_sessions_in_organization_page(
        &pool,
        Some("missing-refresh-organization"),
        false,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .is_err());

    let (principal_sessions, _) =
        list_refresh_sessions_for_principal_page(&pool, &principal_a.id, false, 50, 0)
            .await
            .expect("list compatibility refresh sessions in Global scope");
    assert_eq!(principal_sessions.len(), 2);
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        has_active_refresh_session_for_principal(&pool, &principal_a.id)
            .await
            .expect("check active refresh session")
    );
    assert_pool_scope_is_clear(&pool).await;

    let token_a = format!("k3-refresh-secret-a-{suffix}");
    assert_eq!(
        revoke_refresh_session_by_token(&pool, &token_a, Some("legacy-token-revoke"))
            .await
            .expect("revoke source Tenant token")
            .as_deref(),
        Some(session_a.as_str())
    );
    assert_pool_scope_is_clear(&pool).await;

    let rotate_session = format!("k3-refresh-session-rotate-{suffix}");
    create_session(
        &pool,
        &rotate_session,
        &principal_a.id,
        "k3-refresh-client-a",
        Some(&organization_a.id),
        &format!("rotate-{suffix}"),
    )
    .await;
    let rotate_token = format!("k3-refresh-secret-rotate-{suffix}");
    let rotated = consume_and_rotate_refresh_session(
        &pool,
        &rotate_token,
        Some(&organization_a.id),
        &format!("k3-refresh-token-rotated-{suffix}"),
        &format!("k3-refresh-secret-rotated-{suffix}"),
        &format!("k3-refresh-access-rotated-{suffix}"),
    )
    .await
    .expect("rotate source Tenant refresh session");
    assert!(matches!(rotated, ConsumeRefreshSessionResult::Consumed(_)));
    assert_pool_scope_is_clear(&pool).await;

    let mismatch = consume_and_rotate_refresh_session(
        &pool,
        &format!("k3-refresh-secret-b-{suffix}"),
        Some(&organization_a.id),
        &format!("k3-refresh-token-mismatch-{suffix}"),
        &format!("k3-refresh-secret-mismatch-{suffix}"),
        &format!("k3-refresh-access-mismatch-{suffix}"),
    )
    .await
    .expect("cross Tenant rotate must complete");
    assert_eq!(
        mismatch,
        ConsumeRefreshSessionResult::OrganizationScopeMismatch
    );
    assert_pool_scope_is_clear(&pool).await;

    assert!(
        revoke_refresh_session(&pool, &session_platform, Some("platform-revoke"))
            .await
            .expect("revoke platform refresh session")
    );
    assert_pool_scope_is_clear(&pool).await;
    assert_eq!(
        revoke_principal_refresh_sessions(&pool, &principal_b.id, Some("principal-revoke"))
            .await
            .expect("revoke Tenant B principal sessions"),
        1
    );
    assert_pool_scope_is_clear(&pool).await;
    assert_eq!(
        revoke_client_refresh_sessions(&pool, "k3-refresh-client-a", Some("client-revoke"))
            .await
            .expect("revoke Tenant A client sessions"),
        1
    );
    assert_pool_scope_is_clear(&pool).await;
    assert_eq!(
        revoke_principal_client_refresh_sessions(
            &pool,
            &principal_a.id,
            "k3-refresh-client-a",
            Some("principal-client-revoke"),
        )
        .await
        .expect("revoke principal client sessions"),
        0
    );
    assert_eq!(
        revoke_organization_refresh_sessions(&pool, &organization_a.id, Some("org-revoke"))
            .await
            .expect("revoke Organization A sessions"),
        0
    );
    assert!(
        !has_active_refresh_session_for_principal(&pool, &principal_b.id)
            .await
            .expect("check revoked Tenant B sessions")
    );
    assert_pool_scope_is_clear(&pool).await;

    remove_refresh_scope_guards(&pool).await;
    let session_ids = vec![session_a, session_b, session_platform, rotate_session];
    sqlx::query("DELETE FROM refresh_session_tokens WHERE session_id = ANY($1)")
        .bind(&session_ids)
        .execute(&pool)
        .await
        .expect("clean refresh token rows");
    sqlx::query("DELETE FROM refresh_sessions WHERE id = ANY($1)")
        .bind(&session_ids)
        .execute(&pool)
        .await
        .expect("clean refresh sessions");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean refresh users");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id.clone()])
        .execute(&pool)
        .await
        .expect("clean refresh organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE 'k3-refresh-legacy-tenant-%'")
        .execute(&pool)
        .await
        .expect("clean refresh isolated tenants");
    pool.close().await;
}
