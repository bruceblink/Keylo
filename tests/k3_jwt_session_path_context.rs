//! K3 JWT/session 路径的 Tenant scope 验收。
//!
//! 管理查询只能使用已签名并通过成员关系核验的 Tenant context。
//! 该测试不启用 RLS；它验证应用事务在 RLS 启用前已经拒绝跨 Tenant 访问。

use chrono::Utc;
use keylo::db::{
    create_organization, create_refresh_session, create_user, get_principal_by_ref, init_db_pool,
    list_refresh_sessions_in_verified_scope, revoke_refresh_session_in_verified_scope,
    run_migrations, upsert_organization_membership, CreateRefreshSessionParams,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL K3 session scope database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL K3 session scope migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn refresh_session_routes_require_verified_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-session-a-{suffix}"),
        "K3 session Tenant A",
        "customer",
    )
    .await
    .expect("create session Tenant A organization");
    let other_tenant_id = format!("k3-session-tenant-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 session Tenant B', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("k3-session-tenant-b-{suffix}"))
    .execute(&pool)
    .await
    .expect("create session Tenant B");
    let organization_b = sqlx::query_as::<_, keylo::models::Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 session Tenant B organization', 'customer', 'active', $3)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-session-b-{suffix}"))
    .bind(format!("k3-session-b-{suffix}"))
    .bind(&other_tenant_id)
    .fetch_one(&pool)
    .await
    .expect("create session Tenant B organization");
    let user_a = create_user(
        &pool,
        &format!("k3-session-a-{suffix}"),
        &format!("k3-session-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create session Tenant A user");
    let user_b = create_user(
        &pool,
        &format!("k3-session-b-{suffix}"),
        &format!("k3-session-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create session Tenant B user");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read Tenant A principal")
        .expect("Tenant A principal exists");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read Tenant B principal")
        .expect("Tenant B principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create Tenant A membership");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &principal_b.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create Tenant B membership");

    let session_a = format!("k3-session-a-{suffix}");
    let session_b = format!("k3-session-b-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_a,
            principal_id: &principal_a.id,
            client_id: "k3-session-client-a",
            organization_id: Some(&organization_a.id),
            refresh_token_id: &format!("k3-session-token-a-{suffix}"),
            refresh_token: &format!("k3-session-refresh-a-{suffix}"),
            access_jti: &format!("k3-session-access-a-{suffix}"),
            login_ip: None,
            user_agent: Some("k3-session-scope-test"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create Tenant A refresh session");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_b,
            principal_id: &principal_b.id,
            client_id: "k3-session-client-b",
            organization_id: Some(&organization_b.id),
            refresh_token_id: &format!("k3-session-token-b-{suffix}"),
            refresh_token: &format!("k3-session-refresh-b-{suffix}"),
            access_jti: &format!("k3-session-access-b-{suffix}"),
            login_ip: None,
            user_agent: Some("k3-session-scope-test"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create Tenant B refresh session");

    let (tenant_a_sessions, _) = list_refresh_sessions_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        false,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("list Tenant A sessions in verified scope");
    assert_eq!(tenant_a_sessions.len(), 1);
    assert_eq!(tenant_a_sessions[0].id, session_a);

    let (global_filtered_sessions, _) = list_refresh_sessions_in_verified_scope(
        &pool,
        None,
        Some(&organization_a.id),
        false,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("Global session listing with an organization filter should complete");
    assert_eq!(global_filtered_sessions.len(), 1);
    assert_eq!(global_filtered_sessions[0].id, session_a);

    let cross_tenant = list_refresh_sessions_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_b.id),
        false,
        None,
        None,
        None,
        50,
        0,
    )
    .await;
    assert!(
        cross_tenant.is_err(),
        "cross-Tenant session listing must fail"
    );

    assert!(!revoke_refresh_session_in_verified_scope(
        &pool,
        None,
        Some(&organization_a.id),
        &session_b,
        Some("global_filter_cross_tenant_test"),
    )
    .await
    .expect("Global filtered revoke should complete"));

    assert!(!revoke_refresh_session_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        &session_b,
        Some("cross_tenant_test"),
    )
    .await
    .expect("cross-Tenant revoke query should complete"));
    assert!(revoke_refresh_session_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        &session_a,
        Some("tenant_test"),
    )
    .await
    .expect("Tenant A revoke should complete"));

    sqlx::query("DELETE FROM refresh_sessions WHERE id IN ($1, $2)")
        .bind(&session_a)
        .bind(&session_b)
        .execute(&pool)
        .await
        .expect("clean K3 session rows");
    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&user_a.id)
        .bind(&user_b.id)
        .execute(&pool)
        .await
        .expect("clean K3 session users");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean K3 session organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean K3 session Tenant");
    pool.close().await;
}
