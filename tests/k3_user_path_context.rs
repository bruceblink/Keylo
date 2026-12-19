//! K3 admin user path scope checks against the verified Tenant helper.

use keylo::db::{
    create_user, get_principal_by_ref, init_db_pool, list_users_page_in_verified_scope,
    run_migrations, upsert_organization_membership,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&url).await.expect("connect PostgreSQL");
    run_migrations(&pool).await.expect("run migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn user_listing_uses_verified_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let tenant_id = format!("k3-user-tenant-{suffix}");
    let organization_id = format!("k3-user-org-{suffix}");
    let actor = create_user(
        &pool,
        &format!("k3-user-actor-{suffix}"),
        &format!("k3-user-actor-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create actor");
    let target = create_user(
        &pool,
        &format!("k3-user-target-{suffix}"),
        &format!("k3-user-target-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create target");
    let actor_principal = get_principal_by_ref(&pool, "user", &actor.id)
        .await
        .expect("load actor principal")
        .expect("actor principal exists");
    let target_principal = get_principal_by_ref(&pool, "user", &target.id)
        .await
        .expect("load target principal")
        .expect("target principal exists");

    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, 'K3 User Tenant', 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("k3-user-{suffix}"))
    .execute(&pool)
    .await
    .expect("create tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 User Organization', 'customer', 'active', $3)",
    )
    .bind(&organization_id)
    .bind(format!("k3-user-org-{suffix}"))
    .bind(&tenant_id)
    .execute(&pool)
    .await
    .expect("create organization");
    upsert_organization_membership(
        &pool,
        &organization_id,
        &actor_principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("add actor membership");
    upsert_organization_membership(
        &pool,
        &organization_id,
        &target_principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("add target membership");

    let (users, has_more) = list_users_page_in_verified_scope(
        &pool,
        Some(&actor_principal.id),
        Some(&organization_id),
        20,
        0,
    )
    .await
    .expect("list tenant users");
    assert!(!has_more);
    assert!(users.iter().any(|user| user.id == actor.id));
    assert!(users.iter().any(|user| user.id == target.id));

    let denied = list_users_page_in_verified_scope(
        &pool,
        Some(&target_principal.id),
        Some("org-internal"),
        20,
        0,
    )
    .await;
    assert!(denied.is_err(), "cross-tenant actor must be denied");

    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&actor.id)
        .bind(&target.id)
        .execute(&pool)
        .await
        .expect("clean users");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .execute(&pool)
        .await
        .expect("clean organization");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_id)
        .execute(&pool)
        .await
        .expect("clean tenant");
    pool.close().await;
}
