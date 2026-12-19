//! K3 user membership lookup scope acceptance.
//!
//! The user administration route calls these membership predicates before it
//! reads or changes a user. The predicates must resolve the requested
//! Organization from an explicit Global scope, narrow to its active Tenant,
//! and clear transaction-local settings when the pooled connection returns.

use keylo::db::{
    create_organization, create_user, get_principal_by_ref, init_db_pool,
    principal_is_active_in_organization, run_migrations, upsert_organization_membership,
    user_is_active_in_organization,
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
    let tenant_id = format!("k3-user-membership-tenant-{suffix}");
    let organization_id = format!("k3-user-membership-org-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_id)
    .bind("K3 user membership Tenant B")
    .execute(pool)
    .await
    .expect("create isolated user membership Tenant");
    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(&organization_id)
    .bind(&organization_id)
    .bind("K3 user membership Organization B")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated user membership Organization");
    sqlx::query_as::<_, Organization>(
        "SELECT id, slug, name, kind, status, created_at, updated_at
         FROM organizations WHERE id = $1",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .expect("read isolated user membership Organization")
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool Tenant setting");
    assert!(
        scope.is_none(),
        "user membership scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "user membership Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn user_membership_legacy_pool_paths_keep_source_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-user-membership-a-{suffix}"),
        "K3 user membership Organization A",
        "customer",
    )
    .await
    .expect("create user membership Organization A");
    let organization_b = create_isolated_organization(&pool, &suffix).await;

    let user_a = create_user(
        &pool,
        &format!("k3-user-membership-user-a-{suffix}"),
        &format!("k3-user-membership-user-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create user membership user A");
    let user_b = create_user(
        &pool,
        &format!("k3-user-membership-user-b-{suffix}"),
        &format!("k3-user-membership-user-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create user membership user B");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read user membership principal A")
        .expect("user membership principal A must exist");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read user membership principal B")
        .expect("user membership principal B must exist");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        None,
    )
    .await
    .expect("activate user membership A");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &principal_b.id,
        "active",
        None,
        None,
    )
    .await
    .expect("activate user membership B");

    assert!(
        user_is_active_in_organization(&pool, &user_a.id, &organization_a.id)
            .await
            .expect("user A membership lookup must succeed")
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        principal_is_active_in_organization(&pool, &principal_a.id, &organization_a.id)
            .await
            .expect("principal A membership lookup must succeed")
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        !user_is_active_in_organization(&pool, &user_a.id, &organization_b.id)
            .await
            .expect("cross-Tenant user membership lookup must complete")
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        !principal_is_active_in_organization(&pool, &principal_a.id, &organization_b.id,)
            .await
            .expect("cross-Tenant principal membership lookup must complete")
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        principal_is_active_in_organization(&pool, &principal_b.id, &organization_b.id)
            .await
            .expect("principal B membership lookup must succeed")
    );
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("UPDATE organizations SET status = 'disabled' WHERE id = $1")
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("disable user membership Organization B");
    assert!(
        user_is_active_in_organization(&pool, &user_b.id, &organization_b.id)
            .await
            .is_err(),
        "disabled Organization must fail closed"
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        principal_is_active_in_organization(&pool, &principal_b.id, &organization_b.id)
            .await
            .is_err(),
        "disabled Organization principal lookup must fail closed"
    );
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        user_is_active_in_organization(&pool, &user_a.id, "missing-user-membership-organization")
            .await
            .is_err(),
        "unknown Organization must fail closed"
    );
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = ANY($1)")
        .bind(vec![principal_a.id.clone(), principal_b.id.clone()])
        .execute(&pool)
        .await
        .expect("clean user membership rows");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean user membership users");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean user membership organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE 'k3-user-membership-tenant-%'")
        .execute(&pool)
        .await
        .expect("clean user membership isolated tenants");
    pool.close().await;
}
