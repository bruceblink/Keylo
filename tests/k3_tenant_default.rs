//! K3 新安装默认 Tenant 的 PostgreSQL 验收。
//!
//! 该测试只验证 `tenant-default` 和 `org-internal` 的基础映射。
//! 它不启用 RLS，也不表示旧生产组织已经完成租户迁移。

use keylo::db::{
    create_organization, create_organization_role, create_user, get_principal_by_ref, init_db_pool,
    run_migrations, upsert_organization_membership,
};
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn default_tenant_maps_internal_organization_and_keeps_relationships_bounded() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let other_tenant_id = format!("k3-other-tenant-{suffix}");
    let other_organization_id = format!("k3-other-org-{suffix}");
    let role_id = format!("k3-tenant-role-{suffix}");

    let default_tenant: (String, String, String) =
        sqlx::query_as("SELECT id, slug, status FROM tenants WHERE id = 'tenant-default'")
            .fetch_one(&pool)
            .await
            .expect("default Tenant must be seeded");
    assert_eq!(
        default_tenant,
        (
            "tenant-default".into(),
            "tenant-default".into(),
            "active".into()
        )
    );

    let internal_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = 'org-internal'")
            .fetch_one(&pool)
            .await
            .expect("internal organization must have a Tenant");
    assert_eq!(internal_tenant, "tenant-default");

    // Running the migration again must not duplicate the seeded Tenant.
    run_migrations(&pool)
        .await
        .expect("reapplying migrations must be idempotent");
    let default_tenant_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants WHERE id = 'tenant-default'")
            .fetch_one(&pool)
            .await
            .expect("read default Tenant count");
    assert_eq!(default_tenant_count, 1);

    let organization = create_organization(
        &pool,
        &format!("k3-default-org-{suffix}"),
        "K3 Default Tenant Organization",
        "customer",
    )
    .await
    .expect("organization creation must use the default Tenant");
    let organization_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
            .bind(&organization.id)
            .fetch_one(&pool)
            .await
            .expect("created organization Tenant must be readable");
    assert_eq!(organization_tenant, "tenant-default");

    // A relation cannot point at a Tenant that does not exist.
    let unknown_tenant_organization = sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'Unknown Tenant Organization', 'customer', 'active', $3)",
    )
    .bind(format!("k3-unknown-org-{suffix}"))
    .bind(format!("k3-unknown-org-{suffix}"))
    .bind(format!("k3-missing-tenant-{suffix}"))
    .execute(&pool)
    .await;
    assert!(unknown_tenant_organization.is_err());

    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'Other Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("other-{suffix}"))
    .execute(&pool)
    .await
    .expect("create isolated second Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'Other Tenant Organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("other-org-{suffix}"))
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .expect("create organization in the second Tenant");

    let user = create_user(
        &pool,
        &format!("k3-tenant-user-{suffix}"),
        &format!("k3-tenant-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create synthetic Tenant user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify synthetic internal Tenant user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read synthetic Tenant principal")
        .expect("synthetic Tenant principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create default Tenant membership");
    let role = create_organization_role(&pool, &role_id, Some("K3 default Tenant role"), "user")
        .await
        .expect("create organization role");

    // Membership in the default Tenant does not authorize a role binding in a
    // different Tenant. The existing composite membership foreign key rejects it.
    let cross_tenant_binding = sqlx::query(
        "INSERT INTO organization_role_bindings
            (organization_id, principal_id, role_id, scope)
         VALUES ($1, $2, $3, 'organization')",
    )
    .bind(&other_organization_id)
    .bind(&principal.id)
    .bind(&role.id)
    .execute(&pool)
    .await;
    assert!(cross_tenant_binding.is_err());

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean synthetic Tenant user");
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(&role.id)
        .execute(&pool)
        .await
        .expect("clean synthetic Tenant role");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization.id)
        .bind(&other_organization_id)
        .execute(&pool)
        .await
        .expect("clean synthetic Tenant organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean synthetic Tenant");
    pool.close().await;
}
