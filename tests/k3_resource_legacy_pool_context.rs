//! K3 resource legacy pool scope acceptance.
//!
//! The authorization resource tree and customer-support resource page are
//! request paths. They must select Tenant or Global explicitly before every
//! query and leave transaction-local settings clear when the pool connection
//! is returned.

use keylo::db::{
    assign_organization_role, assign_permission_to_role, assign_role_to_principal,
    authorized_resources_for_principal_in_organization, create_organization,
    create_organization_role, create_permission, create_resource_in_organization_global,
    create_resource_in_organization_scoped, create_role_with_options,
    create_user_with_email_verified_as_class, init_db_pool, list_resources_for_admin_page,
    run_migrations, upsert_organization_membership, CreateResourceParams,
};
use keylo::models::{ResourceTreeNode, USER_CLASS_INTERNAL_EMPLOYEE};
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
        "scope must be cleared after transaction commit"
    );
    assert!(
        tenant.is_none(),
        "Tenant setting must be cleared after transaction commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

fn tree_contains_id(nodes: &[ResourceTreeNode], resource_id: &str) -> bool {
    nodes.iter().any(|node| {
        node.resource.id == resource_id || tree_contains_id(&node.children, resource_id)
    })
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn resource_legacy_pool_paths_keep_scope_and_clear_context() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-resource-legacy-a-{suffix}"),
        "K3 resource legacy A",
        "customer",
    )
    .await
    .expect("create resource legacy organization A");
    let organization_b = create_organization(
        &pool,
        &format!("k3-resource-legacy-b-{suffix}"),
        "K3 resource legacy B",
        "customer",
    )
    .await
    .expect("create resource legacy organization B");
    let tenant_b_id = format!("k3-resource-legacy-tenant-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 resource legacy Tenant B', 'active')",
    )
    .bind(&tenant_b_id)
    .bind(format!("k3-resource-legacy-tenant-b-{suffix}"))
    .execute(&pool)
    .await
    .expect("create isolated resource legacy Tenant B");
    sqlx::query("UPDATE organizations SET tenant_id = $1 WHERE id = $2")
        .bind(&tenant_b_id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("move resource legacy organization B to isolated Tenant");
    let user = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-resource-legacy-user-{suffix}"),
        &format!("k3-resource-legacy-user-{suffix}@example.test"),
        None,
        true,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create resource legacy internal user");
    let principal = keylo::db::get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read resource legacy principal")
        .expect("resource legacy principal must exist");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal.id,
        "active",
        None,
        Some("admin"),
    )
    .await
    .expect("activate resource legacy Tenant A membership");

    let wildcard_permission = create_permission(
        &pool,
        "*:*:*",
        Some("K3 resource legacy wildcard permission"),
    )
    .await
    .expect("create resource legacy wildcard permission");
    let platform_role = create_role_with_options(
        &pool,
        &format!("k3-resource-legacy-platform-{suffix}"),
        None,
        "user",
        false,
    )
    .await
    .expect("create resource legacy platform role");
    assign_permission_to_role(&pool, &platform_role.id, &wildcard_permission.id)
        .await
        .expect("assign wildcard permission to platform role");
    assign_role_to_principal(&pool, &principal.id, &platform_role.id)
        .await
        .expect("assign platform role to resource legacy principal");

    let organization_role = create_organization_role(
        &pool,
        &format!("k3-resource-legacy-organization-{suffix}"),
        None,
        "user",
    )
    .await
    .expect("create resource legacy organization role");
    assign_permission_to_role(&pool, &organization_role.id, &wildcard_permission.id)
        .await
        .expect("assign wildcard permission to organization role");
    assign_organization_role(
        &pool,
        &organization_a.id,
        &principal.id,
        &organization_role.id,
        Some(&principal.id),
    )
    .await
    .expect("assign resource legacy organization role");

    let platform_resource = create_resource_in_organization_scoped(
        &pool,
        None,
        None,
        CreateResourceParams {
            app: "k3-resource-legacy",
            resource_type: "menu",
            code: &format!("platform-{suffix}"),
            name: "K3 Resource Legacy Platform",
            parent_id: None,
            display_order: 1,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create resource legacy platform resource");
    let tenant_resource_a = create_resource_in_organization_scoped(
        &pool,
        Some(&principal.id),
        Some(&organization_a.id),
        CreateResourceParams {
            app: "k3-resource-legacy",
            resource_type: "menu",
            code: &format!("tenant-a-{suffix}"),
            name: "K3 Resource Legacy Tenant A",
            parent_id: None,
            display_order: 2,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create resource legacy Tenant A resource");
    let tenant_resource_b = create_resource_in_organization_global(
        &pool,
        &organization_b.id,
        CreateResourceParams {
            app: "k3-resource-legacy",
            resource_type: "menu",
            code: &format!("tenant-b-{suffix}"),
            name: "K3 Resource Legacy Tenant B",
            parent_id: None,
            display_order: 3,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create resource legacy Tenant B resource");

    let tenant_tree = authorized_resources_for_principal_in_organization(
        &pool,
        &principal.id,
        Some(&organization_a.id),
        "k3-resource-legacy",
        "menu",
    )
    .await
    .expect("Tenant resource tree must use verified Tenant context");
    assert!(tree_contains_id(&tenant_tree, &tenant_resource_a.id));
    assert!(!tree_contains_id(&tenant_tree, &tenant_resource_b.id));
    assert!(!tree_contains_id(&tenant_tree, &platform_resource.id));
    assert_pool_scope_is_clear(&pool).await;

    let platform_tree = authorized_resources_for_principal_in_organization(
        &pool,
        &principal.id,
        None,
        "k3-resource-legacy",
        "menu",
    )
    .await
    .expect("platform resource tree must use explicit Global context");
    assert!(tree_contains_id(&platform_tree, &platform_resource.id));
    assert!(!tree_contains_id(&platform_tree, &tenant_resource_a.id));
    assert!(!tree_contains_id(&platform_tree, &tenant_resource_b.id));
    assert_pool_scope_is_clear(&pool).await;

    let cross_tenant = authorized_resources_for_principal_in_organization(
        &pool,
        &principal.id,
        Some(&organization_b.id),
        "k3-resource-legacy",
        "menu",
    )
    .await;
    assert!(
        cross_tenant.is_err(),
        "cross-Tenant tree request must be rejected"
    );
    assert_pool_scope_is_clear(&pool).await;

    let (support_resources, has_more) = list_resources_for_admin_page(
        &pool,
        Some(&organization_b.id),
        Some("k3-resource-legacy"),
        Some("menu"),
        Some(true),
        50,
        0,
    )
    .await
    .expect("support resource list must use explicit Global context");
    assert!(!has_more);
    assert_eq!(support_resources.len(), 1);
    assert_eq!(support_resources[0].id, tenant_resource_b.id);
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("DELETE FROM resources WHERE id = ANY($1)")
        .bind(vec![
            platform_resource.id,
            tenant_resource_a.id,
            tenant_resource_b.id,
        ])
        .execute(&pool)
        .await
        .expect("clean resource legacy resources");
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1")
        .bind(&organization_a.id)
        .execute(&pool)
        .await
        .expect("clean resource legacy organization binding");
    sqlx::query("DELETE FROM principal_roles WHERE principal_id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await
        .expect("clean resource legacy principal role binding");
    sqlx::query(
        "DELETE FROM role_permissions
         WHERE role_id = ANY($1)",
    )
    .bind(vec![platform_role.id.clone(), organization_role.id.clone()])
    .execute(&pool)
    .await
    .expect("clean resource legacy role permissions");
    sqlx::query("DELETE FROM roles WHERE id = ANY($1)")
        .bind(vec![platform_role.id, organization_role.id])
        .execute(&pool)
        .await
        .expect("clean resource legacy roles");
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(&wildcard_permission.id)
        .execute(&pool)
        .await
        .expect("clean resource legacy permission");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean resource legacy user");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await
        .expect("clean resource legacy organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_b_id)
        .execute(&pool)
        .await
        .expect("clean resource legacy Tenant B");
    pool.close().await;
}
