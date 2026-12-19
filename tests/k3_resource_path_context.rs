//! K3 资源路径的 Tenant/Global 事务上下文验收。
//!
//! 该测试覆盖资源创建和列表查询的显式 scope。它不启用 RLS，也不替代
//! 尚未接入 context 的旧资源历史/权限管理路径。

use keylo::db::{
    assign_permission_to_resource_in_scope, create_organization, create_permission,
    create_resource_change_history_in_scope, create_resource_in_organization_scoped, create_user,
    get_principal_by_ref, get_resource_change_history_in_scope, get_resource_permissions_in_scope,
    list_resource_change_history_in_scope, list_resources_for_admin_scoped,
    restore_resource_in_scope, revoke_permission_from_resource_in_scope, run_migrations,
    update_resource_in_scope, upsert_organization_membership, CreateResourceParams,
    UpdateResourceParams,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = keylo::db::init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn resource_create_and_list_require_matching_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-resource-path-{suffix}"),
        "K3 Resource Path Organization",
        "customer",
    )
    .await
    .expect("create resource organization");
    let other_tenant_id = format!("k3-resource-other-tenant-{suffix}");
    let other_organization_id = format!("k3-resource-other-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'Other Resource Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("other-resource-tenant-{suffix}"))
    .execute(&pool)
    .await
    .expect("create other resource Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'Other Resource Organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("other-resource-org-{suffix}"))
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .expect("create other resource organization");
    let user = create_user(
        &pool,
        &format!("k3-resource-path-user-{suffix}"),
        &format!("k3-resource-path-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create resource path user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify resource path user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read resource path principal")
        .expect("resource path principal must exist");
    upsert_organization_membership(&pool, &organization.id, &principal.id, "active", None, None)
        .await
        .expect("create resource path membership");

    let tenant_resource = create_resource_in_organization_scoped(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        CreateResourceParams {
            app: "k3-resource-path",
            resource_type: "menu",
            code: &format!("tenant-resource-{suffix}"),
            name: "Tenant Resource",
            parent_id: None,
            display_order: 1,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("tenant resource creation must set context");

    let permission = create_permission(
        &pool,
        &format!("k3.resource.update.{suffix}"),
        Some("K3 resource scope test permission"),
    )
    .await
    .expect("create resource scope test permission");
    let before_update = tenant_resource.clone();
    let updated = update_resource_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        UpdateResourceParams {
            name: Some("Tenant Resource Updated"),
            display_order: Some(9),
            description: None,
            metadata: None,
            active: Some(true),
            expected_version: tenant_resource.version,
        },
    )
    .await
    .expect("scoped resource update must succeed")
    .expect("scoped resource update must find the row");
    assert_eq!(updated.name, "Tenant Resource Updated");
    create_resource_change_history_in_scope(
        &pool,
        keylo::db::ResourceScope {
            principal_id: Some(&principal.id),
            organization_id: Some(&organization.id),
            allow_global_for_organization: false,
        },
        Some(&principal.id),
        Some("tenant resource update"),
        &before_update,
        &updated,
    )
    .await
    .expect("scoped resource history write must succeed");
    let history = list_resource_change_history_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        10,
        0,
    )
    .await
    .expect("scoped resource history list must succeed");
    assert_eq!(history.len(), 1);
    let history_entry = get_resource_change_history_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        updated.version,
    )
    .await
    .expect("scoped resource history get must succeed")
    .expect("updated resource history must exist");
    let restore_target: keylo::models::Resource =
        serde_json::from_value(history_entry.before_state).expect("history before state");
    let restored = restore_resource_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        &restore_target,
        updated.version,
    )
    .await
    .expect("scoped resource restore must succeed")
    .expect("scoped resource restore must find the row");
    assert_eq!(restored.name, before_update.name);

    assign_permission_to_resource_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        &permission.id,
    )
    .await
    .expect("scoped permission assignment must succeed");
    let permissions = get_resource_permissions_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
    )
    .await
    .expect("scoped permission list must succeed");
    assert!(permissions.iter().any(|item| item.id == permission.id));
    assert!(revoke_permission_from_resource_in_scope(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        false,
        &tenant_resource.id,
        &permission.id,
    )
    .await
    .expect("scoped permission revoke must succeed"));

    let listed = list_resources_for_admin_scoped(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        Some("k3-resource-path"),
        Some("menu"),
        Some(true),
    )
    .await
    .expect("tenant resource list must set context");
    assert!(listed
        .iter()
        .any(|resource| resource.id == tenant_resource.id));

    let platform_resource = create_resource_in_organization_scoped(
        &pool,
        None,
        None,
        CreateResourceParams {
            app: "k3-resource-path",
            resource_type: "menu",
            code: &format!("platform-resource-{suffix}"),
            name: "Platform Resource",
            parent_id: None,
            display_order: 2,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("platform resource creation must require global scope");
    assert!(platform_resource.organization_id.is_none());

    let mismatch = create_resource_in_organization_scoped(
        &pool,
        Some(&principal.id),
        Some(&other_organization_id),
        CreateResourceParams {
            app: "k3-resource-path",
            resource_type: "menu",
            code: &format!("mismatch-resource-{suffix}"),
            name: "Mismatch Resource",
            parent_id: None,
            display_order: 3,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await;
    assert!(mismatch.is_err());

    let platform_parent = create_resource_in_organization_scoped(
        &pool,
        None,
        None,
        CreateResourceParams {
            app: "k3-resource-path",
            resource_type: "menu",
            code: &format!("platform-parent-{suffix}"),
            name: "Platform Parent",
            parent_id: None,
            display_order: 4,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create platform parent");
    let cross_scope_parent = create_resource_in_organization_scoped(
        &pool,
        Some(&principal.id),
        Some(&organization.id),
        CreateResourceParams {
            app: "k3-resource-path",
            resource_type: "menu",
            code: &format!("cross-parent-{suffix}"),
            name: "Cross Scope Parent",
            parent_id: Some(&platform_parent.id),
            display_order: 5,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await;
    assert!(cross_scope_parent.is_err());

    sqlx::query("DELETE FROM resources WHERE id = ANY($1)")
        .bind(vec![
            tenant_resource.id,
            platform_resource.id,
            platform_parent.id,
        ])
        .execute(&pool)
        .await
        .expect("clean resource path resources");
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(&permission.id)
        .execute(&pool)
        .await
        .expect("clean resource scope permission");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean resource path user");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean resource path organization");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&other_organization_id)
        .execute(&pool)
        .await
        .expect("clean other resource organization");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean other resource Tenant");
    pool.close().await;
}
