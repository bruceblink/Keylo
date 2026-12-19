//! K3 RBAC read scope acceptance.
//!
//! Route-facing role and permission reads use platform compatibility tables.
//! Each helper must select explicit Global scope before reading and clear the
//! transaction-local setting when the pool connection is returned.

use keylo::db::{
    assign_permission_to_role, assign_role_to_user, create_organization_role, create_permission,
    create_permission_change_history, create_role, create_role_change_history, delete_permission,
    delete_role, get_all_permissions, get_all_roles, get_permission_by_id, get_permission_by_name,
    get_permission_change_history, get_permission_roles, get_permissions_by_prefix,
    get_permissions_page, get_role_by_id, get_role_by_name, get_role_change_history,
    get_role_permissions, get_role_users, get_roles_page, get_user_permissions, get_user_roles,
    init_db_pool, list_permission_change_history, list_role_change_history, run_migrations,
    user_has_permission, user_has_role, user_is_platform_admin,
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

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read RBAC scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read RBAC Tenant setting");
    assert!(scope.is_none(), "RBAC scope must clear after commit");
    assert!(
        tenant.is_none(),
        "RBAC Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn rbac_read_legacy_pool_helpers_keep_global_scope() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = keylo::db::create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-rbac-read-user-{suffix}"),
        &format!("k3-rbac-read-user-{suffix}@example.test"),
        Some("K3-rbac-read-password-123"),
        true,
        keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create RBAC read user");
    let role = create_role(&pool, &format!("k3-rbac-read-role-{suffix}"), None)
        .await
        .expect("create RBAC read platform role");
    let organization_role = create_organization_role(
        &pool,
        &format!("k3-rbac-read-org-role-{suffix}"),
        None,
        "user",
    )
    .await
    .expect("create RBAC read organization role");
    let permission = create_permission(&pool, &format!("k3:rbac:read:{suffix}"), None)
        .await
        .expect("create RBAC read permission");
    assign_permission_to_role(&pool, &role.id, &permission.id)
        .await
        .expect("assign RBAC read permission");
    assign_role_to_user(&pool, &user.id, &role.id)
        .await
        .expect("assign RBAC read role");
    let updated_role = keylo::db::update_role(
        &pool,
        &role.id,
        Some(&format!("k3-rbac-read-role-updated-{suffix}")),
        None,
        None,
        None,
        Some(role.version),
    )
    .await
    .expect("update RBAC read role")
    .expect("updated RBAC read role exists");
    create_role_change_history(
        &pool,
        None,
        Some("K3 RBAC read scope"),
        &role,
        &updated_role,
    )
    .await
    .expect("create role history");
    create_permission_change_history(
        &pool,
        None,
        Some("K3 RBAC read scope"),
        &permission,
        &permission,
    )
    .await
    .expect("create permission history");

    assert!(get_all_roles(&pool)
        .await
        .expect("read all roles in Global scope")
        .iter()
        .any(|value| value.id == role.id));
    assert_pool_scope_is_clear(&pool).await;
    let (roles, has_more) = get_roles_page(&pool, 50, 0)
        .await
        .expect("read role page in Global scope");
    assert!(!has_more);
    assert!(roles.iter().any(|value| value.id == organization_role.id));
    assert_pool_scope_is_clear(&pool).await;
    assert_eq!(
        get_role_by_id(&pool, &role.id)
            .await?
            .as_ref()
            .map(|v| &v.id),
        Some(&role.id)
    );
    assert_eq!(
        get_role_by_name(&pool, &updated_role.name)
            .await?
            .as_ref()
            .map(|v| &v.id),
        Some(&role.id)
    );
    assert_pool_scope_is_clear(&pool).await;
    assert_eq!(
        list_role_change_history(&pool, &role.id, 10, 0)
            .await?
            .len(),
        1
    );
    assert!(
        get_role_change_history(&pool, &role.id, updated_role.version)
            .await?
            .is_some()
    );
    assert_pool_scope_is_clear(&pool).await;

    assert!(get_all_permissions(&pool)
        .await
        .expect("read all permissions in Global scope")
        .iter()
        .any(|value| value.id == permission.id));
    let (permissions, has_more) = get_permissions_page(&pool, Some("k3:rbac:read:"), 50, 0)
        .await
        .expect("read permission page in Global scope");
    assert!(!has_more);
    assert!(permissions.iter().any(|value| value.id == permission.id));
    assert!(get_permissions_by_prefix(&pool, "k3:rbac:read:")
        .await
        .expect("read permission prefix in Global scope")
        .iter()
        .any(|value| value.id == permission.id));
    assert_eq!(
        get_permission_by_id(&pool, &permission.id)
            .await?
            .as_ref()
            .map(|v| &v.id),
        Some(&permission.id)
    );
    assert_eq!(
        get_permission_by_name(&pool, &permission.name)
            .await?
            .as_ref()
            .map(|v| &v.id),
        Some(&permission.id)
    );
    assert!(
        !list_permission_change_history(&pool, &permission.id, 10, 0)
            .await?
            .is_empty()
    );
    assert!(
        get_permission_change_history(&pool, &permission.id, permission.version)
            .await?
            .is_some()
    );
    assert_pool_scope_is_clear(&pool).await;

    assert!(get_role_permissions(&pool, &role.id)
        .await?
        .iter()
        .any(|value| value.id == permission.id));
    assert!(get_permission_roles(&pool, &permission.id)
        .await?
        .iter()
        .any(|value| value == &role.id));
    assert!(get_role_users(&pool, &role.id)
        .await?
        .iter()
        .any(|value| value == &user.id));
    assert!(get_user_roles(&pool, &user.id)
        .await?
        .iter()
        .any(|value| value.id == role.id));
    assert!(get_user_permissions(&pool, &user.id)
        .await?
        .iter()
        .any(|value| value.id == permission.id));
    assert!(user_has_role(&pool, &user.id, &updated_role.name).await?);
    assert!(user_has_permission(&pool, &user.id, &permission.name).await?);
    assert!(!user_is_platform_admin(&pool, &user.id).await?);
    assert_pool_scope_is_clear(&pool).await;

    delete_permission(&pool, &permission.id).await?;
    delete_role(&pool, &role.id).await?;
    delete_role(&pool, &organization_role.id).await?;
    keylo::db::delete_user(&pool, &user.id, None).await?;
    pool.close().await;
    Ok::<(), anyhow::Error>(())
}
