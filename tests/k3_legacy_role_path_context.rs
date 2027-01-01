//! K3 legacy platform-role binding scope acceptance.
//!
//! 平台角色统一使用主体绑定。所有写入须先选择全局范围。

use keylo::db::{
    assign_permission_to_role, assign_role_to_principal, assign_role_to_user, create_permission,
    create_permission_change_history, create_role, create_role_change_history, delete_permission,
    delete_role, delete_user, get_effective_permissions, get_principal_by_ref, init_db_pool,
    provision_user_with_roles_as_class, restore_permission, restore_role,
    revoke_permission_from_role, revoke_role_from_principal, revoke_role_from_user, run_migrations,
    update_permission, update_role,
};
use keylo::models::USER_CLASS_INTERNAL_EMPLOYEE;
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

async fn install_global_scope_role_triggers(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_global_role_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF TG_TABLE_NAME = 'object_change_history' THEN
                IF TG_OP = 'DELETE' THEN
                    IF OLD.object_type NOT IN ('role', 'permission') THEN RETURN OLD; END IF;
                ELSE
                    IF NEW.object_type NOT IN ('role', 'permission') THEN RETURN NEW; END IF;
                END IF;
            END IF;
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_legacy_role_scope_required';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create role scope trigger function");
    for table in [
        "principal_roles",
        "roles",
        "permissions",
        "role_permissions",
        "object_change_history",
    ] {
        let sql = format!(
            "CREATE TRIGGER k3_require_global_{table}_scope
             BEFORE INSERT OR UPDATE OR DELETE ON {table}
             FOR EACH ROW EXECUTE FUNCTION k3_require_global_role_scope()"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("create role scope trigger");
    }
}

async fn remove_global_scope_role_triggers(pool: &PgPool) {
    for table in [
        "principal_roles",
        "roles",
        "permissions",
        "role_permissions",
        "object_change_history",
    ] {
        let sql = format!("DROP TRIGGER IF EXISTS k3_require_global_{table}_scope ON {table}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("drop role scope trigger");
    }
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_global_role_scope()")
        .execute(pool)
        .await
        .expect("drop role scope trigger function");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn legacy_platform_role_writers_select_explicit_global_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = keylo::db::create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-role-user-{suffix}"),
        &format!("k3-role-user-{suffix}@example.test"),
        None,
        false,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create internal platform user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read platform principal")
        .expect("platform principal must exist");
    install_global_scope_role_triggers(&pool).await;
    let role = create_role(&pool, &format!("k3-role-{suffix}"), None)
        .await
        .expect("create platform role");
    let updated_role = update_role(
        &pool,
        &role.id,
        Some("k3-role-updated"),
        None,
        None,
        None,
        Some(role.version),
    )
    .await
    .expect("update platform role")
    .expect("updated platform role must exist");
    create_role_change_history(&pool, None, None, &role, &updated_role)
        .await
        .expect("write role change history");
    let role = restore_role(&pool, &role.id, &role, updated_role.version)
        .await
        .expect("restore platform role")
        .expect("restored platform role must exist");

    let permission = create_permission(&pool, &format!("k3-role-permission-{suffix}"), None)
        .await
        .expect("create platform permission");
    let updated_permission = update_permission(
        &pool,
        &permission.id,
        Some("k3-role-permission-updated"),
        None,
        Some(permission.version),
    )
    .await
    .expect("update platform permission")
    .expect("updated platform permission must exist");
    create_permission_change_history(&pool, None, None, &permission, &updated_permission)
        .await
        .expect("write permission change history");
    let permission = restore_permission(
        &pool,
        &permission.id,
        &permission,
        updated_permission.version,
    )
    .await
    .expect("restore platform permission")
    .expect("restored platform permission must exist");
    assign_permission_to_role(&pool, &role.id, &permission.id)
        .await
        .expect("role permission writer must select Global scope");

    assign_role_to_user(&pool, &user.id, &role.id)
        .await
        .expect("user role writer must select Global scope");
    assert!(revoke_role_from_principal(&pool, &principal.id, &role.id)
        .await
        .expect("principal role revoke must select Global scope"));
    let (roles, _) = get_effective_permissions(&pool, &user.id)
        .await
        .expect("read revoked roles");
    assert!(!roles.iter().any(|r| r.id == role.id));
    assign_role_to_principal(&pool, &principal.id, &role.id)
        .await
        .expect("principal role writer must select Global scope");
    assert!(revoke_role_from_user(&pool, &user.id, &role.id)
        .await
        .expect("user role revoke must select Global scope"));
    assert!(revoke_permission_from_role(&pool, &role.id, &permission.id)
        .await
        .expect("role permission revoke must select Global scope"));
    assert!(delete_permission(&pool, &permission.id)
        .await
        .expect("permission delete must select Global scope"));

    let provisioned_role = create_role(&pool, &format!("k3-provision-role-{suffix}"), None)
        .await
        .expect("create provisioning role");
    let (provisioned, _, _) = provision_user_with_roles_as_class(
        &pool,
        &format!("k3-provision-user-{suffix}"),
        &format!("k3-provision-user-{suffix}@example.test"),
        None,
        USER_CLASS_INTERNAL_EMPLOYEE,
        std::slice::from_ref(&provisioned_role.id),
        &[],
    )
    .await
    .expect("user provisioning role writer must select Global scope");

    delete_user(&pool, &provisioned.id, None)
        .await
        .expect("clean provisioned user");
    delete_user(&pool, &user.id, None)
        .await
        .expect("clean platform user");
    delete_role(&pool, &role.id)
        .await
        .expect("clean platform role");
    delete_role(&pool, &provisioned_role.id)
        .await
        .expect("clean provisioned role");
    remove_global_scope_role_triggers(&pool).await;
    pool.close().await;
}
