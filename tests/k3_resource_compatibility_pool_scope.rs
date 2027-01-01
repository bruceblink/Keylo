//! K3 resource compatibility-pool scope acceptance.
//!
//! The original resource helpers remain part of the database integration
//! surface. They must select an explicit Global scope before touching
//! Tenant-scoped resource rows. This test keeps the compatibility behavior,
//! checks exact organization filters, and verifies pool settings are cleared.

use keylo::db::{
    assign_permission_to_resource, create_organization, create_permission, create_resource,
    create_resource_change_history, create_resource_in_organization, get_resource_by_code,
    get_resource_by_code_in_organization, get_resource_by_id, get_resource_change_history,
    get_resource_permissions, init_db_pool, list_resource_change_history, list_resources,
    list_resources_for_admin, restore_resource, revoke_permission_from_resource, run_migrations,
    update_resource, CreateResourceParams, UpdateResourceParams,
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
    let tenant_id = format!("k3-resource-compat-tenant-{suffix}");
    let organization_id = format!("k3-resource-compat-org-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("K3 resource compatibility Tenant B")
    .execute(pool)
    .await
    .expect("create isolated resource compatibility Tenant");
    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("K3 resource compatibility Organization B")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated resource compatibility Organization")
}

async fn install_global_resource_scope_guards(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_resource_compat_global_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF TG_TABLE_NAME = 'object_change_history' THEN
                IF TG_OP = 'DELETE' THEN
                    IF OLD.object_type <> 'resource' THEN RETURN OLD; END IF;
                ELSE
                    IF NEW.object_type <> 'resource' THEN RETURN NEW; END IF;
                END IF;
            END IF;
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_resource_compat_global_scope_required';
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
    .expect("create resource compatibility scope guard");
    for (trigger, table, events) in [
        (
            "k3_resource_compat_resources_scope",
            "resources",
            "BEFORE INSERT OR UPDATE OR DELETE",
        ),
        (
            "k3_resource_compat_permissions_scope",
            "resource_permissions",
            "BEFORE INSERT OR UPDATE OR DELETE",
        ),
        (
            "k3_resource_compat_history_scope",
            "object_change_history",
            "BEFORE INSERT OR UPDATE OR DELETE",
        ),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER IF EXISTS {trigger} ON {table}"
        )))
        .execute(pool)
        .await
        .expect("drop old resource compatibility scope guard");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER {trigger} {events} ON {table}
             FOR EACH ROW EXECUTE FUNCTION k3_require_resource_compat_global_scope()"
        )))
        .execute(pool)
        .await
        .expect("create resource compatibility scope guard");
    }
}

async fn remove_global_resource_scope_guards(pool: &PgPool) {
    for (trigger, table) in [
        ("k3_resource_compat_resources_scope", "resources"),
        (
            "k3_resource_compat_permissions_scope",
            "resource_permissions",
        ),
        ("k3_resource_compat_history_scope", "object_change_history"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER IF EXISTS {trigger} ON {table}"
        )))
        .execute(pool)
        .await
        .expect("remove resource compatibility scope guard");
    }
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_resource_compat_global_scope()")
        .execute(pool)
        .await
        .expect("remove resource compatibility scope guard function");
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read resource compatibility scope");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read resource compatibility Tenant scope");
    assert!(scope.is_none(), "resource scope must clear after commit");
    assert!(
        tenant.is_none(),
        "resource Tenant scope must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit resource scope cleanup check");
}

fn resource_params<'a>(
    app: &'a str,
    code: &'a str,
    name: &'a str,
    permission_ids: &'a [String],
) -> CreateResourceParams<'a> {
    CreateResourceParams {
        app,
        resource_type: "menu",
        code,
        name,
        parent_id: None,
        display_order: 1,
        description: None,
        metadata: None,
        permission_ids,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn resource_compatibility_helpers_keep_global_scope_and_filters() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-resource-compat-a-{suffix}"),
        "K3 resource compatibility Organization A",
        "customer",
    )
    .await
    .expect("create resource compatibility Organization A");
    let organization_b = create_isolated_organization(&pool, &suffix).await;
    let permission_a = create_permission(&pool, &format!("k3:resource:compat:a:{suffix}"), None)
        .await
        .expect("create resource compatibility permission A");
    let permission_b = create_permission(&pool, &format!("k3:resource:compat:b:{suffix}"), None)
        .await
        .expect("create resource compatibility permission B");

    install_global_resource_scope_guards(&pool).await;
    let platform = create_resource(
        &pool,
        resource_params(
            "k3-resource-compat",
            &format!("platform-{suffix}"),
            "K3 resource compatibility platform",
            std::slice::from_ref(&permission_a.id),
        ),
    )
    .await
    .expect("create platform resource through compatibility API");
    assert_pool_scope_is_clear(&pool).await;
    let resource_a = create_resource_in_organization(
        &pool,
        Some(&organization_a.id),
        resource_params(
            "k3-resource-compat",
            &format!("tenant-a-{suffix}"),
            "K3 resource compatibility Tenant A",
            &[],
        ),
    )
    .await
    .expect("create Tenant A resource through compatibility API");
    assert_pool_scope_is_clear(&pool).await;
    let resource_b = create_resource_in_organization(
        &pool,
        Some(&organization_b.id),
        resource_params(
            "k3-resource-compat",
            &format!("tenant-b-{suffix}"),
            "K3 resource compatibility Tenant B",
            &[],
        ),
    )
    .await
    .expect("create Tenant B resource through compatibility API");
    assert_pool_scope_is_clear(&pool).await;

    let tenant_a_resources = list_resources_for_admin(
        &pool,
        Some(&organization_a.id),
        Some("k3-resource-compat"),
        Some("menu"),
        None,
    )
    .await
    .expect("list Tenant A resources through compatibility API");
    assert_eq!(tenant_a_resources.len(), 1);
    assert_eq!(tenant_a_resources[0].id, resource_a.id);
    assert_pool_scope_is_clear(&pool).await;
    let all_resources = list_resources(&pool, Some("k3-resource-compat"), Some("menu"), None)
        .await
        .expect("list all resources through compatibility API");
    assert_eq!(all_resources.len(), 3);
    assert_pool_scope_is_clear(&pool).await;

    assert_eq!(
        get_resource_by_id(&pool, &resource_b.id)
            .await
            .expect("get Tenant B resource by id")
            .expect("Tenant B resource must exist")
            .id,
        resource_b.id
    );
    assert!(get_resource_by_code_in_organization(
        &pool,
        Some(&organization_a.id),
        "k3-resource-compat",
        "menu",
        &format!("tenant-b-{suffix}"),
    )
    .await
    .expect("cross-Tenant code lookup must complete")
    .is_none());
    assert!(get_resource_by_code(
        &pool,
        "k3-resource-compat",
        "menu",
        &format!("platform-{suffix}"),
    )
    .await
    .expect("get platform resource by code")
    .is_some());
    assert_pool_scope_is_clear(&pool).await;

    let updated = update_resource(
        &pool,
        &platform.id,
        UpdateResourceParams {
            name: Some("K3 resource compatibility updated"),
            display_order: None,
            description: None,
            metadata: None,
            active: None,
            expected_version: platform.version,
        },
    )
    .await
    .expect("update platform resource through compatibility API")
    .expect("platform resource update must match version");
    assert_eq!(updated.name, "K3 resource compatibility updated");
    assert_pool_scope_is_clear(&pool).await;
    create_resource_change_history(
        &pool,
        Some("k3-resource-compat-test"),
        Some("compatibility update"),
        &platform,
        &updated,
    )
    .await
    .expect("create resource history through compatibility API");
    let history = list_resource_change_history(&pool, &platform.id, 20, 0)
        .await
        .expect("list resource history through compatibility API");
    assert_eq!(history.len(), 1);
    assert_eq!(
        get_resource_change_history(&pool, &platform.id, updated.version)
            .await
            .expect("get resource history through compatibility API")
            .expect("resource history must exist")
            .resource_id,
        platform.id
    );
    assert_pool_scope_is_clear(&pool).await;
    let restored = restore_resource(&pool, &platform.id, &platform, updated.version)
        .await
        .expect("restore resource through compatibility API")
        .expect("resource restore must match version");
    assert_eq!(restored.name, platform.name);
    assert_pool_scope_is_clear(&pool).await;

    assign_permission_to_resource(&pool, &platform.id, &permission_b.id)
        .await
        .expect("assign resource permission through compatibility API");
    let permissions = get_resource_permissions(&pool, &platform.id)
        .await
        .expect("list resource permissions through compatibility API");
    assert!(permissions
        .iter()
        .any(|permission| permission.id == permission_a.id));
    assert!(permissions
        .iter()
        .any(|permission| permission.id == permission_b.id));
    assert_pool_scope_is_clear(&pool).await;
    assert!(
        revoke_permission_from_resource(&pool, &platform.id, &permission_b.id)
            .await
            .expect("revoke resource permission through compatibility API")
    );
    assert_pool_scope_is_clear(&pool).await;

    remove_global_resource_scope_guards(&pool).await;
    let mut cleanup = pool.begin().await.expect("start history cleanup");
    keylo::db::set_global_scope(&mut cleanup)
        .await
        .expect("select global history cleanup scope");
    sqlx::query(
        "DELETE FROM object_change_history WHERE object_type = 'resource' AND object_id = ANY($1)",
    )
    .bind(vec![
        platform.id.clone(),
        resource_a.id.clone(),
        resource_b.id.clone(),
    ])
    .execute(&mut *cleanup)
    .await
    .expect("clean resource compatibility history");
    cleanup.commit().await.expect("commit history cleanup");
    sqlx::query("DELETE FROM resource_permissions WHERE resource_id = ANY($1)")
        .bind(vec![
            platform.id.clone(),
            resource_a.id.clone(),
            resource_b.id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean resource compatibility permissions");
    sqlx::query("DELETE FROM resources WHERE id = ANY($1)")
        .bind(vec![platform.id, resource_a.id, resource_b.id])
        .execute(&pool)
        .await
        .expect("clean resource compatibility resources");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean resource compatibility organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE 'k3-resource-compat-tenant-%'")
        .execute(&pool)
        .await
        .expect("clean resource compatibility tenants");
    sqlx::query("DELETE FROM permissions WHERE id = ANY($1)")
        .bind(vec![permission_a.id, permission_b.id])
        .execute(&pool)
        .await
        .expect("clean resource compatibility permissions rows");
    pool.close().await;
}
