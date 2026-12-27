//! K3 Principal legacy-pool scope acceptance.
//!
//! Route-facing compatibility helpers must select explicit Global or source
//! Tenant scope. The test covers platform roles and permissions, organization
//! role bindings, authorization audit filters, cross-Tenant isolation, and
//! transaction-local setting cleanup on pool reuse.

use keylo::db::{
    assign_organization_role, assign_permission_to_role, assign_role_to_principal,
    create_authorization_audit_log_in_organization, create_organization, create_organization_role,
    create_permission, create_role_with_options, create_user_with_email_verified_as_class,
    get_principal_by_id, get_principal_by_ref, get_principal_by_subject,
    get_principal_organization_permissions, get_principal_organization_roles,
    get_principal_permissions, get_principal_roles, init_db_pool,
    list_authorization_audit_logs_in_organization_page, list_principals_page,
    principal_has_organization_permission, principal_has_permission, run_migrations,
    set_global_scope, upsert_organization_membership,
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

async fn create_isolated_organization(pool: &PgPool, suffix: &str) -> String {
    let tenant_id = format!("k3-principal-legacy-tenant-{suffix}");
    let organization_id = format!("k3-principal-legacy-org-b-{suffix}");
    let mut transaction = pool
        .begin()
        .await
        .expect("begin isolated organization seed");
    set_global_scope(&mut transaction)
        .await
        .expect("set seed global scope");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_id)
    .bind("K3 principal legacy Tenant B")
    .execute(&mut *transaction)
    .await
    .expect("create isolated principal Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(&organization_id)
    .bind("K3 principal legacy Organization B")
    .bind(&tenant_id)
    .execute(&mut *transaction)
    .await
    .expect("create isolated principal Organization");
    transaction
        .commit()
        .await
        .expect("commit isolated organization seed");
    organization_id
}

async fn install_global_audit_scope_guard(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_principal_global_audit_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_principal_audit_global_scope_required';
            END IF;
            RETURN NEW;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create principal audit scope guard function");
    sqlx::query(
        "DROP TRIGGER IF EXISTS k3_principal_audit_global_scope ON authorization_audit_logs",
    )
    .execute(pool)
    .await
    .expect("drop old principal audit scope guard");
    sqlx::query(
        "CREATE TRIGGER k3_principal_audit_global_scope
         BEFORE INSERT ON authorization_audit_logs
         FOR EACH ROW EXECUTE FUNCTION k3_require_principal_global_audit_scope()",
    )
    .execute(pool)
    .await
    .expect("create principal audit scope guard");
}

async fn remove_global_audit_scope_guard(pool: &PgPool) {
    sqlx::query(
        "DROP TRIGGER IF EXISTS k3_principal_audit_global_scope ON authorization_audit_logs",
    )
    .execute(pool)
    .await
    .expect("drop principal audit scope guard");
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_principal_global_audit_scope()")
        .execute(pool)
        .await
        .expect("drop principal audit scope guard function");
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
    assert!(scope.is_none(), "Principal scope must clear after commit");
    assert!(
        tenant.is_none(),
        "Principal Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn principal_legacy_pool_paths_keep_global_and_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-principal-legacy-a-{suffix}"),
        "K3 Principal Legacy A",
        "customer",
    )
    .await
    .expect("create principal legacy Organization A");
    let organization_b_id = create_isolated_organization(&pool, &suffix).await;

    let user_a = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-principal-legacy-a-{suffix}"),
        &format!("k3-principal-legacy-a-{suffix}@example.test"),
        None,
        false,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create principal legacy user A");
    let user_b = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-principal-legacy-b-{suffix}"),
        &format!("k3-principal-legacy-b-{suffix}@example.test"),
        None,
        false,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create principal legacy user B");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read principal A")
        .expect("principal A must exist");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read principal B")
        .expect("principal B must exist");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("activate principal A membership");
    upsert_organization_membership(
        &pool,
        &organization_b_id,
        &principal_b.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("activate principal B membership");

    let platform_permission = create_permission(
        &pool,
        &format!("k3:principal-legacy:platform:{suffix}"),
        None,
    )
    .await
    .expect("create platform permission");
    let platform_role = create_role_with_options(
        &pool,
        &format!("k3-principal-legacy-platform-{suffix}"),
        None,
        "user",
        false,
    )
    .await
    .expect("create platform role");
    assign_permission_to_role(&pool, &platform_role.id, &platform_permission.id)
        .await
        .expect("bind platform permission");
    assign_role_to_principal(&pool, &principal_a.id, &platform_role.id)
        .await
        .expect("bind platform role");

    let organization_permission_a = create_permission(
        &pool,
        &format!("k3:principal-legacy:tenant-a:{suffix}"),
        None,
    )
    .await
    .expect("create Tenant A permission");
    let organization_role_a = create_organization_role(
        &pool,
        &format!("k3-principal-legacy-org-a-{suffix}"),
        None,
        "user",
    )
    .await
    .expect("create Tenant A role");
    assign_permission_to_role(
        &pool,
        &organization_role_a.id,
        &organization_permission_a.id,
    )
    .await
    .expect("bind Tenant A permission");
    assign_organization_role(
        &pool,
        &organization_a.id,
        &principal_a.id,
        &organization_role_a.id,
        Some(&principal_a.id),
    )
    .await
    .expect("bind Tenant A role");

    let organization_permission_b = create_permission(
        &pool,
        &format!("k3:principal-legacy:tenant-b:{suffix}"),
        None,
    )
    .await
    .expect("create Tenant B permission");
    let organization_role_b = create_organization_role(
        &pool,
        &format!("k3-principal-legacy-org-b-{suffix}"),
        None,
        "user",
    )
    .await
    .expect("create Tenant B role");
    assign_permission_to_role(
        &pool,
        &organization_role_b.id,
        &organization_permission_b.id,
    )
    .await
    .expect("bind Tenant B permission");
    assign_organization_role(
        &pool,
        &organization_b_id,
        &principal_b.id,
        &organization_role_b.id,
        Some(&principal_b.id),
    )
    .await
    .expect("bind Tenant B role");

    install_global_audit_scope_guard(&pool).await;

    assert_eq!(
        get_principal_by_id(&pool, &principal_a.id)
            .await
            .expect("read principal by id")
            .expect("principal by id must exist")
            .id,
        principal_a.id
    );
    assert_eq!(
        get_principal_by_subject(&pool, &principal_a.subject)
            .await
            .expect("read principal by subject")
            .expect("principal by subject must exist")
            .id,
        principal_a.id
    );
    assert_pool_scope_is_clear(&pool).await;

    let (principals, has_more) = list_principals_page(&pool, Some("user"), Some(true), 100, 0)
        .await
        .expect("list principals in Global scope");
    assert!(!has_more);
    assert!(principals
        .iter()
        .any(|principal| principal.id == principal_a.id));
    assert_pool_scope_is_clear(&pool).await;

    let platform_roles = get_principal_roles(&pool, &principal_a.id)
        .await
        .expect("read platform roles in Global scope");
    assert!(platform_roles
        .iter()
        .any(|role| role.id == platform_role.id));
    let platform_permissions = get_principal_permissions(&pool, &principal_a.id)
        .await
        .expect("read platform permissions in Global scope");
    assert!(platform_permissions
        .iter()
        .any(|permission| permission.id == platform_permission.id));
    assert!(
        principal_has_permission(&pool, &principal_a.id, &platform_permission.name)
            .await
            .expect("check platform permission")
    );
    assert_pool_scope_is_clear(&pool).await;

    let tenant_a_roles =
        get_principal_organization_roles(&pool, &principal_a.id, &organization_a.id)
            .await
            .expect("read Tenant A roles");
    assert!(tenant_a_roles
        .iter()
        .any(|role| role.id == organization_role_a.id));
    let cross_tenant_roles =
        get_principal_organization_roles(&pool, &principal_a.id, &organization_b_id)
            .await
            .expect("cross-Tenant role lookup must complete without leakage");
    assert!(cross_tenant_roles.is_empty());
    let tenant_a_permissions =
        get_principal_organization_permissions(&pool, &principal_a.id, &organization_a.id)
            .await
            .expect("read Tenant A permissions");
    assert!(tenant_a_permissions
        .iter()
        .any(|permission| permission.id == organization_permission_a.id));
    assert!(principal_has_organization_permission(
        &pool,
        &principal_a.id,
        &organization_a.id,
        &organization_permission_a.name,
    )
    .await
    .expect("check Tenant A permission"));
    assert!(!principal_has_organization_permission(
        &pool,
        &principal_a.id,
        &organization_b_id,
        &organization_permission_b.name,
    )
    .await
    .expect("cross-Tenant permission check must complete without leakage"));
    assert_pool_scope_is_clear(&pool).await;

    create_authorization_audit_log_in_organization(
        &pool,
        Some(&organization_a.id),
        Some(&principal_a.id),
        "allow",
        Some(&platform_permission.name),
        None,
        Some("k3 principal legacy Tenant A"),
    )
    .await
    .expect("write Tenant A authorization audit");
    create_authorization_audit_log_in_organization(
        &pool,
        Some(&organization_b_id),
        Some(&principal_b.id),
        "deny",
        Some(&organization_permission_b.name),
        None,
        Some("k3 principal legacy Tenant B"),
    )
    .await
    .expect("write Tenant B authorization audit");
    let (audits_a, has_more) = list_authorization_audit_logs_in_organization_page(
        &pool,
        Some(&organization_a.id),
        Some(&principal_a.id),
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("read Tenant A authorization audits");
    assert!(!has_more);
    assert_eq!(audits_a.len(), 1);
    let (cross_tenant_audits, _) = list_authorization_audit_logs_in_organization_page(
        &pool,
        Some(&organization_b_id),
        Some(&principal_a.id),
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("cross-Tenant audit lookup must complete without leakage");
    assert!(cross_tenant_audits.is_empty());
    assert_pool_scope_is_clear(&pool).await;

    remove_global_audit_scope_guard(&pool).await;
    let mut cleanup = pool.begin().await.expect("begin principal cleanup");
    set_global_scope(&mut cleanup)
        .await
        .expect("set cleanup global scope");
    sqlx::query("DELETE FROM authorization_audit_logs WHERE principal_id = ANY($1)")
        .bind(vec![principal_a.id.clone(), principal_b.id.clone()])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal authorization audits");
    sqlx::query("DELETE FROM organization_role_bindings WHERE principal_id = ANY($1)")
        .bind(vec![principal_a.id.clone(), principal_b.id.clone()])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal organization role bindings");
    sqlx::query("DELETE FROM principal_roles WHERE principal_id = ANY($1)")
        .bind(vec![principal_a.id.clone(), principal_b.id.clone()])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal role bindings");
    sqlx::query("DELETE FROM role_permissions WHERE role_id = ANY($1)")
        .bind(vec![
            platform_role.id.clone(),
            organization_role_a.id.clone(),
            organization_role_b.id.clone(),
        ])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal role permissions");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal users");
    sqlx::query("DELETE FROM roles WHERE id = ANY($1)")
        .bind(vec![
            platform_role.id,
            organization_role_a.id,
            organization_role_b.id,
        ])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal roles");
    sqlx::query("DELETE FROM permissions WHERE id = ANY($1)")
        .bind(vec![
            platform_permission.id,
            organization_permission_a.id,
            organization_permission_b.id,
        ])
        .execute(&mut *cleanup)
        .await
        .expect("clean principal permissions");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b_id)
        .execute(&mut *cleanup)
        .await
        .expect("clean principal organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(format!("k3-principal-legacy-tenant-{suffix}"))
        .execute(&mut *cleanup)
        .await
        .expect("clean principal isolated Tenant");
    cleanup.commit().await.expect("commit principal cleanup");
    pool.close().await;
}
