//! K3 customer-support legacy-pool scope acceptance.
//!
//! Customer-support principals are platform actors. Read paths must select
//! explicit Global scope while retaining exact grant and Organization filters.
//! The test covers both Tenant records and verifies that transaction-local
//! scope does not survive pool reuse.

#[path = "support/k3_customer_support_actors.rs"]
mod customer_support_actors;

use chrono::{Duration, Utc};
use keylo::db::{
    assign_role_to_user, create_customer_support_access_grant, create_organization, create_user,
    get_customer_support_access_grant, get_live_customer_support_access_context,
    get_principal_by_ref, get_role_by_name, init_db_pool, list_customer_support_access_grants,
    list_customer_support_audit_logs, run_migrations, set_user_class,
    upsert_organization_membership,
};
use keylo::models::{CreateCustomerSupportAccessGrantParams, USER_CLASS_INTERNAL_EMPLOYEE};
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
        "customer-support scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "customer-support Tenant must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

async fn create_isolated_organization(pool: &PgPool, suffix: &str) -> String {
    let tenant_id = format!("k3-customer-support-tenant-{suffix}");
    let tenant_slug = format!("k3-customer-support-tenant-{suffix}");
    let organization_id = format!("k3-customer-support-org-b-{suffix}");
    let organization_slug = format!("k3-customer-support-org-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_slug)
    .bind("K3 customer-support isolated Tenant")
    .execute(pool)
    .await
    .expect("create isolated customer-support Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(&organization_slug)
    .bind("K3 customer-support isolated Organization")
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create isolated customer-support Organization");
    organization_id
}

async fn install_customer_support_global_guards(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_customer_support_global_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global'
               OR NULLIF(current_setting('keylo.tenant_id', true), '') IS NOT NULL THEN
                RAISE EXCEPTION 'k3_customer_support_global_scope_required';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $function$;
        DROP TRIGGER IF EXISTS k3_customer_support_grant_global_scope
            ON customer_support_access_grants;
        DROP TRIGGER IF EXISTS k3_customer_support_operation_global_scope
            ON customer_support_access_grant_operations;
        DROP TRIGGER IF EXISTS k3_customer_support_audit_global_scope
            ON customer_support_audit_logs;
        CREATE TRIGGER k3_customer_support_grant_global_scope
        BEFORE INSERT OR UPDATE OR DELETE ON customer_support_access_grants
        FOR EACH ROW EXECUTE FUNCTION k3_require_customer_support_global_scope();
        CREATE TRIGGER k3_customer_support_operation_global_scope
        BEFORE INSERT OR UPDATE OR DELETE ON customer_support_access_grant_operations
        FOR EACH ROW EXECUTE FUNCTION k3_require_customer_support_global_scope();
        CREATE TRIGGER k3_customer_support_audit_global_scope
        BEFORE INSERT OR UPDATE OR DELETE ON customer_support_audit_logs
        FOR EACH ROW EXECUTE FUNCTION k3_require_customer_support_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("install customer-support Global scope guards");
}

async fn remove_customer_support_global_guards(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        DROP TRIGGER IF EXISTS k3_customer_support_grant_global_scope
            ON customer_support_access_grants;
        DROP TRIGGER IF EXISTS k3_customer_support_operation_global_scope
            ON customer_support_access_grant_operations;
        DROP TRIGGER IF EXISTS k3_customer_support_audit_global_scope
            ON customer_support_audit_logs;
        DROP FUNCTION IF EXISTS k3_require_customer_support_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("remove customer-support Global scope guards");
}

async fn verify_legacy_reads(
    pool: &PgPool,
    organization_a_id: &str,
    organization_b_id: &str,
    support_principal_id: &str,
    (grant_a_id, grant_b_id): (&str, &str),
) {
    let loaded_a = get_customer_support_access_grant(pool, grant_a_id)
        .await
        .expect("read Organization A grant")
        .expect("Organization A grant must exist");
    assert_eq!(loaded_a.grant.organization_id, organization_a_id);
    assert_pool_scope_is_clear(pool).await;
    let loaded_b = get_customer_support_access_grant(pool, grant_b_id)
        .await
        .expect("read Organization B grant")
        .expect("Organization B grant must exist");
    assert_eq!(loaded_b.grant.organization_id, organization_b_id);
    assert_pool_scope_is_clear(pool).await;

    let a_grants = list_customer_support_access_grants(
        pool,
        Some(organization_a_id),
        None,
        None,
        false,
        50,
        0,
    )
    .await
    .expect("list Organization A grants");
    assert_eq!(a_grants.len(), 1);
    assert_eq!(a_grants[0].grant.id, grant_a_id);
    assert_pool_scope_is_clear(pool).await;
    let b_grants = list_customer_support_access_grants(
        pool,
        Some(organization_b_id),
        None,
        None,
        false,
        50,
        0,
    )
    .await
    .expect("list Organization B grants");
    assert_eq!(b_grants.len(), 1);
    assert_eq!(b_grants[0].grant.id, grant_b_id);
    assert_pool_scope_is_clear(pool).await;

    let allowed = get_live_customer_support_access_context(
        pool,
        grant_b_id,
        support_principal_id,
        organization_b_id,
    )
    .await
    .expect("evaluate Organization B support context");
    assert!(allowed.allowed);
    assert_pool_scope_is_clear(pool).await;
    let mismatch = get_live_customer_support_access_context(
        pool,
        grant_b_id,
        support_principal_id,
        organization_a_id,
    )
    .await
    .expect("evaluate cross-Organization support context");
    assert!(!mismatch.allowed);
    assert_eq!(
        mismatch.denial_reason.as_deref(),
        Some("customer_support_organization_mismatch")
    );
    assert_pool_scope_is_clear(pool).await;

    let a_audits = list_customer_support_audit_logs(
        pool,
        Some(organization_a_id),
        None,
        Some(grant_a_id),
        None,
        None,
        50,
        0,
    )
    .await
    .expect("list Organization A support audits");
    assert_eq!(a_audits.len(), 1);
    assert_eq!(a_audits[0].grant_id.as_deref(), Some(grant_a_id));
    assert_pool_scope_is_clear(pool).await;
    let b_audits = list_customer_support_audit_logs(
        pool,
        Some(organization_b_id),
        None,
        Some(grant_b_id),
        None,
        None,
        50,
        0,
    )
    .await
    .expect("list Organization B support audits");
    assert_eq!(b_audits.len(), 1);
    assert_eq!(b_audits[0].grant_id.as_deref(), Some(grant_b_id));
    assert_pool_scope_is_clear(pool).await;
}

async fn cleanup_legacy_fixture(
    pool: &PgPool,
    (support_user_id, support_principal_id, author_user, author_principal): (
        &str,
        &str,
        &str,
        &str,
    ),
    (organization_a_id, organization_b_id): (&str, &str),
    (grant_a_id, grant_b_id): (&str, &str),
) {
    remove_customer_support_global_guards(pool).await;
    sqlx::query("DELETE FROM customer_support_audit_logs WHERE grant_id = ANY($1)")
        .bind(vec![grant_a_id, grant_b_id])
        .execute(pool)
        .await
        .expect("clean customer-support audit logs");
    sqlx::query("DELETE FROM customer_support_access_grants WHERE id = ANY($1)")
        .bind(vec![grant_a_id, grant_b_id])
        .execute(pool)
        .await
        .expect("clean customer-support grants");
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(support_principal_id)
        .execute(pool)
        .await
        .expect("clean customer-support Principal");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(support_user_id)
        .execute(pool)
        .await
        .expect("clean customer-support user");
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(author_principal)
        .execute(pool)
        .await
        .expect("clean grant author Principal");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(author_user)
        .execute(pool)
        .await
        .expect("clean grant author user");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(organization_a_id)
        .bind(organization_b_id)
        .execute(pool)
        .await
        .expect("clean customer-support organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE 'k3-customer-support-tenant-%'")
        .execute(pool)
        .await
        .expect("clean customer-support isolated Tenant");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn customer_support_legacy_reads_keep_global_scope_and_filters() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let support_user = create_user(
        &pool,
        &format!("k3-customer-support-user-{suffix}"),
        &format!("k3-customer-support-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create customer-support user");
    set_user_class(
        &pool,
        &support_user.id,
        USER_CLASS_INTERNAL_EMPLOYEE,
        Some("K3 customer-support legacy scope"),
    )
    .await
    .expect("classify customer-support user")
    .expect("customer-support user must exist");
    let support_principal = get_principal_by_ref(&pool, "user", &support_user.id)
        .await
        .expect("read customer-support Principal")
        .expect("customer-support Principal must exist");
    let support_role = get_role_by_name(&pool, "customer_support")
        .await
        .expect("read customer-support role")
        .expect("customer-support role must exist");
    assign_role_to_user(&pool, &support_user.id, &support_role.id)
        .await
        .expect("assign customer-support role");

    let organization_a = create_organization(
        &pool,
        &format!("k3-customer-support-org-a-{suffix}"),
        "K3 customer-support Organization A",
        "customer",
    )
    .await
    .expect("create customer-support Organization A");
    let organization_b_id = create_isolated_organization(&pool, &suffix).await;
    install_customer_support_global_guards(&pool).await;
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &support_principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("activate support Principal in Organization A");

    let operations = vec!["organization.read".to_string()];
    let (author_user, author_principal) =
        customer_support_actors::create_grant_author(&pool, &suffix).await;
    customer_support_actors::assert_self_grant_denied(
        &pool,
        &support_principal.id,
        &organization_a.id,
        &operations,
    )
    .await;
    let grant_a = create_customer_support_access_grant(
        &pool,
        CreateCustomerSupportAccessGrantParams {
            support_principal_id: &support_principal.id,
            organization_id: &organization_a.id,
            reason: "K3 customer-support Organization A",
            granted_by_principal_id: &author_principal,
            expires_at: (Utc::now() + Duration::hours(1)).naive_utc(),
            operations: &operations,
        },
    )
    .await
    .expect("create Organization A support grant");
    let grant_b = create_customer_support_access_grant(
        &pool,
        CreateCustomerSupportAccessGrantParams {
            support_principal_id: &support_principal.id,
            organization_id: &organization_b_id,
            reason: "K3 customer-support Organization B",
            granted_by_principal_id: &author_principal,
            expires_at: (Utc::now() + Duration::hours(1)).naive_utc(),
            operations: &operations,
        },
    )
    .await
    .expect("create Organization B support grant");

    verify_legacy_reads(
        &pool,
        &organization_a.id,
        &organization_b_id,
        &support_principal.id,
        (&grant_a.grant.id, &grant_b.grant.id),
    )
    .await;
    cleanup_legacy_fixture(
        &pool,
        (
            &support_user.id,
            &support_principal.id,
            &author_user,
            &author_principal,
        ),
        (&organization_a.id, &organization_b_id),
        (&grant_a.grant.id, &grant_b.grant.id),
    )
    .await;
    pool.close().await;
}
