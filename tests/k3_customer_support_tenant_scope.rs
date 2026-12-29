//! K3 customer-support Tenant scope 验收。
//!
//! Customer-support grants target an Organization explicitly. This test checks
//! Tenant backfill, grant operations, lifecycle audit, cross-Tenant rejection,
//! migration rerun, and transaction context reuse.

#[path = "support/k3_customer_support_actors.rs"]
mod customer_support_actors;

use chrono::{Duration, Utc};
use keylo::db::{
    create_customer_support_access_grant, create_user, get_live_customer_support_access_context,
    get_principal_by_ref, init_db_pool, revoke_customer_support_access_grant, run_migrations,
    set_tenant_context_for_user, set_user_class, upsert_organization_membership,
};
use keylo::models::{CreateCustomerSupportAccessGrantParams, USER_CLASS_INTERNAL_EMPLOYEE};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for the K3 PostgreSQL acceptance test");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
        "../migrations/20261222130000_add_tenant_scope_to_customer_support.sql"
    )))
    .execute(&pool)
    .await
    .expect("rerun customer-support Tenant migration");
    pool
}

async fn verify_tenant_records(
    pool: &PgPool,
    grant_id: &str,
    support_id: &str,
    org_id: &str,
    other_org_id: &str,
    other_tenant_id: &str,
) {
    let grant_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM customer_support_access_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(pool)
            .await
            .expect("read grant Tenant scope");
    assert_eq!(grant_tenant, "tenant-default");
    let operation_tenant_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM customer_support_access_grant_operations
         WHERE grant_id = $1 AND tenant_id = 'tenant-default'",
    )
    .bind(grant_id)
    .fetch_one(pool)
    .await
    .expect("read operation Tenant scope");
    assert_eq!(operation_tenant_count, 2);
    let created_audit_tenant: String = sqlx::query_scalar(
        "SELECT tenant_id FROM customer_support_audit_logs
         WHERE grant_id = $1 AND operation = 'grant.created'",
    )
    .bind(grant_id)
    .fetch_one(pool)
    .await
    .expect("read grant creation audit Tenant scope");
    assert_eq!(created_audit_tenant, "tenant-default");

    let allowed = get_live_customer_support_access_context(pool, grant_id, support_id, org_id)
        .await
        .expect("evaluate live support context");
    assert!(allowed.allowed);
    let mismatch =
        get_live_customer_support_access_context(pool, grant_id, support_id, other_org_id)
            .await
            .expect("cross-Tenant support context should return a denial");
    assert!(!mismatch.allowed);
    assert_eq!(
        mismatch.denial_reason.as_deref(),
        Some("customer_support_organization_mismatch")
    );

    assert!(sqlx::query(
        "UPDATE customer_support_access_grants
         SET tenant_id = $1 WHERE id = $2",
    )
    .bind(other_tenant_id)
    .bind(grant_id)
    .execute(pool)
    .await
    .is_err());
    assert!(sqlx::query(
        "UPDATE customer_support_access_grant_operations
         SET tenant_id = $1 WHERE grant_id = $2",
    )
    .bind(other_tenant_id)
    .bind(grant_id)
    .execute(pool)
    .await
    .is_err());
    assert!(sqlx::query(
        "UPDATE customer_support_audit_logs
         SET tenant_id = $1 WHERE grant_id = $2",
    )
    .bind(other_tenant_id)
    .bind(grant_id)
    .execute(pool)
    .await
    .is_err());
}

async fn verify_revocation_and_scope(
    pool: &PgPool,
    grant_id: &str,
    author_id: &str,
    support_user_id: &str,
) {
    let revoked =
        revoke_customer_support_access_grant(pool, grant_id, author_id, "K3 revoke verification")
            .await
            .expect("revoke customer-support grant")
            .expect("grant must exist");
    assert!(revoked.grant.revoked_at.is_some());
    let revoked_audit_tenant: String = sqlx::query_scalar(
        "SELECT tenant_id FROM customer_support_audit_logs
         WHERE grant_id = $1 AND operation = 'grant.revoked'",
    )
    .bind(grant_id)
    .fetch_one(pool)
    .await
    .expect("read grant revocation audit Tenant scope");
    assert_eq!(revoked_audit_tenant, "tenant-default");

    let mut transaction = pool.begin().await.expect("begin context transaction");
    let verified = set_tenant_context_for_user(&mut transaction, support_user_id)
        .await
        .expect("set support user Tenant context")
        .expect("support user must resolve one Tenant");
    assert_eq!(verified.as_str(), "tenant-default");
    transaction
        .commit()
        .await
        .expect("commit context transaction");
    let mut reused = pool.begin().await.expect("begin reused transaction");
    assert!(keylo::db::require_tenant_context(&mut reused)
        .await
        .is_err());
    reused
        .rollback()
        .await
        .expect("rollback reused transaction");
}

async fn cleanup_tenant_fixture(
    pool: &PgPool,
    grant_id: &str,
    (support_user_id, support_id, author_user, author_id): (&str, &str, &str, &str),
    (org_id, other_org_id, other_tenant_id): (&str, &str, &str),
) {
    sqlx::query("DELETE FROM customer_support_audit_logs WHERE grant_id = $1")
        .bind(grant_id)
        .execute(pool)
        .await
        .expect("clean customer-support audit");
    sqlx::query("DELETE FROM customer_support_access_grants WHERE id = $1")
        .bind(grant_id)
        .execute(pool)
        .await
        .expect("clean customer-support grant");
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(support_id)
        .execute(pool)
        .await
        .expect("clean support Principal");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(support_user_id)
        .execute(pool)
        .await
        .expect("clean support user");
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(author_id)
        .execute(pool)
        .await
        .expect("clean grant author Principal");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(author_user)
        .execute(pool)
        .await
        .expect("clean grant author user");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(org_id)
        .bind(other_org_id)
        .execute(pool)
        .await
        .expect("clean support organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(other_tenant_id)
        .execute(pool)
        .await
        .expect("clean second Tenant");
}

async fn create_other_organization(pool: &PgPool, suffix: &str) -> (String, String) {
    let other_tenant_id = format!("k3-support-other-tenant-{suffix}");
    let other_organization_id = format!("k3-support-other-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 Other Support Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("k3-support-other-tenant-{suffix}"))
    .execute(pool)
    .await
    .expect("create second Tenant fixture");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Other Support Organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("k3-support-other-org-{suffix}"))
    .bind(&other_tenant_id)
    .execute(pool)
    .await
    .expect("create second Organization fixture");

    (other_tenant_id, other_organization_id)
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn customer_support_grants_and_audits_keep_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let support_user = create_user(
        &pool,
        &format!("k3-support-user-{suffix}"),
        &format!("k3-support-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create support user");
    set_user_class(
        &pool,
        &support_user.id,
        USER_CLASS_INTERNAL_EMPLOYEE,
        Some("k3-support-test"),
    )
    .await
    .expect("classify support user")
    .expect("support user must exist");
    let support_principal = get_principal_by_ref(&pool, "user", &support_user.id)
        .await
        .expect("read support Principal")
        .expect("support Principal must exist");
    let support_role = keylo::db::get_role_by_name(&pool, "customer_support")
        .await
        .expect("read customer_support role")
        .expect("customer_support role must exist");
    keylo::db::assign_role_to_user(&pool, &support_user.id, &support_role.id)
        .await
        .expect("assign customer_support role");
    upsert_organization_membership(
        &pool,
        "org-internal",
        &support_principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("support user membership should set the default Tenant context");

    let organization = keylo::db::create_organization(
        &pool,
        &format!("k3-support-org-{suffix}"),
        "K3 Support Target Organization",
        "customer",
    )
    .await
    .expect("create support target Organization");
    let (other_tenant_id, other_organization_id) = create_other_organization(&pool, &suffix).await;

    let operations = vec!["organization.read".to_string(), "resource.read".to_string()];
    let (author_user, author_principal) =
        customer_support_actors::create_grant_author(&pool, &suffix).await;
    customer_support_actors::assert_self_grant_denied(
        &pool,
        &support_principal.id,
        &organization.id,
        &operations,
    )
    .await;
    let grant = create_customer_support_access_grant(
        &pool,
        CreateCustomerSupportAccessGrantParams {
            support_principal_id: &support_principal.id,
            organization_id: &organization.id,
            reason: "K3 scoped support verification",
            granted_by_principal_id: &author_principal,
            expires_at: (Utc::now() + Duration::hours(1)).naive_utc(),
            operations: &operations,
        },
    )
    .await
    .expect("create customer-support grant");
    assert_eq!(grant.operations, operations);

    verify_tenant_records(
        &pool,
        &grant.grant.id,
        &support_principal.id,
        &organization.id,
        &other_organization_id,
        &other_tenant_id,
    )
    .await;
    verify_revocation_and_scope(&pool, &grant.grant.id, &author_principal, &support_user.id).await;
    cleanup_tenant_fixture(
        &pool,
        &grant.grant.id,
        (
            &support_user.id,
            &support_principal.id,
            &author_user,
            &author_principal,
        ),
        (&organization.id, &other_organization_id, &other_tenant_id),
    )
    .await;
    pool.close().await;
}
