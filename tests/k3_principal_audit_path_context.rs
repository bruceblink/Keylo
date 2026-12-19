//! K3 Principal and authorization-audit administration scope acceptance.
//!
//! The test keeps platform Global reads separate from Tenant reads. It does
//! not enable RLS; it verifies that the database transactions already reject
//! missing or cross-Tenant administration scopes.

use keylo::db::{
    create_authorization_audit_log_in_organization, create_organization, create_user,
    get_principal_by_ref, init_db_pool, list_authorization_audit_logs_in_verified_scope,
    list_principals_page_in_verified_scope, run_migrations, upsert_organization_membership,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set for K3");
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
async fn principal_and_audit_admin_paths_require_verified_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let tenant_b = format!("k3-principal-tenant-b-{suffix}");
    let organization_a = create_organization(
        &pool,
        &format!("k3-principal-org-a-{suffix}"),
        "K3 Principal Tenant A",
        "customer",
    )
    .await
    .expect("create Tenant A organization");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 Principal Tenant B', 'active')",
    )
    .bind(&tenant_b)
    .bind(format!("k3-principal-b-{suffix}"))
    .execute(&pool)
    .await
    .expect("create Tenant B");
    let organization_b: String = sqlx::query_scalar(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Principal Organization B', 'customer', 'active', $3)
         RETURNING id",
    )
    .bind(format!("k3-principal-org-b-{suffix}"))
    .bind(format!("k3-principal-org-b-{suffix}"))
    .bind(&tenant_b)
    .fetch_one(&pool)
    .await
    .expect("create Tenant B organization");

    let user_a = create_user(
        &pool,
        &format!("k3-principal-user-a-{suffix}"),
        &format!("k3-principal-user-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant A user");
    let user_b = create_user(
        &pool,
        &format!("k3-principal-user-b-{suffix}"),
        &format!("k3-principal-user-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant B user");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read Tenant A principal")
        .expect("Tenant A principal exists");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read Tenant B principal")
        .expect("Tenant B principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create Tenant A membership");
    upsert_organization_membership(
        &pool,
        &organization_b,
        &principal_b.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create Tenant B membership");

    let (tenant_a_principals, _) = list_principals_page_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        Some("user"),
        Some(true),
        50,
        0,
    )
    .await
    .expect("Tenant A Principal listing must succeed");
    assert!(tenant_a_principals
        .iter()
        .any(|principal| principal.id == principal_a.id));
    assert!(!tenant_a_principals
        .iter()
        .any(|principal| principal.id == principal_b.id));

    assert!(
        list_principals_page_in_verified_scope(
            &pool,
            Some(&principal_a.id),
            Some(&organization_b),
            Some("user"),
            Some(true),
            50,
            0,
        )
        .await
        .is_err(),
        "cross-Tenant Principal listing must fail"
    );

    create_authorization_audit_log_in_organization(
        &pool,
        Some(&organization_a.id),
        Some(&principal_a.id),
        "allow",
        Some("tenant.read"),
        None,
        Some("tenant-a"),
    )
    .await
    .expect("create Tenant A authorization audit");
    create_authorization_audit_log_in_organization(
        &pool,
        Some(&organization_b),
        Some(&principal_b.id),
        "allow",
        Some("tenant.read"),
        None,
        Some("tenant-b"),
    )
    .await
    .expect("create Tenant B authorization audit");

    let (tenant_a_audits, _) = list_authorization_audit_logs_in_verified_scope(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        None,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("Tenant A authorization audit listing must succeed");
    assert_eq!(tenant_a_audits.len(), 1);
    assert_eq!(tenant_a_audits[0].detail.as_deref(), Some("tenant-a"));

    assert!(
        list_authorization_audit_logs_in_verified_scope(
            &pool,
            Some(&principal_a.id),
            Some(&organization_b),
            None,
            None,
            None,
            None,
            50,
            0,
        )
        .await
        .is_err(),
        "cross-Tenant authorization audit listing must fail"
    );

    let (global_tenant_b_audits, _) = list_authorization_audit_logs_in_verified_scope(
        &pool,
        None,
        Some(&organization_b),
        None,
        None,
        None,
        None,
        50,
        0,
    )
    .await
    .expect("Global filtered authorization audit listing must succeed");
    assert_eq!(global_tenant_b_audits.len(), 1);
    assert_eq!(
        global_tenant_b_audits[0].detail.as_deref(),
        Some("tenant-b")
    );

    sqlx::query("DELETE FROM authorization_audit_logs WHERE detail IN ('tenant-a', 'tenant-b')")
        .execute(&pool)
        .await
        .expect("clean authorization audit fixtures");
    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&user_a.id)
        .bind(&user_b.id)
        .execute(&pool)
        .await
        .expect("clean Principal users");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b)
        .execute(&pool)
        .await
        .expect("clean Principal organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_b)
        .execute(&pool)
        .await
        .expect("clean Principal Tenant");
    pool.close().await;
}
