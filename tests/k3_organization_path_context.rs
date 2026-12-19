//! K3 组织管理路径的 Tenant context 验收。
//!
//! 该测试只覆盖 Organization 管理、成员绑定和组织角色绑定路径。
//! 平台管理函数显式使用 global scope，委托管理函数必须从活动成员关系
//! 派生 Tenant scope。测试不启用 RLS，也不覆盖 K4。

use keylo::db::{
    assign_organization_role_as_manager, create_organization, create_organization_role,
    create_user, current_tenant_scope, get_organization_role_bindings_as_manager,
    get_principal_by_ref, init_db_pool, list_organization_memberships_page_as_manager,
    list_organizations_page, revoke_organization_role_as_manager, run_migrations,
    set_tenant_context_for_organization, set_user_class, upsert_organization_membership,
    upsert_organization_membership_as_manager, VerifiedTenantScope,
};
use sqlx::PgPool;
use tokio::sync::oneshot;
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
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn organization_management_paths_derive_and_clear_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let other_tenant_id = format!("k3-org-path-tenant-{suffix}");
    let other_organization_id = format!("k3-org-path-other-{suffix}");

    let organization = create_organization(
        &pool,
        &format!("k3-org-path-{suffix}"),
        "K3 organization path fixture",
        "customer",
    )
    .await
    .expect("platform organization creation must succeed");
    let (organizations, _) = list_organizations_page(&pool, Some("active"), 200, 0)
        .await
        .expect("platform organization listing must succeed");
    assert!(organizations.iter().any(|item| item.id == organization.id));

    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 other Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("k3-org-path-{suffix}"))
    .execute(&pool)
    .await
    .expect("create isolated second Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 other organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("k3-org-path-other-{suffix}"))
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .expect("create organization in the second Tenant");

    let manager = create_user(
        &pool,
        &format!("k3-org-manager-{suffix}"),
        &format!("k3-org-manager-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create manager user");
    set_user_class(
        &pool,
        &manager.id,
        keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
        Some("k3-org-path-test"),
    )
    .await
    .expect("classify manager user")
    .expect("manager user must exist");
    let manager_principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await
        .expect("read manager Principal")
        .expect("manager Principal must exist");

    let target = create_user(
        &pool,
        &format!("k3-org-target-{suffix}"),
        &format!("k3-org-target-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create target user");
    let target_principal = get_principal_by_ref(&pool, "user", &target.id)
        .await
        .expect("read target Principal")
        .expect("target Principal must exist");

    upsert_organization_membership(
        &pool,
        &organization.id,
        &manager_principal.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("create manager membership");
    let target_membership = upsert_organization_membership_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &target_principal.id,
        "active",
        Some("member"),
    )
    .await
    .expect("manager must create target membership");
    assert_eq!(target_membership.status, "active");

    let (memberships, has_more) = list_organization_memberships_page_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        None,
        10,
        0,
    )
    .await
    .expect("manager membership listing must succeed");
    assert!(!has_more);
    assert_eq!(memberships.len(), 2);

    // The manager has no membership in the other Tenant. The request cannot
    // select that Tenant by organization ID or establish a cross-Tenant write.
    assert!(list_organization_memberships_page_as_manager(
        &pool,
        &other_organization_id,
        &manager_principal.id,
        None,
        10,
        0,
    )
    .await
    .is_err());

    let role = create_organization_role(
        &pool,
        &format!("k3-org-role-{suffix}"),
        Some("K3 organization path role"),
        "user",
    )
    .await
    .expect("create organization role");
    let binding = assign_organization_role_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &target_principal.id,
        &role.id,
    )
    .await
    .expect("manager role binding must succeed");
    assert_eq!(binding.organization_id, organization.id);
    let bindings = get_organization_role_bindings_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &target_principal.id,
    )
    .await
    .expect("manager role listing must succeed");
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].role_id, role.id);
    assert!(assign_organization_role_as_manager(
        &pool,
        &other_organization_id,
        &manager_principal.id,
        &target_principal.id,
        &role.id,
    )
    .await
    .is_err());
    assert!(revoke_organization_role_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &target_principal.id,
        &role.id,
    )
    .await
    .expect("manager role revocation must succeed"));

    // SET LOCAL must be cleared on rollback and on cancellation before the
    // pooled connection is reused by another organization request.
    let mut rollback = pool.begin().await.expect("begin rollback transaction");
    let verified =
        set_tenant_context_for_organization(&mut rollback, &manager_principal.id, &organization.id)
            .await
            .expect("derive Tenant context from active membership");
    assert_eq!(verified.as_str(), "tenant-default");
    assert!(matches!(
        current_tenant_scope(&mut rollback)
            .await
            .expect("read Tenant scope"),
        Some(VerifiedTenantScope::Tenant(_))
    ));
    rollback.rollback().await.expect("rollback Tenant context");

    let mut reused = pool.begin().await.expect("begin reused connection");
    assert!(current_tenant_scope(&mut reused)
        .await
        .expect("read reused connection scope")
        .is_none());
    reused.rollback().await.expect("rollback reused connection");

    let (ready_sender, ready_receiver) = oneshot::channel();
    let cancellation_pool = pool.clone();
    let manager_principal_id = manager_principal.id.clone();
    let organization_id = organization.id.clone();
    let task = tokio::spawn(async move {
        let mut transaction = cancellation_pool.begin().await?;
        set_tenant_context_for_organization(
            &mut transaction,
            &manager_principal_id,
            &organization_id,
        )
        .await?;
        let _ = ready_sender.send(());
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        transaction.commit().await?;
        Ok::<(), anyhow::Error>(())
    });
    ready_receiver
        .await
        .expect("cancellation task must set Tenant context");
    task.abort();
    let _ = task.await;
    let mut after_cancel = tokio::time::timeout(std::time::Duration::from_secs(2), pool.begin())
        .await
        .expect("connection must return after cancellation")
        .expect("begin after cancellation");
    assert!(current_tenant_scope(&mut after_cancel)
        .await
        .expect("read post-cancel scope")
        .is_none());
    after_cancel.rollback().await.expect("rollback post-cancel");

    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&manager.id)
        .bind(&target.id)
        .execute(&pool)
        .await
        .expect("clean organization path users");
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(&role.id)
        .execute(&pool)
        .await
        .expect("clean organization path role");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization.id)
        .bind(&other_organization_id)
        .execute(&pool)
        .await
        .expect("clean organization path organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean organization path Tenant");
    pool.close().await;
}
