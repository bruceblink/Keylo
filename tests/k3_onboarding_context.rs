//! K3 pending invitation onboarding context 验收。
//!
//! pending membership 不是普通的 active Tenant membership。该测试确认只有
//! 已签名主体、指定组织和 pending 邀请行同时匹配时，才能建立受限上下文并完成升级。

use keylo::db::{
    create_organization, create_user, current_tenant_scope, get_principal_by_ref, init_db_pool,
    join_organization_membership, run_migrations, set_onboarding_tenant_context,
    upsert_organization_membership, VerifiedTenantScope,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for K3 onboarding acceptance");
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
async fn pending_invitation_uses_restricted_tenant_context_before_join() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-onboarding-{suffix}"),
        "K3 onboarding organization",
        "customer",
    )
    .await
    .expect("create onboarding organization");
    let user = create_user(
        &pool,
        &format!("k3-onboarding-user-{suffix}"),
        &format!("k3-onboarding-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create onboarding user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read onboarding principal")
        .expect("onboarding principal must exist");
    upsert_organization_membership(
        &pool,
        &organization.id,
        &principal.id,
        "pending",
        None,
        Some("member"),
    )
    .await
    .expect("create pending invitation");

    let mut transaction = pool.begin().await.expect("begin onboarding transaction");
    set_onboarding_tenant_context(&mut transaction, &principal.id, &organization.id)
        .await
        .expect("pending invitation must establish restricted Tenant context");
    assert!(matches!(
        current_tenant_scope(&mut transaction)
            .await
            .expect("read onboarding scope"),
        Some(VerifiedTenantScope::Tenant(_))
    ));
    transaction
        .rollback()
        .await
        .expect("rollback onboarding context");

    let joined = join_organization_membership(&pool, &organization.id, &principal.id)
        .await
        .expect("pending invitation must become active once");
    assert_eq!(joined.status, "active");

    let mut active_transaction = pool.begin().await.expect("begin active membership check");
    assert!(set_onboarding_tenant_context(
        &mut active_transaction,
        &principal.id,
        &organization.id,
    )
    .await
    .is_err());
    active_transaction
        .rollback()
        .await
        .expect("rollback active onboarding check");

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean onboarding user");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean onboarding organization");
    pool.close().await;
}
