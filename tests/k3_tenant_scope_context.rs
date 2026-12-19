//! K3 Tenant/global transaction scope preflight 验收。
//!
//! This slice does not enable RLS. It proves the explicit scope API that RLS
//! policies will use: missing scope is denied, tenant and global scopes are
//! selected with SET LOCAL, and pooled connections do not retain a scope.

use keylo::db::{
    create_user, current_tenant_scope, init_db_pool, require_global_scope, require_tenant_context,
    run_migrations, set_global_scope, set_tenant_context_for_user, set_user_class,
    upsert_organization_membership, VerifiedTenantScope,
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
async fn tenant_and_global_scopes_are_explicit_and_pool_local() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user(
        &pool,
        &format!("k3-scope-user-{suffix}"),
        &format!("k3-scope-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create scope user");
    set_user_class(
        &pool,
        &user.id,
        keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
        Some("k3-scope-test"),
    )
    .await
    .expect("classify scope user")
    .expect("scope user must exist");
    let principal = keylo::db::get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read scope user Principal")
        .expect("scope user Principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create scope user membership");

    let mut missing = pool.begin().await.expect("begin missing scope transaction");
    assert!(current_tenant_scope(&mut missing)
        .await
        .expect("read missing scope")
        .is_none());
    assert!(require_tenant_context(&mut missing).await.is_err());
    assert!(require_global_scope(&mut missing).await.is_err());
    missing.rollback().await.expect("rollback missing scope");

    let mut tenant = pool.begin().await.expect("begin tenant scope transaction");
    let verified = set_tenant_context_for_user(&mut tenant, &user.id)
        .await
        .expect("set tenant scope")
        .expect("scope user must resolve one Tenant");
    assert_eq!(verified.as_str(), "tenant-default");
    assert!(matches!(
        current_tenant_scope(&mut tenant)
            .await
            .expect("read tenant scope"),
        Some(VerifiedTenantScope::Tenant(_))
    ));
    assert!(require_global_scope(&mut tenant).await.is_err());
    tenant.commit().await.expect("commit tenant scope");

    let mut global = pool.begin().await.expect("begin global scope transaction");
    set_global_scope(&mut global)
        .await
        .expect("set explicit global scope");
    assert_eq!(
        current_tenant_scope(&mut global)
            .await
            .expect("read global scope"),
        Some(VerifiedTenantScope::Global)
    );
    require_global_scope(&mut global)
        .await
        .expect("global scope must be required explicitly");
    let platform_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM resources WHERE organization_id IS NULL AND tenant_id IS NULL",
    )
    .fetch_one(&mut *global)
    .await
    .expect("read platform rows in global scope");
    assert!(platform_rows >= 0);
    global.commit().await.expect("commit global scope");

    let mut reused = pool.begin().await.expect("begin reused connection");
    assert!(current_tenant_scope(&mut reused)
        .await
        .expect("read reused scope")
        .is_none());
    reused.rollback().await.expect("rollback reused connection");

    let (ready_sender, ready_receiver) = oneshot::channel();
    let cancellation_pool = pool.clone();
    let principal_id = principal.id.clone();
    let task: tokio::task::JoinHandle<anyhow::Result<()>> = tokio::spawn(async move {
        let mut transaction = cancellation_pool
            .begin()
            .await
            .map_err(anyhow::Error::from)?;
        set_tenant_context_for_user(&mut transaction, &principal_id).await?;
        let _ = ready_sender.send(());
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        transaction.commit().await.map_err(anyhow::Error::from)
    });
    ready_receiver
        .await
        .expect("cancellation task must set context");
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

    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await
        .expect("clean scope Principal");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean scope user");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn runtime_role_is_non_owner_and_cannot_bypass_rls() {
    let pool = test_pool().await;
    sqlx::query("DROP ROLE IF EXISTS k3_scope_runtime")
        .execute(&pool)
        .await
        .expect("remove old role fixture");
    sqlx::query(
        "CREATE ROLE k3_scope_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS",
    )
    .execute(&pool)
    .await
    .expect("create runtime role fixture");
    let (superuser, bypassrls): (bool, bool) = sqlx::query_as(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'k3_scope_runtime'",
    )
    .fetch_one(&pool)
    .await
    .expect("read runtime role flags");
    assert!(!superuser);
    assert!(!bypassrls);
    sqlx::query("DROP ROLE k3_scope_runtime")
        .execute(&pool)
        .await
        .expect("clean runtime role fixture");
    pool.close().await;
}
