//! K3 PostgreSQL transaction-local Tenant context 验收。

use keylo::db::{
    create_user, current_tenant_context, get_principal_by_ref, require_tenant_context,
    run_migrations, set_tenant_context, upsert_organization_membership, verify_tenant_membership,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn tenant_context_requires_membership_and_clears_on_commit_rollback_and_cancel() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let disabled_tenant_id = format!("k3-disabled-context-{suffix}");
    let user = create_user(
        &pool,
        &format!("k3-context-user-{suffix}"),
        &format!("k3-context-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create context user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify context user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read context principal")
        .expect("context principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create active context membership");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'Disabled Context Tenant', 'disabled')",
    )
    .bind(&disabled_tenant_id)
    .bind(format!("disabled-context-{suffix}"))
    .execute(&pool)
    .await
    .expect("create disabled context Tenant");

    let mut missing = pool
        .begin()
        .await
        .expect("begin missing-context transaction");
    assert!(require_tenant_context(&mut missing).await.is_err());
    missing.rollback().await.expect("rollback missing context");

    let mut unknown = pool
        .begin()
        .await
        .expect("begin unknown-context transaction");
    let unknown_result = verify_tenant_membership(
        &mut unknown,
        &principal.id,
        &format!("missing-context-{suffix}"),
    )
    .await;
    assert!(unknown_result.is_err());
    unknown.rollback().await.expect("rollback unknown context");

    let mut disabled = pool
        .begin()
        .await
        .expect("begin disabled-context transaction");
    let disabled_result =
        verify_tenant_membership(&mut disabled, &principal.id, &disabled_tenant_id).await;
    assert!(disabled_result.is_err());
    disabled
        .rollback()
        .await
        .expect("rollback disabled context");

    let mut committed = pool
        .begin()
        .await
        .expect("begin committed context transaction");
    let verified = verify_tenant_membership(&mut committed, &principal.id, "tenant-default")
        .await
        .expect("active membership must verify");
    set_tenant_context(&mut committed, &verified)
        .await
        .expect("set transaction-local Tenant context");
    let current = current_tenant_context(&mut committed)
        .await
        .expect("read Tenant context")
        .expect("Tenant context must be present");
    assert_eq!(current.as_str(), "tenant-default");
    committed
        .commit()
        .await
        .expect("commit context transaction");

    let mut reused = pool.begin().await.expect("reuse pooled connection");
    assert!(require_tenant_context(&mut reused).await.is_err());
    reused.rollback().await.expect("rollback reused connection");

    let mut rolled_back = pool
        .begin()
        .await
        .expect("begin rollback context transaction");
    let verified = verify_tenant_membership(&mut rolled_back, &principal.id, "tenant-default")
        .await
        .expect("active membership must verify for rollback");
    set_tenant_context(&mut rolled_back, &verified)
        .await
        .expect("set rollback context");
    rolled_back
        .rollback()
        .await
        .expect("rollback Tenant context");
    let mut after_rollback = pool.begin().await.expect("begin after rollback");
    assert!(require_tenant_context(&mut after_rollback).await.is_err());
    after_rollback
        .rollback()
        .await
        .expect("rollback after rollback context");

    let (ready_sender, ready_receiver) = oneshot::channel();
    let cancellation_pool = pool.clone();
    let principal_id = principal.id.clone();
    let task: tokio::task::JoinHandle<anyhow::Result<()>> = tokio::spawn(async move {
        let mut transaction = cancellation_pool
            .begin()
            .await
            .map_err(anyhow::Error::from)?;
        let verified =
            verify_tenant_membership(&mut transaction, &principal_id, "tenant-default").await?;
        set_tenant_context(&mut transaction, &verified).await?;
        let _ = ready_sender.send(());
        tokio::time::sleep(Duration::from_secs(30)).await;
        transaction.commit().await.map_err(anyhow::Error::from)
    });
    ready_receiver
        .await
        .expect("cancellation task must set context");
    task.abort();
    let _ = task.await;
    let mut after_cancel = tokio::time::timeout(Duration::from_secs(2), pool.begin())
        .await
        .expect("connection must return after cancellation")
        .expect("begin after cancellation");
    assert!(require_tenant_context(&mut after_cancel).await.is_err());
    after_cancel
        .rollback()
        .await
        .expect("rollback after cancellation");

    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&disabled_tenant_id)
        .execute(&pool)
        .await
        .expect("clean disabled Tenant");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean context user");
    pool.close().await;
}
