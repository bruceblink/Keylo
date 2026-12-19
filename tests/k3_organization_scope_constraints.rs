//! K3 组织边界约束验收。
//!
//! 该测试验证现有 Organization/Membership/organization role binding 的外键边界。
//! 它不声称已经实现 Tenant 表、RLS 或事务租户上下文。

use keylo::db::{
    create_organization, create_organization_role, create_user, get_principal_by_ref, init_db_pool,
    upsert_organization_membership,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    keylo::db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

struct FixtureGuard {
    pool: PgPool,
    user_id: String,
    organization_ids: Vec<String>,
    role_id: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, user_id: String, organization_ids: Vec<String>, role_id: String) -> Self {
        Self {
            pool: pool.clone(),
            user_id,
            organization_ids,
            role_id,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&self.user_id)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(&self.role_id)
            .execute(&self.pool)
            .await;
        for organization_id in &self.organization_ids {
            let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(organization_id)
                .execute(&self.pool)
                .await;
        }
        self.cleaned = true;
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let user_id = self.user_id.clone();
        let organization_ids = self.organization_ids.clone();
        let role_id = self.role_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(&user_id)
                    .execute(&pool)
                    .await;
                let _ = sqlx::query("DELETE FROM roles WHERE id = $1")
                    .bind(&role_id)
                    .execute(&pool)
                    .await;
                for organization_id in organization_ids {
                    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
                        .bind(organization_id)
                        .execute(&pool)
                        .await;
                }
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn organization_scope_rejects_orphans_and_cross_organization_role_bindings() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user(
        &pool,
        &format!("k3-scope-{suffix}"),
        &format!("k3-scope-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create synthetic K3 user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read synthetic user principal")
        .expect("synthetic user principal must exist");
    let organization_a = create_organization(
        &pool,
        &format!("k3-a-{suffix}"),
        "K3 organization A",
        "customer",
    )
    .await
    .expect("create first organization");
    let organization_b = create_organization(
        &pool,
        &format!("k3-b-{suffix}"),
        "K3 organization B",
        "customer",
    )
    .await
    .expect("create second organization");
    let role = create_organization_role(
        &pool,
        &format!("k3-role-{suffix}"),
        Some("K3 organization role fixture"),
        "user",
    )
    .await
    .expect("create organization role");
    let mut fixture = FixtureGuard::new(
        &pool,
        user.id.clone(),
        vec![organization_a.id.clone(), organization_b.id.clone()],
        role.id.clone(),
    );

    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal.id,
        "active",
        None,
        None,
    )
    .await
    .expect("create organization A membership");

    // 不存在的组织不能产生孤儿 membership。
    let orphan_membership = sqlx::query(
        "INSERT INTO organization_memberships (organization_id, principal_id, status)
         VALUES ($1, $2, 'active')",
    )
    .bind(format!("missing-{suffix}"))
    .bind(&principal.id)
    .execute(&pool)
    .await;
    assert!(orphan_membership.is_err());

    // 没有 Organization B membership 时，不能写入 B 的 organization role binding。
    let cross_organization_binding = sqlx::query(
        "INSERT INTO organization_role_bindings
            (organization_id, principal_id, role_id, scope)
         VALUES ($1, $2, $3, 'organization')",
    )
    .bind(&organization_b.id)
    .bind(&principal.id)
    .bind(&role.id)
    .execute(&pool)
    .await;
    assert!(cross_organization_binding.is_err());

    sqlx::query(
        "INSERT INTO organization_role_bindings
            (organization_id, principal_id, role_id, scope)
         VALUES ($1, $2, $3, 'organization')",
    )
    .bind(&organization_a.id)
    .bind(&principal.id)
    .bind(&role.id)
    .execute(&pool)
    .await
    .expect("organization role binding must follow membership scope");

    fixture.cleanup().await;
    pool.close().await;
}
