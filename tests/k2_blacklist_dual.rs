//! K2 PostgreSQL 在线撤销双实例验收。
//!
//! 测试使用两个独立 PostgreSQL 连接池，不连接 Redis。黑名单写入后，另一实例
//! 必须立即读取到撤销状态；过期记录只由有界清理删除。

use chrono::Utc;
use keylo::db::{
    blacklist_token, cleanup_expired_blacklisted_tokens, init_db_pool, is_token_blacklisted,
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
    reason: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, reason: String) -> Self {
        Self {
            pool: pool.clone(),
            reason,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let _ = sqlx::query("DELETE FROM blacklisted_tokens WHERE reason = $1")
            .bind(&self.reason)
            .execute(&self.pool)
            .await;
        self.cleaned = true;
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let reason = self.reason.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = sqlx::query("DELETE FROM blacklisted_tokens WHERE reason = $1")
                    .bind(reason)
                    .execute(&pool)
                    .await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn blacklist_revocation_is_shared_between_instances_and_cleanup_is_bounded() {
    let pool_a = test_pool().await;
    let pool_b = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let reason = format!("k2-blacklist-fixture-{suffix}");
    let active_token = format!("k2-active-token-{suffix}");
    let expired_token = format!("k2-expired-token-{suffix}");
    let mut fixture = FixtureGuard::new(&pool_b, reason.clone());

    blacklist_token(
        &pool_a,
        &active_token,
        Some(&reason),
        Utc::now().timestamp() + 300,
    )
    .await
    .expect("write active blacklist entry");
    assert!(is_token_blacklisted(&pool_b, &active_token)
        .await
        .expect("read active blacklist entry from second pool"));

    blacklist_token(
        &pool_a,
        &expired_token,
        Some(&reason),
        Utc::now().timestamp() - 1,
    )
    .await
    .expect("write expired blacklist entry");
    assert!(!is_token_blacklisted(&pool_b, &expired_token)
        .await
        .expect("expired blacklist entry must not authorize a revocation decision"));

    let removed = cleanup_expired_blacklisted_tokens(&pool_b)
        .await
        .expect("clean expired blacklist entries");
    assert!(removed >= 1);
    assert!(is_token_blacklisted(&pool_b, &active_token)
        .await
        .expect("cleanup must retain active blacklist entry"));

    pool_a.close().await;
    assert!(is_token_blacklisted(&pool_b, &active_token)
        .await
        .expect("second pool reads revocation after first pool closes"));

    fixture.cleanup().await;
    pool_b.close().await;
}
