//! K1.5 PostgreSQL security backend 双实例共享验收。
//!
//! 测试使用两个独立连接池和两个独立 AppState，共享同一 PostgreSQL 17。
//! 测试不连接 Redis，并验证连接池关闭后的另一实例恢复路径。

use keylo::db::{init_db_pool, run_migrations};
use keylo::state::AppState;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

fn postgres_security_config(database_url: &str, namespace: &str) -> keylo::config::Config {
    keylo::config::Config {
        environment: "development".to_owned(),
        database_url: database_url.to_owned(),
        redis_url: None,
        oauth_state_backend: "local".to_owned(),
        security_state_backend: "postgres".to_owned(),
        redis_key_prefix: namespace.to_owned(),
        max_failed_login_attempts: 2,
        login_lockout_seconds: 60,
        ..keylo::config::Config::default()
    }
}

async fn cleanup_security_state(pool: &PgPool, namespace: &str) {
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_namespace = $1")
        .bind(namespace)
        .execute(pool)
        .await
        .expect("clean PostgreSQL rate fixture");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_namespace = $1")
        .bind(namespace)
        .execute(pool)
        .await
        .expect("clean PostgreSQL lock fixture");
}

struct SecurityFixtureGuard {
    pool: PgPool,
    namespace: String,
    cleaned: bool,
}

impl SecurityFixtureGuard {
    fn new(pool: &PgPool, namespace: &str) -> Self {
        Self {
            pool: pool.clone(),
            namespace: namespace.to_owned(),
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_security_state(&self.pool, &self.namespace).await;
        self.cleaned = true;
    }
}

impl Drop for SecurityFixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let namespace = self.namespace.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = sqlx::query(
                    "DELETE FROM public.security_rate_buckets WHERE key_namespace = $1",
                )
                .bind(&namespace)
                .execute(&pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM public.security_login_states WHERE key_namespace = $1",
                )
                .bind(&namespace)
                .execute(&pool)
                .await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn postgres_security_backend_shares_state_between_instances_and_recovers_after_pool_close() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool_a = test_pool().await;
    let pool_b = test_pool().await;
    let namespace = format!("appstate-dual-{}", Uuid::new_v4().simple());
    let mut fixture = SecurityFixtureGuard::new(&pool_b, &namespace);

    let state_a = AppState::new(
        postgres_security_config(&database_url, &namespace),
        Some(Arc::new(pool_a.clone())),
    )
    .expect("initialize first PostgreSQL security AppState");
    let state_b = AppState::new(
        postgres_security_config(&database_url, &namespace),
        Some(Arc::new(pool_b.clone())),
    )
    .expect("initialize second PostgreSQL security AppState");

    let single_key = format!("source:single-{}", Uuid::new_v4().simple());
    // 两个实例同时竞争同一桶，只有一个请求可以获得额度。
    let (allowed_a, allowed_b) = tokio::join!(
        state_a.allow_auth_request(&single_key, 60, 1),
        state_b.allow_auth_request(&single_key, 60, 1),
    );
    assert_ne!(allowed_a, allowed_b);
    let single_count: i64 = sqlx::query_scalar(
        "SELECT \"count\" FROM public.security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key = $2",
    )
    .bind(&namespace)
    .bind(&single_key)
    .fetch_one(&pool_b)
    .await
    .expect("read shared rate bucket");
    assert_eq!(single_count, 2);

    let pair_a = format!("source:pair-a-{}", Uuid::new_v4().simple());
    let pair_b = format!("principal:pair-b-{}", Uuid::new_v4().simple());
    assert!(
        state_a
            .allow_auth_request_pair(&pair_a, 1, &pair_b, 1, 60)
            .await
    );
    assert!(
        !state_b
            .allow_auth_request_pair(&pair_a, 1, &pair_b, 1, 60)
            .await
    );

    let lock_key = format!("dual-lock-{}", Uuid::new_v4().simple());
    state_a
        .record_login_failure(&lock_key, 2, 60)
        .await
        .expect("record first shared failure");
    assert!(!state_b
        .is_login_locked(&lock_key)
        .await
        .expect("read unlocked shared state"));
    state_b
        .record_login_failure(&lock_key, 2, 60)
        .await
        .expect("record second shared failure");
    assert!(state_a
        .is_login_locked(&lock_key)
        .await
        .expect("read shared active lock"));
    assert!(state_b.clear_login_failures(&lock_key).await.is_err());

    // 关闭第一个池后，第二个独立实例仍应读取锁并处理新的限流键。
    pool_a.close().await;
    let recovery_key = format!("source:recovery-{}", Uuid::new_v4().simple());
    assert!(state_b
        .is_login_locked(&lock_key)
        .await
        .expect("second instance reads lock after first pool closes"));
    assert!(state_b.allow_auth_request(&recovery_key, 60, 1).await);

    drop(state_a);
    drop(state_b);
    fixture.cleanup().await;
    pool_b.close().await;
}
