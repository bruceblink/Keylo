//! K1.5 Redis→PostgreSQL 切换前摘要检查验收。
//!
//! 该文件只调用显式迁移计划、只读检查和已有 rate apply 入口，不启用 AppState
//! 切换，也不删除 Redis 状态。忽略测试使用真实 Redis 8 与 PostgreSQL 17。

use keylo::db::{init_db_pool, run_migrations};
use keylo::redis_cutover_guard::{ensure_cutover_ready, CutoverGuardError};
use keylo::redis_state_migration::{
    apply_rate_state_migration, build_redis_state_migration_plan_with_target,
};
use redis::AsyncCommands;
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

async fn cleanup_rate_state(pool: &PgPool, redis_url: &str, prefix: &str, key: &str) {
    let client = redis::Client::open(redis_url).expect("open Redis acceptance fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis acceptance fixture");
    let _: usize = redis::cmd("DEL")
        .arg(key)
        .query_async(&mut connection)
        .await
        .expect("remove Redis cutover fixture");
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_namespace = $1")
        .bind(prefix)
        .execute(pool)
        .await
        .expect("remove PostgreSQL cutover fixture");
}

/// 记录本次切换前检查的临时状态，并在测试异常退出时安排清理。
struct CutoverFixture {
    pool: PgPool,
    redis_url: String,
    prefix: String,
    key: String,
    cleaned: bool,
}

impl CutoverFixture {
    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_rate_state(&self.pool, &self.redis_url, &self.prefix, &self.key).await;
        self.pool.close().await;
        self.cleaned = true;
    }
}

impl Drop for CutoverFixture {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let redis_url = self.redis_url.clone();
        let prefix = self.prefix.clone();
        let key = self.key.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_rate_state(&pool, &redis_url, &prefix, &key).await;
                pool.close().await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures; run in the K1.5 Rust acceptance step"]
async fn cutover_guard_rejects_missing_target_then_accepts_matching_target() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let prefix = format!("keylo-cutover-{}", Uuid::new_v4().simple());
    let bucket = chrono::Utc::now().timestamp() / 60;
    let key = format!("{prefix}:auth:rate:source:cutover:{bucket}");
    let mut fixture = CutoverFixture {
        pool,
        redis_url: redis_url.clone(),
        prefix,
        key,
        cleaned: false,
    };
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis acceptance fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis acceptance fixture");
    redis::cmd("SET")
        .arg(&fixture.key)
        .arg("3")
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed valid Redis rate state");
    let before: Option<String> = connection
        .get(&fixture.key)
        .await
        .expect("read Redis state before cutover check");

    let pending = build_redis_state_migration_plan_with_target(
        &fixture.redis_url,
        &fixture.pool,
        &fixture.prefix,
        60,
    )
    .await
    .expect("scan missing PostgreSQL target");
    assert_eq!(pending.ready, 1);
    assert_eq!(
        ensure_cutover_ready(&pending),
        Err(CutoverGuardError::Pending { ready: 1 })
    );

    let matching = apply_rate_state_migration(
        &fixture.redis_url,
        &fixture.pool,
        &fixture.prefix,
        60,
        &pending,
    )
    .await
    .expect("apply explicit rate migration");
    assert_eq!(matching.already_present, 1);
    assert_eq!(ensure_cutover_ready(&matching), Ok(()));
    let after: Option<String> = connection
        .get(&fixture.key)
        .await
        .expect("read Redis state after cutover check");
    assert_eq!(before, after);

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures; run in the K1.5 Rust acceptance step"]
async fn cutover_guard_rejects_ttl_conflict_and_invalid_window() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let prefix = format!("keylo-cutover-invalid-{}", Uuid::new_v4().simple());
    let bucket = chrono::Utc::now().timestamp() / 60;
    let key = format!("{prefix}:auth:rate:source:cutover:{bucket}");
    let mut fixture = CutoverFixture {
        pool,
        redis_url: redis_url.clone(),
        prefix,
        key,
        cleaned: false,
    };
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis acceptance fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis acceptance fixture");
    redis::cmd("SET")
        .arg(&fixture.key)
        .arg("4")
        .arg("PX")
        .arg(120_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed inconsistent TTL Redis state");

    let ttl_conflict = build_redis_state_migration_plan_with_target(
        &fixture.redis_url,
        &fixture.pool,
        &fixture.prefix,
        60,
    )
    .await
    .expect("scan inconsistent TTL");
    assert_eq!(ttl_conflict.conflicts, 1);
    assert_eq!(
        ensure_cutover_ready(&ttl_conflict),
        Err(CutoverGuardError::Conflict { conflicts: 1 })
    );

    let invalid_window = build_redis_state_migration_plan_with_target(
        &fixture.redis_url,
        &fixture.pool,
        &fixture.prefix,
        0,
    )
    .await
    .expect("scan invalid rate window");
    assert_eq!(invalid_window.invalid, 1);
    assert_eq!(
        ensure_cutover_ready(&invalid_window),
        Err(CutoverGuardError::Invalid { invalid: 1 })
    );

    fixture.cleanup().await;
}
