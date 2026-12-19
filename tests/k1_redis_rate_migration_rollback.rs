//! K1.5 rate Redis 到 PostgreSQL 回滚 journal 验收。
//!
//! 测试使用真实 Redis 8 和 PostgreSQL 17，确认 rollback 只删除本批次新增且
//! 快照仍匹配的 rate 行。Redis key、值和 TTL 不由迁移入口修改。

use chrono::Utc;
use keylo::db::{init_db_pool, run_migrations};
use keylo::redis_rate_migration_journal::{
    apply_rate_state_migration_with_journal, rollback_rate_state_migration,
};
use keylo::redis_state_migration::build_redis_state_migration_plan_with_target;
use redis::AsyncCommands;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    pool
}

async fn seed_rate(
    connection: &mut redis::aio::MultiplexedConnection,
    prefix: &str,
    count: i64,
) -> String {
    let bucket = Utc::now().timestamp() / 60;
    let key = format!("{prefix}:auth:rate:source:rate-journal:{bucket}");
    redis::cmd("SET")
        .arg(&key)
        .arg(count)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut *connection)
        .await
        .expect("seed Redis rate state");
    key
}

async fn count_rate_rows(pool: &PgPool, prefix: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM public.security_rate_buckets WHERE key_namespace = $1")
        .bind(prefix)
        .fetch_one(pool)
        .await
        .expect("count PostgreSQL rate rows")
}

async fn cleanup_fixture(
    pool: &PgPool,
    redis_url: &str,
    prefixes: &[String],
    keys: &[String],
    batches: &[String],
) {
    if let Ok(client) = redis::Client::open(redis_url) {
        if let Ok(mut connection) = client.get_multiplexed_async_connection().await {
            for key in keys {
                let _: Result<i64, _> = redis::cmd("DEL")
                    .arg(key)
                    .query_async(&mut connection)
                    .await;
            }
        }
    }
    for batch in batches {
        let _ = sqlx::query(
            "DELETE FROM public.security_rate_state_migration_batches WHERE batch_id = $1",
        )
        .bind(batch)
        .execute(pool)
        .await;
    }
    for prefix in prefixes {
        let _ = sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_namespace = $1")
            .bind(prefix)
            .execute(pool)
            .await;
    }
}

struct FixtureGuard {
    pool: PgPool,
    redis_url: String,
    prefixes: Vec<String>,
    keys: Vec<String>,
    batches: Vec<String>,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, redis_url: &str) -> Self {
        Self {
            pool: pool.clone(),
            redis_url: redis_url.to_owned(),
            prefixes: Vec::new(),
            keys: Vec::new(),
            batches: Vec::new(),
            cleaned: false,
        }
    }

    fn track_prefix(&mut self, prefix: String) {
        self.prefixes.push(prefix);
    }

    fn track_key(&mut self, key: String) {
        self.keys.push(key);
    }

    fn track_batch(&mut self, batch: String) {
        self.batches.push(batch);
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(
            &self.pool,
            &self.redis_url,
            &self.prefixes,
            &self.keys,
            &self.batches,
        )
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
        let redis_url = self.redis_url.clone();
        let prefixes = self.prefixes.clone();
        let keys = self.keys.clone();
        let batches = self.batches.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(&pool, &redis_url, &prefixes, &keys, &batches).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn rate_migration_journal_rolls_back_only_unchanged_inserted_rows() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    let mut guard = FixtureGuard::new(&pool, &redis_url);

    let prefix = format!("keylo-rate-journal-{}", Uuid::new_v4().simple());
    guard.track_prefix(prefix.clone());
    let key = seed_rate(&mut connection, &prefix, 3).await;
    guard.track_key(key.clone());
    let before: Option<String> = connection.get(&key).await.expect("read Redis rate state");
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read rate migration plan");
    assert_eq!(expected.ready, 1);

    let receipt =
        apply_rate_state_migration_with_journal(&redis_url, &pool, &prefix, 60, &expected)
            .await
            .expect("apply journaled rate migration");
    guard.track_batch(receipt.batch_id.clone());
    assert_eq!(receipt.summary.already_present, 1);
    let items: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_state_migration_items WHERE batch_id = $1",
    )
    .bind(&receipt.batch_id)
    .fetch_one(&pool)
    .await
    .expect("count rate journal items");
    assert_eq!(items, 1);

    assert_eq!(
        rollback_rate_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix, 60)
            .await
            .expect("rollback unchanged rate row"),
        1
    );
    assert_eq!(count_rate_rows(&pool, &prefix).await, 0);
    assert_eq!(
        connection.get::<_, Option<String>>(&key).await.unwrap(),
        before
    );
    assert!(
        rollback_rate_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix, 60)
            .await
            .is_err()
    );

    let repeated_prefix = format!("keylo-rate-journal-repeat-{}", Uuid::new_v4().simple());
    guard.track_prefix(repeated_prefix.clone());
    let repeated_key = seed_rate(&mut connection, &repeated_prefix, 4).await;
    guard.track_key(repeated_key);
    let repeated_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &repeated_prefix, 60)
            .await
            .expect("read repeated rate plan");
    let first = apply_rate_state_migration_with_journal(
        &redis_url,
        &pool,
        &repeated_prefix,
        60,
        &repeated_plan,
    )
    .await
    .expect("apply first repeated rate migration");
    guard.track_batch(first.batch_id.clone());
    let second_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &repeated_prefix, 60)
            .await
            .expect("read matching repeated rate plan");
    let second = apply_rate_state_migration_with_journal(
        &redis_url,
        &pool,
        &repeated_prefix,
        60,
        &second_plan,
    )
    .await
    .expect("apply repeated rate migration");
    guard.track_batch(second.batch_id.clone());
    assert_eq!(
        rollback_rate_state_migration(&redis_url, &pool, &second.batch_id, &repeated_prefix, 60)
            .await
            .expect("rollback empty repeated batch"),
        0
    );
    assert_eq!(count_rate_rows(&pool, &repeated_prefix).await, 1);
    assert_eq!(
        rollback_rate_state_migration(&redis_url, &pool, &first.batch_id, &repeated_prefix, 60)
            .await
            .expect("rollback first repeated batch"),
        1
    );
    assert_eq!(count_rate_rows(&pool, &repeated_prefix).await, 0);

    let conflict_prefix = format!("keylo-rate-journal-conflict-{}", Uuid::new_v4().simple());
    guard.track_prefix(conflict_prefix.clone());
    let conflict_key = seed_rate(&mut connection, &conflict_prefix, 5).await;
    guard.track_key(conflict_key.clone());
    let conflict_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict rate plan");
    let conflict_receipt = apply_rate_state_migration_with_journal(
        &redis_url,
        &pool,
        &conflict_prefix,
        60,
        &conflict_plan,
    )
    .await
    .expect("apply conflict rate fixture");
    guard.track_batch(conflict_receipt.batch_id.clone());
    sqlx::query(
        "UPDATE public.security_rate_buckets
         SET \"count\" = \"count\" + 1
         WHERE key_namespace = $1",
    )
    .bind(&conflict_prefix)
    .execute(&pool)
    .await
    .expect("mutate PostgreSQL rate row");
    assert!(rollback_rate_state_migration(
        &redis_url,
        &pool,
        &conflict_receipt.batch_id,
        &conflict_prefix,
        60,
    )
    .await
    .is_err());
    assert_eq!(count_rate_rows(&pool, &conflict_prefix).await, 1);

    let redis_conflict_prefix = format!("keylo-rate-journal-redis-{}", Uuid::new_v4().simple());
    guard.track_prefix(redis_conflict_prefix.clone());
    let redis_conflict_key = seed_rate(&mut connection, &redis_conflict_prefix, 6).await;
    guard.track_key(redis_conflict_key.clone());
    let redis_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &redis_conflict_prefix, 60)
            .await
            .expect("read Redis conflict rate plan");
    let redis_receipt = apply_rate_state_migration_with_journal(
        &redis_url,
        &pool,
        &redis_conflict_prefix,
        60,
        &redis_plan,
    )
    .await
    .expect("apply Redis conflict rate fixture");
    guard.track_batch(redis_receipt.batch_id.clone());
    redis::cmd("SET")
        .arg(&redis_conflict_key)
        .arg(7)
        .arg("PX")
        .arg(120_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("mutate Redis rate value");
    assert!(rollback_rate_state_migration(
        &redis_url,
        &pool,
        &redis_receipt.batch_id,
        &redis_conflict_prefix,
        60,
    )
    .await
    .is_err());
    assert_eq!(count_rate_rows(&pool, &redis_conflict_prefix).await, 1);

    guard.cleanup().await;
    pool.close().await;
}
