//! K1.5 login failure/lock Redis 到 PostgreSQL 回滚 journal 验收。
//!
//! 测试使用真实 Redis 8 和 PostgreSQL 17。两个 Redis key 合并为一个目标行，
//! 只有本批次新增且快照仍匹配的行可以回滚；Redis key、值和 TTL 不由迁移入口修改。

use chrono::Utc;
use keylo::db::{init_db_pool, run_migrations};
use keylo::redis_lock_migration_journal::{
    apply_lock_state_migration_with_journal, rollback_lock_state_migration,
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

async fn seed_lock_state(
    connection: &mut redis::aio::MultiplexedConnection,
    prefix: &str,
    principal: &str,
    failed_count: i64,
    locked_until: i64,
) -> (String, String) {
    let failure_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");
    redis::cmd("SET")
        .arg(&failure_key)
        .arg(failed_count)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut *connection)
        .await
        .expect("seed Redis failure state");
    redis::cmd("SET")
        .arg(&lock_key)
        .arg(locked_until)
        .arg("PX")
        .arg(300_000)
        .query_async::<()>(&mut *connection)
        .await
        .expect("seed Redis lock state");
    (failure_key, lock_key)
}

async fn count_rows(pool: &PgPool, prefix: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM public.security_login_states WHERE key_namespace = $1")
        .bind(prefix)
        .fetch_one(pool)
        .await
        .expect("count PostgreSQL lock rows")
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
            "DELETE FROM public.security_lock_state_migration_batches WHERE batch_id = $1",
        )
        .bind(batch)
        .execute(pool)
        .await;
    }
    for prefix in prefixes {
        let _ = sqlx::query("DELETE FROM public.security_login_states WHERE key_namespace = $1")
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

    fn track_keys(&mut self, keys: &(String, String)) {
        self.keys.push(keys.0.clone());
        self.keys.push(keys.1.clone());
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
async fn lock_migration_journal_rolls_back_pair_and_rejects_external_change() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    let mut guard = FixtureGuard::new(&pool, &redis_url);

    let prefix = format!("keylo-lock-journal-{}", Uuid::new_v4().simple());
    let principal = format!("principal-{}", Uuid::new_v4().simple());
    guard.track_prefix(prefix.clone());
    let keys = seed_lock_state(
        &mut connection,
        &prefix,
        &principal,
        2,
        Utc::now().timestamp() + 300,
    )
    .await;
    guard.track_keys(&keys);
    let before_failure: Option<String> = connection.get(&keys.0).await.expect("read failure key");
    let before_lock: Option<String> = connection.get(&keys.1).await.expect("read lock key");
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read lock migration plan");
    assert_eq!(expected.ready, 2);

    let receipt = apply_lock_state_migration_with_journal(&redis_url, &pool, &prefix, &expected)
        .await
        .expect("apply journaled lock migration");
    guard.track_batch(receipt.batch_id.clone());
    assert_eq!(receipt.summary.already_present, 2);
    let item_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_lock_state_migration_items WHERE batch_id = $1",
    )
    .bind(&receipt.batch_id)
    .fetch_one(&pool)
    .await
    .expect("count lock journal items");
    assert_eq!(item_count, 1);
    assert_eq!(count_rows(&pool, &prefix).await, 1);

    assert_eq!(
        rollback_lock_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix)
            .await
            .expect("rollback unchanged lock row"),
        1
    );
    assert_eq!(count_rows(&pool, &prefix).await, 0);
    assert_eq!(
        connection.get::<_, Option<String>>(&keys.0).await.unwrap(),
        before_failure
    );
    assert_eq!(
        connection.get::<_, Option<String>>(&keys.1).await.unwrap(),
        before_lock
    );
    assert!(
        rollback_lock_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix)
            .await
            .is_err()
    );

    let conflict_prefix = format!("keylo-lock-journal-conflict-{}", Uuid::new_v4().simple());
    let conflict_principal = format!("principal-{}", Uuid::new_v4().simple());
    guard.track_prefix(conflict_prefix.clone());
    let conflict_keys = seed_lock_state(
        &mut connection,
        &conflict_prefix,
        &conflict_principal,
        3,
        Utc::now().timestamp() + 300,
    )
    .await;
    guard.track_keys(&conflict_keys);
    let conflict_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict lock plan");
    let conflict_receipt = apply_lock_state_migration_with_journal(
        &redis_url,
        &pool,
        &conflict_prefix,
        &conflict_plan,
    )
    .await
    .expect("apply conflict lock fixture");
    guard.track_batch(conflict_receipt.batch_id.clone());
    sqlx::query(
        "UPDATE public.security_login_states
         SET failed_count = failed_count + 1
         WHERE key_namespace = $1",
    )
    .bind(&conflict_prefix)
    .execute(&pool)
    .await
    .expect("mutate PostgreSQL lock row");
    assert!(rollback_lock_state_migration(
        &redis_url,
        &pool,
        &conflict_receipt.batch_id,
        &conflict_prefix,
    )
    .await
    .is_err());
    assert_eq!(count_rows(&pool, &conflict_prefix).await, 1);

    guard.cleanup().await;
    pool.close().await;
}
