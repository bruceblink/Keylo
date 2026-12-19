//! K1.5 Redis 到 PostgreSQL 三类 journal 组合验收。
//!
//! 该测试只执行显式 OAuth、rate 和 lock apply/rollback。它不接入 AppState，
//! 不删除 Redis 状态，也不把同一进程中的迁移入口解释为生产切换或高可用证明。

use chrono::Utc;
use keylo::db::{init_db_pool, run_migrations};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use keylo::redis_cutover_guard::ensure_cutover_ready;
use keylo::redis_lock_migration_journal::{
    apply_lock_state_migration_with_journal, rollback_lock_state_migration,
};
use keylo::redis_rate_migration_journal::{
    apply_rate_state_migration_with_journal, rollback_rate_state_migration,
};
use keylo::redis_state_migration::{
    apply_oauth_state_migration_with_journal, build_redis_state_migration_plan_with_target,
    rollback_oauth_state_migration,
};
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

fn provider() -> OAuthProvider {
    OAuthProvider {
        id: "combined-journal-provider".to_owned(),
        name: "Combined journal provider".to_owned(),
        client_id: "combined-journal-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: Utc::now().naive_utc(),
        updated_at: Utc::now().naive_utc(),
    }
}

fn transaction(state: &str) -> OAuthAuthorizationTransaction {
    OAuthAuthorizationTransaction::new(
        state.to_owned(),
        Utc::now().timestamp() + 300,
        &provider(),
        OAuthTransactionPurpose::Login,
        "combined-journal-proof",
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RedisSnapshot {
    value: Option<String>,
    ttl_ms: i64,
}

async fn snapshot(connection: &mut redis::aio::MultiplexedConnection, key: &str) -> RedisSnapshot {
    let value = connection.get(key).await.expect("read Redis fixture value");
    let ttl_ms = redis::cmd("PTTL")
        .arg(key)
        .query_async(connection)
        .await
        .expect("read Redis fixture TTL");
    RedisSnapshot { value, ttl_ms }
}

async fn assert_snapshot_unchanged(
    connection: &mut redis::aio::MultiplexedConnection,
    key: &str,
    before: &RedisSnapshot,
) {
    let after = snapshot(connection, key).await;
    assert_eq!(
        after.value, before.value,
        "migration changed Redis value: {key}"
    );
    assert!(
        after.ttl_ms > 0 && after.ttl_ms <= before.ttl_ms,
        "migration changed Redis TTL unexpectedly: key={key}, before={}, after={}",
        before.ttl_ms,
        after.ttl_ms
    );
}

struct CleanupSpec<'a> {
    pool: &'a PgPool,
    redis_url: &'a str,
    prefix: &'a str,
    keys: &'a [String],
    state: &'a str,
    oauth_batch: Option<&'a str>,
    rate_batch: Option<&'a str>,
    lock_batch: Option<&'a str>,
}

async fn cleanup_fixture(spec: CleanupSpec<'_>) {
    let CleanupSpec {
        pool,
        redis_url,
        prefix,
        keys,
        state,
        oauth_batch,
        rate_batch,
        lock_batch,
    } = spec;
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
    if let Some(batch_id) = oauth_batch {
        let _ =
            sqlx::query("DELETE FROM public.security_state_migration_batches WHERE batch_id = $1")
                .bind(batch_id)
                .execute(pool)
                .await;
    }
    if let Some(batch_id) = rate_batch {
        let _ = sqlx::query(
            "DELETE FROM public.security_rate_state_migration_batches WHERE batch_id = $1",
        )
        .bind(batch_id)
        .execute(pool)
        .await;
    }
    if let Some(batch_id) = lock_batch {
        let _ = sqlx::query(
            "DELETE FROM public.security_lock_state_migration_batches WHERE batch_id = $1",
        )
        .bind(batch_id)
        .execute(pool)
        .await;
    }
    let _ = sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(state)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_namespace = $1")
        .bind(prefix)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM public.security_login_states WHERE key_namespace = $1")
        .bind(prefix)
        .execute(pool)
        .await;
}

/// 在断言失败时也清理 Redis key、PostgreSQL 行和 journal 批次。
struct FixtureGuard {
    pool: PgPool,
    redis_url: String,
    prefix: String,
    keys: Vec<String>,
    state: String,
    oauth_batch: Option<String>,
    rate_batch: Option<String>,
    lock_batch: Option<String>,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, redis_url: &str, prefix: String, state: String) -> Self {
        Self {
            pool: pool.clone(),
            redis_url: redis_url.to_owned(),
            prefix,
            keys: Vec::new(),
            state,
            oauth_batch: None,
            rate_batch: None,
            lock_batch: None,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(CleanupSpec {
            pool: &self.pool,
            redis_url: &self.redis_url,
            prefix: &self.prefix,
            keys: &self.keys,
            state: &self.state,
            oauth_batch: self.oauth_batch.as_deref(),
            rate_batch: self.rate_batch.as_deref(),
            lock_batch: self.lock_batch.as_deref(),
        })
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
        let prefix = self.prefix.clone();
        let keys = self.keys.clone();
        let state = self.state.clone();
        let oauth_batch = self.oauth_batch.clone();
        let rate_batch = self.rate_batch.clone();
        let lock_batch = self.lock_batch.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(CleanupSpec {
                    pool: &pool,
                    redis_url: &redis_url,
                    prefix: &prefix,
                    keys: &keys,
                    state: &state,
                    oauth_batch: oauth_batch.as_deref(),
                    rate_batch: rate_batch.as_deref(),
                    lock_batch: lock_batch.as_deref(),
                })
                .await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn combined_migration_journals_apply_and_rollback_without_mutating_redis() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");

    let prefix = format!("keylo-combined-journal-{}", Uuid::new_v4().simple());
    let state = Uuid::new_v4().to_string();
    let principal = format!("combined-principal-{}", Uuid::new_v4().simple());
    let bucket = Utc::now().timestamp() / 60;
    let rate_key = format!("{prefix}:auth:rate:source:combined:{bucket}");
    let failure_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");
    let oauth_key = format!("{prefix}:oauth:state:{state}");
    let oauth_value = serde_json::to_string(&transaction(&state)).expect("serialize OAuth state");
    let lock_deadline = Utc::now().timestamp() + 300;

    redis::cmd("SET")
        .arg(&rate_key)
        .arg(3)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed Redis rate state");
    redis::cmd("SET")
        .arg(&failure_key)
        .arg(2)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed Redis failure state");
    redis::cmd("SET")
        .arg(&lock_key)
        .arg(lock_deadline)
        .arg("PX")
        .arg(300_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed Redis lock state");
    redis::cmd("SET")
        .arg(&oauth_key)
        .arg(&oauth_value)
        .arg("PX")
        .arg(120_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed Redis OAuth state");

    let keys = [
        rate_key.clone(),
        failure_key.clone(),
        lock_key.clone(),
        oauth_key.clone(),
    ];
    let mut snapshot_values = Vec::with_capacity(keys.len());
    for key in &keys {
        snapshot_values.push((key.clone(), snapshot(&mut connection, key).await));
    }
    let mut guard = FixtureGuard::new(&pool, &redis_url, prefix.clone(), state.clone());
    guard.keys = keys.to_vec();

    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read combined migration plan");
    assert_eq!(expected.total, 4);
    assert_eq!(expected.ready, 4);
    assert_eq!(expected.by_family["auth:rate"].ready, 1);
    assert_eq!(expected.by_family["auth:fail"].ready, 1);
    assert_eq!(expected.by_family["auth:lock"].ready, 1);
    assert_eq!(expected.by_family["oauth:state"].ready, 1);

    let oauth_receipt =
        apply_oauth_state_migration_with_journal(&redis_url, &pool, &prefix, 60, &expected)
            .await
            .expect("apply OAuth journal");
    guard.oauth_batch = Some(oauth_receipt.batch_id.clone());
    let rate_receipt = apply_rate_state_migration_with_journal(
        &redis_url,
        &pool,
        &prefix,
        60,
        &oauth_receipt.summary,
    )
    .await
    .expect("apply rate journal");
    guard.rate_batch = Some(rate_receipt.batch_id.clone());
    let lock_receipt =
        apply_lock_state_migration_with_journal(&redis_url, &pool, &prefix, &rate_receipt.summary)
            .await
            .expect("apply lock journal");
    guard.lock_batch = Some(lock_receipt.batch_id.clone());

    assert_eq!(lock_receipt.summary.total, 4);
    assert_eq!(lock_receipt.summary.ready, 0);
    assert_eq!(lock_receipt.summary.already_present, 4);
    ensure_cutover_ready(&lock_receipt.summary).expect("all journal targets are matching");
    for (key, before) in &snapshot_values {
        assert_snapshot_unchanged(&mut connection, key, before).await;
    }

    assert_eq!(
        rollback_lock_state_migration(&redis_url, &pool, &lock_receipt.batch_id, &prefix)
            .await
            .expect("rollback lock journal"),
        1
    );
    assert_eq!(
        rollback_rate_state_migration(&redis_url, &pool, &rate_receipt.batch_id, &prefix, 60)
            .await
            .expect("rollback rate journal"),
        1
    );
    assert_eq!(
        rollback_oauth_state_migration(&redis_url, &pool, &oauth_receipt.batch_id, &prefix, 60)
            .await
            .expect("rollback OAuth journal"),
        1
    );
    let after_rollback =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
            .await
            .expect("read plan after rollback");
    assert_eq!(after_rollback.total, 4);
    assert_eq!(after_rollback.ready, 4);
    assert_eq!(after_rollback.already_present, 0);
    for (key, before) in &snapshot_values {
        assert_snapshot_unchanged(&mut connection, key, before).await;
    }

    let oauth_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("count OAuth rows after rollback");
    let rate_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_buckets WHERE key_namespace = $1",
    )
    .bind(&prefix)
    .fetch_one(&pool)
    .await
    .expect("count rate rows after rollback");
    let lock_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_login_states WHERE key_namespace = $1",
    )
    .bind(&prefix)
    .fetch_one(&pool)
    .await
    .expect("count lock rows after rollback");
    assert_eq!((oauth_rows, rate_rows, lock_rows), (0, 0, 0));

    guard.cleanup().await;
    pool.close().await;
}
