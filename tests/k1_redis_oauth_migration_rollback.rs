//! K1.5 OAuth Redis 到 PostgreSQL 回滚 journal 验收。
//!
//! 测试使用真实 Redis 8 和 PostgreSQL 17，确认回滚只删除本批次新增且未被修改的行。
//! Redis key 始终保留，预存 Matching 行和外部修改均不能被误删。

use chrono::{TimeZone, Utc};
use keylo::db::{init_db_pool, run_migrations};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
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
        id: "oauth-journal-provider".to_owned(),
        name: "OAuth journal provider".to_owned(),
        client_id: "oauth-journal-client".to_owned(),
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

fn transaction(state: &str, proof: &str) -> OAuthAuthorizationTransaction {
    OAuthAuthorizationTransaction::new(
        state.to_owned(),
        Utc::now().timestamp() + 300,
        &provider(),
        OAuthTransactionPurpose::Login,
        proof,
    )
}

async fn seed_redis_transaction(
    connection: &mut redis::aio::MultiplexedConnection,
    key_prefix: &str,
    transaction: &OAuthAuthorizationTransaction,
) -> String {
    let key = format!("{key_prefix}:oauth:state:{}", transaction.state());
    let value = serde_json::to_string(transaction).expect("serialize OAuth transaction");
    redis::cmd("SET")
        .arg(&key)
        .arg(value)
        .arg("PX")
        .arg(120_000)
        .query_async::<()>(&mut *connection)
        .await
        .expect("seed OAuth Redis state");
    key
}

async fn count_state(pool: &PgPool, state: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(state)
    .fetch_one(pool)
    .await
    .expect("count OAuth transaction rows")
}

async fn cleanup_fixture(
    pool: &PgPool,
    redis_url: &str,
    keys: &[String],
    states: &[String],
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
    for batch_id in batches {
        let _ =
            sqlx::query("DELETE FROM public.security_state_migration_batches WHERE batch_id = $1")
                .bind(batch_id)
                .execute(pool)
                .await;
    }
    for state in states {
        let _ = sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
            .bind(state)
            .execute(pool)
            .await;
    }
}

struct MigrationFixtureGuard {
    pool: PgPool,
    redis_url: String,
    keys: Vec<String>,
    states: Vec<String>,
    batches: Vec<String>,
    cleaned: bool,
}

impl MigrationFixtureGuard {
    fn new(pool: &PgPool, redis_url: &str) -> Self {
        Self {
            pool: pool.clone(),
            redis_url: redis_url.to_owned(),
            keys: Vec::new(),
            states: Vec::new(),
            batches: Vec::new(),
            cleaned: false,
        }
    }

    fn track_key(&mut self, key: String) {
        self.keys.push(key);
    }

    fn track_state(&mut self, state: String) {
        self.states.push(state);
    }

    fn track_batch(&mut self, batch_id: String) {
        self.batches.push(batch_id);
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(
            &self.pool,
            &self.redis_url,
            &self.keys,
            &self.states,
            &self.batches,
        )
        .await;
        self.cleaned = true;
    }
}

impl Drop for MigrationFixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let redis_url = self.redis_url.clone();
        let keys = self.keys.clone();
        let states = self.states.clone();
        let batches = self.batches.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(&pool, &redis_url, &keys, &states, &batches).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn oauth_migration_journal_rolls_back_only_unchanged_inserted_rows() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let pool = test_pool().await;
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    let mut guard = MigrationFixtureGuard::new(&pool, &redis_url);

    let prefix = format!("keylo-oauth-journal-{}", Uuid::new_v4().simple());
    let state = Uuid::new_v4().to_string();
    let original = transaction(&state, "journal-proof");
    let key = seed_redis_transaction(&mut connection, &prefix, &original).await;
    guard.track_key(key.clone());
    guard.track_state(state.clone());
    let before_value: Option<String> = connection.get(&key).await.expect("read Redis state");
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read migration plan");
    assert_eq!(expected.ready, 1);

    let receipt =
        apply_oauth_state_migration_with_journal(&redis_url, &pool, &prefix, 60, &expected)
            .await
            .expect("apply journaled OAuth migration");
    guard.track_batch(receipt.batch_id.clone());
    assert_eq!(receipt.summary.already_present, 1);
    let journal_item_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_state_migration_items WHERE batch_id = $1",
    )
    .bind(&receipt.batch_id)
    .fetch_one(&pool)
    .await
    .expect("count journal items");
    assert_eq!(journal_item_count, 1);
    let source_plan: serde_json::Value = sqlx::query_scalar(
        "SELECT source_plan FROM public.security_state_migration_batches WHERE batch_id = $1",
    )
    .bind(&receipt.batch_id)
    .fetch_one(&pool)
    .await
    .expect("read journal source plan");
    assert!(!source_plan.to_string().contains(&state));

    let deleted = rollback_oauth_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix, 60)
        .await
        .expect("rollback unchanged journaled row");
    assert_eq!(deleted, 1);
    assert_eq!(count_state(&pool, &state).await, 0);
    assert_eq!(
        connection.get::<_, Option<String>>(&key).await.unwrap(),
        before_value
    );
    assert!(
        rollback_oauth_state_migration(&redis_url, &pool, &receipt.batch_id, &prefix, 60,)
            .await
            .is_err()
    );
    let repeated_prefix = format!("keylo-oauth-journal-repeat-{}", Uuid::new_v4().simple());
    let repeated_state = Uuid::new_v4().to_string();
    let repeated_transaction = transaction(&repeated_state, "repeat-proof");
    let repeated_key =
        seed_redis_transaction(&mut connection, &repeated_prefix, &repeated_transaction).await;
    guard.track_key(repeated_key.clone());
    guard.track_state(repeated_state.clone());
    let repeated_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &repeated_prefix, 60)
            .await
            .expect("read repeated migration plan");
    let first = apply_oauth_state_migration_with_journal(
        &redis_url,
        &pool,
        &repeated_prefix,
        60,
        &repeated_plan,
    )
    .await
    .expect("apply first repeated migration");
    guard.track_batch(first.batch_id.clone());
    let second_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &repeated_prefix, 60)
            .await
            .expect("read matching migration plan");
    let second = apply_oauth_state_migration_with_journal(
        &redis_url,
        &pool,
        &repeated_prefix,
        60,
        &second_plan,
    )
    .await
    .expect("apply repeated journal migration");
    guard.track_batch(second.batch_id.clone());
    assert_eq!(second.summary.already_present, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM public.security_state_migration_items WHERE batch_id = $1",
        )
        .bind(&second.batch_id)
        .fetch_one(&pool)
        .await
        .expect("count repeated journal items"),
        0
    );
    assert_eq!(
        rollback_oauth_state_migration(&redis_url, &pool, &second.batch_id, &repeated_prefix, 60,)
            .await
            .expect("rollback no-op repeated batch"),
        0
    );
    assert_eq!(count_state(&pool, &repeated_state).await, 1);
    assert_eq!(
        rollback_oauth_state_migration(&redis_url, &pool, &first.batch_id, &repeated_prefix, 60,)
            .await
            .expect("rollback first repeated batch"),
        1
    );
    assert_eq!(count_state(&pool, &repeated_state).await, 0);
    let conflict_prefix = format!("keylo-oauth-journal-conflict-{}", Uuid::new_v4().simple());
    let conflict_state = Uuid::new_v4().to_string();
    let conflict_transaction = transaction(&conflict_state, "conflict-proof");
    let conflict_key =
        seed_redis_transaction(&mut connection, &conflict_prefix, &conflict_transaction).await;
    guard.track_key(conflict_key.clone());
    guard.track_state(conflict_state.clone());
    let conflict_plan =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict migration plan");
    let conflict_receipt = apply_oauth_state_migration_with_journal(
        &redis_url,
        &pool,
        &conflict_prefix,
        60,
        &conflict_plan,
    )
    .await
    .expect("apply conflict migration fixture");
    guard.track_batch(conflict_receipt.batch_id.clone());
    sqlx::query(
        "UPDATE public.oauth_authorization_transactions
         SET transaction = transaction || '{\"external_change\":true}'::jsonb
         WHERE state = $1",
    )
    .bind(&conflict_state)
    .execute(&pool)
    .await
    .expect("mutate migrated OAuth row");
    assert!(rollback_oauth_state_migration(
        &redis_url,
        &pool,
        &conflict_receipt.batch_id,
        &conflict_prefix,
        60,
    )
    .await
    .is_err());
    assert_eq!(count_state(&pool, &conflict_state).await, 1);
    sqlx::query(
        "UPDATE public.oauth_authorization_transactions
         SET transaction = $2, expires_at = $3
         WHERE state = $1",
    )
    .bind(&conflict_state)
    .bind(serde_json::to_value(&conflict_transaction).expect("restore OAuth row payload"))
    .bind(
        Utc.timestamp_opt(conflict_transaction.expires_at(), 0)
            .single()
            .expect("restore OAuth row expiry"),
    )
    .execute(&pool)
    .await
    .expect("restore OAuth row after mutation probe");
    let redis_changed = transaction(&conflict_state, "redis-change-proof");
    let redis_changed_value =
        serde_json::to_string(&redis_changed).expect("serialize changed Redis payload");
    redis::cmd("SET")
        .arg(&conflict_key)
        .arg(redis_changed_value)
        .arg("PX")
        .arg(120_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("mutate Redis migration state");
    assert!(rollback_oauth_state_migration(
        &redis_url,
        &pool,
        &conflict_receipt.batch_id,
        &conflict_prefix,
        60,
    )
    .await
    .is_err());
    assert_eq!(count_state(&pool, &conflict_state).await, 1);
    guard.cleanup().await;
    pool.close().await;
}
