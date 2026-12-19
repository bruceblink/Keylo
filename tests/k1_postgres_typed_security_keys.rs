//! 该文件使用真实 PostgreSQL 17 验收 typed security-state key 调用前校验。
//! 测试默认忽略，只有设置 `TEST_DATABASE_URL` 并启动隔离数据库时才执行；
//! 本切片持久化 OAuth 和 rate typed digest metadata；lock metadata、AppState、
//! Redis 和 local 路径仍保持未切换状态。

use chrono::{TimeZone, Utc};
use keylo::db::{
    init_db_pool, run_migrations, LoginClearDecision, LoginFailureDecision, LoginLockDecision,
    OAuthTransactionStoreError, PostgresOAuthTransactionStore, PostgresSecurityStateStore,
    RateDecision, RatePairDecision, SequentialRateDecision,
};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use keylo::security_state_key::SecurityStateKey;
use sqlx::PgPool;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL test database");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    pool
}

async fn cleanup_security_state(pool: &PgPool, digest: &[u8; 32]) {
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("clean typed rate state");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("clean typed lock state");
}

async fn assert_rate_metadata(pool: &PgPool, scope: &str, key: &SecurityStateKey) {
    let metadata: (Option<i16>, Option<i16>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT key_version, key_family, key_namespace, key_logical_key
         FROM public.security_rate_buckets
         WHERE scope = $1 AND key_digest = $2
         ORDER BY bucket_start DESC
         LIMIT 1",
    )
    .bind(scope)
    .bind(key.digest())
    .fetch_one(pool)
    .await
    .expect("read typed rate metadata");
    assert_eq!(metadata.0, Some(1));
    assert_eq!(metadata.1, Some(1));
    assert_eq!(metadata.2.as_deref(), Some(key.namespace()));
    assert_eq!(metadata.3.as_deref(), Some(key.logical_key()));
}

fn oauth_provider() -> OAuthProvider {
    let now = Utc::now().naive_utc();
    OAuthProvider {
        id: "typed-key-provider".to_owned(),
        name: "Typed key provider".to_owned(),
        client_id: "typed-key-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid profile".to_owned(),
        redirect_url: "https://keylo.example.test/callback/typed".to_owned(),
        active: true,
        created_at: now,
        updated_at: now,
    }
}

fn oauth_transaction(state: String, expires_at: i64) -> OAuthAuthorizationTransaction {
    OAuthAuthorizationTransaction::new(
        state,
        expires_at,
        &oauth_provider(),
        OAuthTransactionPurpose::Login,
        &"typed-browser-proof".repeat(4),
    )
}

async fn cleanup_oauth(pool: &PgPool, state: &str) {
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(state)
        .execute(pool)
        .await
        .expect("clean typed OAuth state");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_rate_key_writes_and_reads_the_postgres_bucket() {
    let pool = test_pool().await;
    let key = SecurityStateKey::rate("source", "typed-rate-principal").expect("rate key");
    cleanup_security_state(&pool, key.digest()).await;
    let store = PostgresSecurityStateStore::new(&pool);

    assert_eq!(
        store.consume_rate_typed("source", &key, 60, 1).await,
        RateDecision::Allowed { count: 1 }
    );
    assert_eq!(
        store.consume_rate_typed("source", &key, 60, 1).await,
        RateDecision::Exhausted { count: 2 }
    );
    assert_rate_metadata(&pool, "source", &key).await;

    cleanup_security_state(&pool, key.digest()).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_rate_pair_and_sequential_persist_complete_metadata() {
    let pool = test_pool().await;
    let first = SecurityStateKey::rate("principal", "typed-pair-first").expect("first rate key");
    let second = SecurityStateKey::rate("source", "typed-pair-second").expect("second rate key");
    let third =
        SecurityStateKey::rate("principal", "typed-sequential-first").expect("third rate key");
    let fourth =
        SecurityStateKey::rate("source", "typed-sequential-second").expect("fourth rate key");
    for key in [&first, &second, &third, &fourth] {
        cleanup_security_state(&pool, key.digest()).await;
    }
    let store = PostgresSecurityStateStore::new(&pool);

    assert_eq!(
        store
            .consume_rate_pair_typed("principal", &first, 2, "source", &second, 2, 60)
            .await,
        RatePairDecision::Allowed {
            count_a: 1,
            count_b: 1
        }
    );
    assert_rate_metadata(&pool, "principal", &first).await;
    assert_rate_metadata(&pool, "source", &second).await;

    assert_eq!(
        store
            .consume_rate_sequential_typed("principal", &third, 2, "source", &fourth, 2, 60,)
            .await,
        SequentialRateDecision::Allowed {
            count_a: 1,
            count_b: 1
        }
    );
    assert_rate_metadata(&pool, "principal", &third).await;
    assert_rate_metadata(&pool, "source", &fourth).await;

    for key in [&first, &second, &third, &fourth] {
        cleanup_security_state(&pool, key.digest()).await;
    }
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_rate_refuses_legacy_raw_bucket_without_changing_count() {
    let pool = test_pool().await;
    let key = SecurityStateKey::rate("source", "typed-legacy-rate").expect("rate key");
    cleanup_security_state(&pool, key.digest()).await;
    let now = Utc
        .timestamp_opt(1_800_000_000, 0)
        .single()
        .expect("fixed test time");
    let raw_store = PostgresSecurityStateStore::new_with_fixed_time(&pool, now);
    assert_eq!(
        raw_store.consume_rate("source", key.digest(), 60, 10).await,
        RateDecision::Allowed { count: 1 }
    );
    let typed_store = PostgresSecurityStateStore::new_with_fixed_time(&pool, now);
    assert_eq!(
        typed_store.consume_rate_typed("source", &key, 60, 10).await,
        RateDecision::Unavailable
    );
    let row: (
        i64,
        Option<i16>,
        Option<i16>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT \"count\", key_version, key_family, key_namespace, key_logical_key
         FROM public.security_rate_buckets
         WHERE scope = 'source' AND key_digest = $1",
    )
    .bind(key.digest())
    .fetch_one(&pool)
    .await
    .expect("read unchanged legacy rate bucket");
    assert_eq!(row, (1, None, None, None, None));

    cleanup_security_state(&pool, key.digest()).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_rate_wrapper_rejects_lock_family_without_inserting_a_row() {
    let pool = test_pool().await;
    let lock_key = SecurityStateKey::lock("lock", "wrong-rate-family").expect("lock key");
    cleanup_security_state(&pool, lock_key.digest()).await;
    let store = PostgresSecurityStateStore::new(&pool);

    assert_eq!(
        store.consume_rate_typed("source", &lock_key, 60, 1).await,
        RateDecision::Unavailable
    );
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_buckets WHERE scope = 'source' AND key_digest = $1",
    )
    .bind(lock_key.digest())
    .fetch_one(&pool)
    .await
    .expect("read refused typed rate row");
    assert_eq!(rows, 0);

    cleanup_security_state(&pool, lock_key.digest()).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_lock_key_preserves_failure_and_active_lock_decisions() {
    let pool = test_pool().await;
    let key = SecurityStateKey::lock("principal", "typed-lock-principal").expect("lock key");
    cleanup_security_state(&pool, key.digest()).await;
    let store = PostgresSecurityStateStore::new(&pool);

    assert_eq!(
        store.record_login_failure_typed(&key, 2, 30).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(
        store.check_login_lock_typed(&key).await,
        LoginLockDecision::Unlocked
    );
    assert_eq!(
        store.record_login_failure_typed(&key, 2, 30).await,
        LoginFailureDecision::Locked
    );
    assert_eq!(
        store.check_login_lock_typed(&key).await,
        LoginLockDecision::Locked
    );
    assert_eq!(
        store.clear_login_failures_typed(&key).await,
        LoginClearDecision::Locked
    );

    cleanup_security_state(&pool, key.digest()).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_oauth_key_preflights_text_storage_and_rejects_replay() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    let state = uuid::Uuid::new_v4().to_string();
    let transaction = oauth_transaction(state.clone(), Utc::now().timestamp() + 300);
    let key = SecurityStateKey::oauth("oauth", &state).expect("OAuth key");
    cleanup_oauth(&pool, &state).await;

    assert_eq!(store.store_typed(&key, &transaction).await, Ok(()));
    let metadata: (Vec<u8>, i16, i16, String, String) = sqlx::query_as(
        "SELECT state_digest, state_key_version, state_key_family,
                state_key_namespace, state_key_logical_key
         FROM public.oauth_authorization_transactions
         WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read typed OAuth metadata");
    assert_eq!(metadata.0.as_slice(), key.digest());
    assert_eq!(metadata.1, 1);
    assert_eq!(metadata.2, 3);
    assert_eq!(metadata.3, "oauth");
    assert_eq!(metadata.4, state);
    assert_eq!(
        store.store_typed(&key, &transaction).await,
        Err(OAuthTransactionStoreError::Duplicate)
    );
    let wrong_namespace = SecurityStateKey::oauth("wrong", &state).expect("wrong namespace key");
    assert!(store
        .consume_typed(&wrong_namespace)
        .await
        .expect("wrong namespace must be a safe miss")
        .is_none());
    let consumed = store
        .consume_typed(&key)
        .await
        .expect("consume typed OAuth state")
        .expect("typed OAuth state exists");
    assert!(consumed == transaction);
    assert!(store
        .consume_typed(&key)
        .await
        .expect("consume typed OAuth replay")
        .is_none());

    cleanup_oauth(&pool, &state).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn typed_oauth_consume_does_not_fallback_to_legacy_text_rows() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    let state = uuid::Uuid::new_v4().to_string();
    let transaction = oauth_transaction(state.clone(), Utc::now().timestamp() + 300);
    let key = SecurityStateKey::oauth("oauth", &state).expect("OAuth key");
    cleanup_oauth(&pool, &state).await;

    assert_eq!(store.store(&transaction).await, Ok(()));
    assert!(store
        .consume_typed(&key)
        .await
        .expect("typed consume of legacy row")
        .is_none());
    assert!(store
        .consume(&state)
        .await
        .expect("raw consume of legacy row")
        .is_some());

    cleanup_oauth(&pool, &state).await;
    pool.close().await;
}
