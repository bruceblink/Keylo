//! AppState PostgreSQL security backend 验收。
//! 测试使用真实 PostgreSQL 17，不启动 Redis；只验证显式 backend 选择和 typed 状态持久化。

use keylo::db::{init_db_pool, run_migrations};
use keylo::state::AppState;
use sqlx::PgPool;
use std::sync::Arc;

async fn test_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&url).await.expect("connect PostgreSQL");
    run_migrations(&pool).await.expect("run migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.5 Rust acceptance step"]
async fn explicit_postgres_security_backend_persists_rate_and_lock_state() {
    let pool = test_pool().await;
    let config = keylo::config::Config {
        environment: "development".to_owned(),
        database_url: std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL"),
        redis_url: None,
        security_state_backend: "postgres".to_owned(),
        redis_key_prefix: format!("appstate-pg-{}", uuid::Uuid::new_v4().simple()),
        max_failed_login_attempts: 2,
        login_lockout_seconds: 60,
        ..keylo::config::Config::default()
    };
    let state = AppState::new(config.clone(), Some(Arc::new(pool.clone()))).expect("AppState");

    assert!(state.allow_auth_request("source:appstate", 60, 2).await);
    assert!(state.allow_auth_request("source:appstate", 60, 2).await);
    assert!(!state.allow_auth_request("source:appstate", 60, 2).await);
    let rate_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key = 'source:appstate'",
    )
    .bind(&config.redis_key_prefix)
    .fetch_one(&pool)
    .await
    .expect("read AppState rate metadata");
    assert_eq!(rate_rows, 1);

    assert!(
        state
            .allow_auth_request_pair("source:pair-a", 2, "principal:pair-b", 2, 60)
            .await
    );
    let pair_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key IN ('source:pair-a', 'principal:pair-b')",
    )
    .bind(&config.redis_key_prefix)
    .fetch_one(&pool)
    .await
    .expect("read AppState pair metadata");
    assert_eq!(pair_rows, 2);

    state
        .record_login_failure("appstate-principal", 2, 60)
        .await
        .expect("record PostgreSQL failure");
    assert!(!state
        .is_login_locked("appstate-principal")
        .await
        .expect("check unlocked state"));
    assert!(state
        .clear_login_failures("appstate-principal")
        .await
        .is_ok());
    state
        .record_login_failure("appstate-principal", 2, 60)
        .await
        .expect("record first failure");
    state
        .record_login_failure("appstate-principal", 2, 60)
        .await
        .expect("record lock failure");
    assert!(state
        .is_login_locked("appstate-principal")
        .await
        .expect("check active lock"));
    assert!(state
        .clear_login_failures("appstate-principal")
        .await
        .is_err());

    let lock_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_login_states
         WHERE key_namespace = $1 AND key_logical_key = 'appstate-principal'",
    )
    .bind(&config.redis_key_prefix)
    .fetch_one(&pool)
    .await
    .expect("read AppState lock metadata");
    assert_eq!(lock_rows, 1);
    pool.close().await;
}
