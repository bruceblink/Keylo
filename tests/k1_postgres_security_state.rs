use keylo::db::{
    init_db_pool, run_migrations, CleanupDecision, LoginClearDecision, LoginFailureDecision,
    LoginLockDecision, PostgresSecurityStateStore, RateDecision, RatePairDecision,
};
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

async fn cleanup(pool: &PgPool, digest: &[u8; 32]) {
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("clean K1.2 rate state");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("clean K1.2 login state");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate01_postgres_fixed_window_threshold() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xA1; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.consume_rate("source", &digest, 3600, 2).await,
        RateDecision::Allowed { count: 1 }
    );
    assert_eq!(
        store.consume_rate("source", &digest, 3600, 2).await,
        RateDecision::Allowed { count: 2 }
    );
    assert_eq!(
        store.consume_rate("source", &digest, 3600, 2).await,
        RateDecision::Exhausted { count: 3 }
    );

    cleanup(&pool, &digest).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate03_postgres_pair_exhaustion_commits_both_counters() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let first = [0xA2; 32];
    let second = [0xA3; 32];
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;

    assert_eq!(
        store
            .consume_rate_pair("principal", &first, 1, "source", &second, 1, 3600)
            .await,
        RatePairDecision::Allowed {
            count_a: 1,
            count_b: 1
        }
    );
    assert_eq!(
        store
            .consume_rate_pair("principal", &first, 1, "source", &second, 2, 3600)
            .await,
        RatePairDecision::Exhausted {
            count_a: 2,
            count_b: 2
        }
    );

    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock01_postgres_threshold_creates_authoritative_lock() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xA4; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.record_login_failure(&digest, 2, 30).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(
        store.record_login_failure(&digest, 2, 30).await,
        LoginFailureDecision::Locked
    );
    assert_eq!(
        store.check_login_lock(&digest).await,
        LoginLockDecision::Locked
    );
    assert_eq!(
        store.clear_login_failures(&digest).await,
        LoginClearDecision::Locked
    );

    cleanup(&pool, &digest).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock04_postgres_unlocked_failure_clear() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xA5; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.record_login_failure(&digest, 3, 30).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(
        store.clear_login_failures(&digest).await,
        LoginClearDecision::Cleared
    );
    assert_eq!(
        store.check_login_lock(&digest).await,
        LoginLockDecision::Unlocked
    );

    cleanup(&pool, &digest).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate07_postgres_two_pools_share_one_bucket() {
    let pool_a = test_pool().await;
    let pool_b = test_pool().await;
    let store_a = PostgresSecurityStateStore::new(&pool_a);
    let store_b = PostgresSecurityStateStore::new(&pool_b);
    let digest = [0xA6; 32];
    cleanup(&pool_a, &digest).await;

    let (first, second) = tokio::join!(
        store_a.consume_rate("principal", &digest, 3600, 1),
        store_b.consume_rate("principal", &digest, 3600, 1)
    );
    let mut counts = vec![
        match first {
            RateDecision::Allowed { count } | RateDecision::Exhausted { count } => count,
            RateDecision::Unavailable => panic!("first PostgreSQL pool unavailable"),
        },
        match second {
            RateDecision::Allowed { count } | RateDecision::Exhausted { count } => count,
            RateDecision::Unavailable => panic!("second PostgreSQL pool unavailable"),
        },
    ];
    counts.sort_unstable();
    assert_eq!(counts, vec![1, 2]);

    cleanup(&pool_a, &digest).await;
    pool_a.close().await;
    pool_b.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate05_postgres_closed_pool_returns_unavailable() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    pool.close().await;

    assert_eq!(
        store.consume_rate("source", &[0xA7; 32], 3600, 1).await,
        RateDecision::Unavailable
    );
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock07_postgres_two_pools_preserve_active_lock() {
    let pool_a = test_pool().await;
    let pool_b = test_pool().await;
    let store_a = PostgresSecurityStateStore::new(&pool_a);
    let store_b = PostgresSecurityStateStore::new(&pool_b);
    let digest = [0xA8; 32];
    cleanup(&pool_a, &digest).await;

    assert_eq!(
        store_a.record_login_failure(&digest, 2, 30).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(
        store_b.record_login_failure(&digest, 2, 30).await,
        LoginFailureDecision::Locked
    );
    assert_eq!(
        store_a.clear_login_failures(&digest).await,
        LoginClearDecision::Locked
    );

    cleanup(&pool_a, &digest).await;
    pool_a.close().await;
    pool_b.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock08_postgres_closed_pool_returns_unavailable() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    pool.close().await;

    assert_eq!(
        store.check_login_lock(&[0xA9; 32]).await,
        LoginLockDecision::Unavailable
    );
}


#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn cleanup01_postgres_removes_only_expired_security_state() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xAA; 32];
    cleanup(&pool, &digest).await;

    sqlx::query(
        r#"INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, "count", expires_at, created_at, updated_at)
         VALUES (
             'source', $1, CURRENT_TIMESTAMP - INTERVAL '10 seconds', 1,
             CURRENT_TIMESTAMP - INTERVAL '1 second',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds'
         )"#,
    )
    .bind(digest)
    .execute(&pool)
    .await
    .expect("insert expired rate bucket");
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, failure_expires_at, created_at, updated_at)
         VALUES (
             $1, 1, CURRENT_TIMESTAMP - INTERVAL '1 second',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds'
         )",
    )
    .bind(digest)
    .execute(&pool)
    .await
    .expect("insert expired login state");

    assert_eq!(
        store.cleanup_expired(10).await,
        CleanupDecision::Removed { rows: 2 }
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM public.security_rate_buckets WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&pool)
        .await
        .expect("count rate buckets"),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&pool)
        .await
        .expect("count login states"),
        0
    );

    pool.close().await;
}
