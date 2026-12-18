use keylo::db::{
    init_db_pool,
    run_migrations,
    LoginClearDecision,
    LoginFailureDecision,
    LoginLockDecision,
    PostgresSecurityStateStore,
    RateDecision,
    RatePairDecision,
};
use sqlx::PgPool;

async fn test_pool() -> PgPool {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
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
