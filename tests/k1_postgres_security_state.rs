use keylo::db::{
    init_db_pool, run_migrations, CleanupDecision, LoginClearDecision, LoginFailureDecision,
    LoginLockDecision, PostgresSecurityStateStore, RateDecision, RatePairDecision,
};
use sqlx::{postgres::PgPoolOptions, PgPool};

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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn cleanup02_postgres_skips_in_flight_writes_and_preserves_renewed_state() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let busy = [0xAB; 32];
    let idle = [0xAC; 32];
    let live = [0xAD; 32];
    for digest in [&busy, &idle, &live] {
        cleanup(&pool, digest).await;
    }

    // The busy row is strictly older, so the legacy LIMIT always picks it.
    for (digest, minutes) in [(&busy, 10_i64), (&idle, 5_i64)] {
        sqlx::query(
            r#"INSERT INTO public.security_rate_buckets
                (scope, key_digest, bucket_start, "count", expires_at)
               VALUES ('source', $1, CURRENT_TIMESTAMP - ($2::bigint + 10) * INTERVAL '1 minute',
                       1, CURRENT_TIMESTAMP - $2::bigint * INTERVAL '1 minute')"#,
        )
        .bind(digest)
        .bind(minutes)
        .execute(&pool)
        .await
        .expect("seed expired rate bucket");
        sqlx::query(
            "INSERT INTO public.security_login_states
                (key_digest, failed_count, failure_expires_at, created_at)
             VALUES ($1, 1, CURRENT_TIMESTAMP - $2::bigint * INTERVAL '1 minute',
                     CURRENT_TIMESTAMP - ($2::bigint + 10) * INTERVAL '1 minute')",
        )
        .bind(digest)
        .bind(minutes)
        .execute(&pool)
        .await
        .expect("seed expired login state");
    }
    sqlx::query(
        r#"INSERT INTO public.security_rate_buckets
            (scope, key_digest, bucket_start, "count", expires_at)
           VALUES ('source', $1, CURRENT_TIMESTAMP, 1,
                   CURRENT_TIMESTAMP + INTERVAL '1 hour')"#,
    )
    .bind(live)
    .execute(&pool)
    .await
    .expect("seed live rate bucket");
    assert_eq!(
        store.record_login_failure(&live, 1, 3600).await,
        LoginFailureDecision::Locked
    );

    // Hold row locks in an independent DB transaction. The old row versions
    // still look expired to other transactions until this write commits.
    let mut writer = pool.begin().await.expect("begin concurrent writer");
    sqlx::query(r#"UPDATE public.security_rate_buckets SET "count" = 2 WHERE key_digest = $1"#)
        .bind(busy)
        .execute(&mut *writer)
        .await
        .expect("lock expired rate bucket");
    sqlx::query(
        "UPDATE public.security_login_states
         SET failed_count = 1, failure_expires_at = CURRENT_TIMESTAMP + INTERVAL '1 hour'
         WHERE key_digest = $1",
    )
    .bind(busy)
    .execute(&mut *writer)
    .await
    .expect("renew login failures while holding row lock");

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), store.cleanup_expired(1))
        .await
        .expect("cleanup must not wait for an in-flight writer");
    assert_eq!(result, CleanupDecision::Removed { rows: 2 });
    writer.commit().await.expect("commit concurrent writer");

    // The previously locked expired bucket can be reclaimed in a later batch.
    // The renewed failure window and the active lock must remain.
    assert_eq!(
        store.cleanup_expired(1).await,
        CleanupDecision::Removed { rows: 1 }
    );
    let renewed: (i64, bool) = sqlx::query_as(
        "SELECT failed_count, failure_expires_at > CURRENT_TIMESTAMP
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(busy)
    .fetch_one(&pool)
    .await
    .expect("read renewed failure state");
    assert_eq!(renewed, (1, true));
    assert_eq!(
        store.check_login_lock(&live).await,
        LoginLockDecision::Locked
    );
    let live_count: i64 = sqlx::query_scalar(
        r#"SELECT "count" FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(live)
    .fetch_one(&pool)
    .await
    .expect("read live rate bucket");
    assert_eq!(live_count, 1);

    for digest in [&busy, &idle, &live] {
        cleanup(&pool, digest).await;
    }
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate10_postgres_lock_timeout_returns_unavailable_without_increment() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xAE; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.consume_rate("source", &digest, 3600, 1).await,
        RateDecision::Allowed { count: 1 }
    );
    let mut blocker = pool.begin().await.expect("begin lock holder");
    sqlx::query("SELECT 1 FROM public.security_rate_buckets WHERE key_digest = $1 FOR UPDATE")
        .bind(digest)
        .fetch_one(&mut *blocker)
        .await
        .expect("hold security bucket lock");

    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        store.consume_rate("source", &digest, 3600, 1),
    )
    .await
    .expect("lock timeout must be bounded");
    assert_eq!(result, RateDecision::Unavailable);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));

    blocker.rollback().await.expect("release lock holder");
    assert_eq!(
        store.consume_rate("source", &digest, 3600, 1).await,
        RateDecision::Exhausted { count: 2 }
    );
    cleanup(&pool, &digest).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate11_postgres_transaction_cancellation_does_not_commit_partial_state() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xAF; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.consume_rate("source", &digest, 3600, 1).await,
        RateDecision::Allowed { count: 1 }
    );
    let mut blocker = pool.begin().await.expect("begin lock holder");
    sqlx::query("SELECT 1 FROM public.security_rate_buckets WHERE key_digest = $1 FOR UPDATE")
        .bind(digest)
        .fetch_one(&mut *blocker)
        .await
        .expect("hold security bucket lock");

    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        store.consume_rate("source", &digest, 3600, 1),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the blocked transaction must be cancelled"
    );

    blocker.rollback().await.expect("release lock holder");
    let recovered = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        store.consume_rate("source", &digest, 3600, 1),
    )
    .await
    .expect("pool must recover after cancellation");
    assert_eq!(recovered, RateDecision::Exhausted { count: 2 });

    cleanup(&pool, &digest).await;
    pool.close().await;
}

 
#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate12_postgres_pool_exhaustion_returns_unavailable_and_recovers() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect(&database_url)
        .await
        .expect("connect to PostgreSQL test database");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB0; 32];
    cleanup(&pool, &digest).await;

    let held = pool.acquire().await.expect("hold the only pool connection");
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        store.consume_rate("source", &digest, 3600, 1),
    )
    .await
    .expect("pool exhaustion must be bounded");
    assert_eq!(result, RateDecision::Unavailable);
    drop(held);

    assert_eq!(
        store.consume_rate("source", &digest, 3600, 1).await,
        RateDecision::Allowed { count: 1 }
    );
    cleanup(&pool, &digest).await;
    pool.close().await;
}
