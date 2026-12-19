use keylo::db::{
    init_db_pool, run_migrations, CleanupDecision, LoginClearDecision, LoginFailureDecision,
    LoginLockDecision, LoginRecheckDecision, PostgresSecurityStateStore, RateDecision,
    RatePairDecision, SequentialRateDecision,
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
async fn rate02_postgres_independent_keys_keep_separate_buckets() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let first = [0x9E; 32];
    let second = [0x9F; 32];
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;

    assert_eq!(
        store.consume_rate("source", &first, 3600, 2).await,
        RateDecision::Allowed { count: 1 }
    );
    assert_eq!(
        store.consume_rate("source", &first, 3600, 2).await,
        RateDecision::Allowed { count: 2 }
    );
    assert_eq!(
        store.consume_rate("source", &second, 3600, 2).await,
        RateDecision::Allowed { count: 1 }
    );
    assert_eq!(
        store.consume_rate("source", &first, 3600, 2).await,
        RateDecision::Exhausted { count: 3 }
    );

    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;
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
async fn rate06_postgres_pair_rolls_back_first_counter_on_second_lock_failure() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let first = [0x98; 32];
    let second = [0x99; 32];
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;

    assert_eq!(
        store.consume_rate("source", &second, 3600, 10).await,
        RateDecision::Allowed { count: 1 }
    );
    let mut blocker = pool.begin().await.expect("begin second-bucket blocker");
    sqlx::query(
        "SELECT 1 FROM public.security_rate_buckets
         WHERE scope = 'source' AND key_digest = $1 FOR UPDATE",
    )
    .bind(second)
    .fetch_one(&mut *blocker)
    .await
    .expect("hold second bucket lock");

    assert_eq!(
        store
            .consume_rate_pair("principal", &first, 10, "source", &second, 10, 3600)
            .await,
        RatePairDecision::Unavailable
    );
    assert_eq!(committed_rate_count(&pool, &first).await, 0);
    assert_eq!(committed_rate_count(&pool, &second).await, 1);

    blocker
        .rollback()
        .await
        .expect("release second-bucket lock");
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate04_postgres_sequential_exhaustion_skips_second_bucket() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let first = [0xA0; 32];
    let second = [0xA1; 32];
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;

    for count in 1..=5 {
        assert_eq!(
            store.consume_rate("source", &first, 3600, 5).await,
            RateDecision::Allowed { count }
        );
    }
    assert_eq!(
        store
            .consume_rate_sequential("source", &first, 5, "principal", &second, 2, 3600)
            .await,
        SequentialRateDecision::Exhausted {
            count_a: 6,
            count_b: None,
        }
    );
    let second_count: i64 = sqlx::query_scalar(
        r#"SELECT COALESCE(SUM("count"), 0)::BIGINT
           FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(second)
    .fetch_one(&pool)
    .await
    .expect("read skipped second bucket");
    assert_eq!(second_count, 0);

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
async fn lock02_postgres_failure_without_lock_is_unlocked() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xA5; 32];
    cleanup(&pool, &digest).await;

    assert_eq!(
        store.record_login_failure(&digest, 3, 30).await,
        LoginFailureDecision::Recorded { count: 1 }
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
async fn rate08_postgres_invalid_limit_and_overflow_return_unavailable_without_write() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let invalid = [0xA7; 32];
    let overflow = [0xA6; 32];
    cleanup(&pool, &invalid).await;
    cleanup(&pool, &overflow).await;

    assert_eq!(
        store.consume_rate("source", &invalid, 3600, 0).await,
        RateDecision::Unavailable
    );
    let invalid_count: i64 = sqlx::query_scalar(
        r#"SELECT COALESCE(SUM("count"), 0)::BIGINT
           FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(invalid)
    .fetch_one(&pool)
    .await
    .expect("read invalid-limit state");
    assert_eq!(invalid_count, 0);

    sqlx::query(
        r#"WITH clock AS (
             SELECT floor(extract(epoch FROM CURRENT_TIMESTAMP) / 3600)::BIGINT * 3600 AS bucket_epoch
           )
           INSERT INTO public.security_rate_buckets
               (scope, key_digest, bucket_start, "count", expires_at)
           SELECT 'source', $1, to_timestamp(bucket_epoch), $2,
                  to_timestamp(bucket_epoch + 3600)
           FROM clock"#,
    )
    .bind(overflow)
    .bind(i64::MAX)
    .execute(&pool)
    .await
    .expect("seed overflow bucket");
    assert_eq!(
        store.consume_rate("source", &overflow, 3600, 2).await,
        RateDecision::Unavailable
    );
    let overflow_count: i64 = sqlx::query_scalar(
        r#"SELECT "count" FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(overflow)
    .fetch_one(&pool)
    .await
    .expect("read overflow state");
    assert_eq!(overflow_count, i64::MAX);

    cleanup(&pool, &invalid).await;
    cleanup(&pool, &overflow).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate09_postgres_introspection_quota_uses_independent_sixty_limit() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let introspection = [0x97; 32];
    let other_key = [0x96; 32];
    cleanup(&pool, &introspection).await;
    cleanup(&pool, &other_key).await;

    for count in 1..=60 {
        assert_eq!(
            store.consume_rate("source", &introspection, 60, 60).await,
            RateDecision::Allowed { count }
        );
    }
    assert_eq!(
        store.consume_rate("source", &introspection, 60, 60).await,
        RateDecision::Exhausted { count: 61 }
    );
    assert_eq!(
        store.consume_rate("source", &other_key, 60, 60).await,
        RateDecision::Allowed { count: 1 }
    );

    cleanup(&pool, &introspection).await;
    cleanup(&pool, &other_key).await;
    pool.close().await;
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
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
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

// Forward PostgreSQL's unencrypted backend messages until the server confirms
// COMMIT. Do not deliver that message (or ReadyForQuery) to the SQLx client.
async fn forward_until_commit(
    mut backend: tokio::net::tcp::OwnedReadHalf,
    mut frontend: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        let tag = backend.read_u8().await?;
        let length = backend.read_u32().await?;
        if !(4..=1024 * 1024).contains(&length) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid PostgreSQL backend frame length",
            ));
        }
        let mut payload = vec![0; (length - 4) as usize];
        backend.read_exact(&mut payload).await?;
        if tag == b'C' && payload.as_slice() == b"COMMIT\0" {
            return Ok(());
        }
        frontend.write_u8(tag).await?;
        frontend.write_u32(length).await?;
        frontend.write_all(&payload).await?;
    }
}

async fn drop_first_commit_ack(
    client: tokio::net::TcpStream,
    server: tokio::net::TcpStream,
) -> std::io::Result<()> {
    let (mut from_client, to_client) = client.into_split();
    let (from_server, mut to_server) = server.into_split();
    tokio::select! {
        result = forward_until_commit(from_server, to_client) => result,
        result = tokio::io::copy(&mut from_client, &mut to_server) => {
            result?;
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client disconnected before PostgreSQL confirmed COMMIT",
            ))
        }
    }
}

// The first connection loses its COMMIT acknowledgement. Subsequent
// connections are healthy, so an unexpected replay can actually reach the DB.
async fn commit_ack_fault_proxy(
    listener: tokio::net::TcpListener,
    upstream_host: &str,
    upstream_port: u16,
    dropped: tokio::sync::oneshot::Sender<()>,
) -> std::io::Result<()> {
    use tokio::net::TcpStream;

    let (client, _) = listener.accept().await?;
    let server = TcpStream::connect((upstream_host, upstream_port)).await?;
    drop_first_commit_ack(client, server).await?;
    dropped.send(()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "COMMIT fault observer disappeared",
        )
    })?;

    loop {
        let (mut client, _) = listener.accept().await?;
        let mut server = TcpStream::connect((upstream_host, upstream_port)).await?;
        // A healthy connection may be closed by SQLx during pool recovery or
        // teardown. Keep accepting replacement connections in either case.
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    }
}

async fn committed_rate_count(pool: &PgPool, digest: &[u8; 32]) -> i64 {
    sqlx::query_scalar(
        r#"SELECT COALESCE(SUM("count"), 0)::BIGINT
           FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(digest)
    .fetch_one(pool)
    .await
    .expect("read committed rate state through independent connection")
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn rate13_postgres_lost_commit_ack_returns_unavailable_without_replay() {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::oneshot};

    let observer = test_pool().await;
    let first = [0xB1; 32];
    let second = [0xB2; 32];
    cleanup(&observer, &first).await;
    cleanup(&observer, &second).await;

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let options: PgConnectOptions = database_url.parse().expect("parse PostgreSQL test URL");
    let upstream_host = options.get_host().to_owned();
    let upstream_port = options.get_port();
    assert!(
        matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "plaintext protocol fault proxy requires an isolated loopback database"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let exercise = async {
        let fault_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .expect("connect through PostgreSQL fault proxy");
        let store = PostgresSecurityStateStore::new(&fault_pool);
        let decision = store
            .consume_rate_pair("principal", &first, 10, "source", &second, 10, 3600)
            .await;
        dropped_rx
            .await
            .expect("proxy must observe and withhold PostgreSQL COMMIT completion");
        assert_eq!(decision, RatePairDecision::Unavailable);

        // The server confirmed COMMIT before the transport was closed. Both
        // writes must be visible, with no automatic compensation or replay.
        assert_eq!(committed_rate_count(&observer, &first).await, 1);
        assert_eq!(committed_rate_count(&observer, &second).await, 1);

        // A new, explicitly issued operation must recover via a healthy
        // connection. Sum across buckets to tolerate a window boundary.
        assert!(matches!(
            store
                .consume_rate_pair("principal", &first, 10, "source", &second, 10, 3600)
                .await,
            RatePairDecision::Allowed { .. }
        ));
        assert_eq!(committed_rate_count(&observer, &first).await, 2);
        assert_eq!(committed_rate_count(&observer, &second).await, 2);
        fault_pool.close().await;
    };

    let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
    // Poll both futures in the same scope. Dropping either on timeout or panic
    // closes the listener and sockets without leaving background tasks.
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            () = exercise => {},
            result = proxy => panic!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
        }
    })
    .await
    .expect("COMMIT acknowledgement loss and recovery must be bounded");

    cleanup(&observer, &first).await;
    cleanup(&observer, &second).await;
    observer.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock09_postgres_lost_commit_ack_preserves_active_lock() {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::oneshot};

    let observer = test_pool().await;
    let digest = [0xC1; 32];
    let snapshot = recheck_fixture(&observer, &digest).await;
    let observer_store = PostgresSecurityStateStore::new(&observer);
    assert_eq!(
        observer_store.record_login_failure(&digest, 1, 3600).await,
        LoginFailureDecision::Locked
    );

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let options: PgConnectOptions = database_url.parse().expect("parse PostgreSQL test URL");
    let upstream_host = options.get_host().to_owned();
    let upstream_port = options.get_port();
    assert!(
        matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "plaintext protocol fault proxy requires an isolated loopback database"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let exercise = async {
        let fault_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .expect("connect through PostgreSQL fault proxy");
        let store = PostgresSecurityStateStore::new(&fault_pool);
        let decision = store.recheck_verified_user(&snapshot, &digest, 2).await;
        dropped_rx
            .await
            .expect("proxy must observe and withhold PostgreSQL COMMIT completion");
        assert_eq!(decision, LoginRecheckDecision::Unavailable);

        // 锁定分支只确认当前状态，不删除失败记录或写入成功复核审计。
        let state: (i64, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
            "SELECT failed_count, locked_until
             FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&observer)
        .await
        .expect("read active lock after lost COMMIT acknowledgement");
        assert_eq!(state.0, 0);
        assert!(state.1 > chrono::Utc::now());
        assert_eq!(recheck_audits(&observer, &snapshot.id).await, 0);
        fault_pool.close().await;
    };

    let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            () = exercise => {},
            result = proxy => panic!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
        }
    })
    .await
    .expect("COMMIT acknowledgement loss and lock preservation must be bounded");

    cleanup_recheck_fixture(&observer, &digest, &snapshot.id).await;
    observer.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock10_postgres_lost_commit_ack_marks_unlocked_recheck_unavailable() {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::oneshot};

    let observer = test_pool().await;
    let digest = [0xC2; 32];
    let snapshot = recheck_fixture(&observer, &digest).await;
    let observer_store = PostgresSecurityStateStore::new(&observer);
    assert_eq!(
        observer_store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(recheck_audits(&observer, &snapshot.id).await, 0);

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let options: PgConnectOptions = database_url.parse().expect("parse PostgreSQL test URL");
    let upstream_host = options.get_host().to_owned();
    let upstream_port = options.get_port();
    assert!(
        matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "plaintext protocol fault proxy requires an isolated loopback database"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let exercise = async {
        let fault_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .expect("connect through PostgreSQL fault proxy");
        let store = PostgresSecurityStateStore::new(&fault_pool);
        let decision = store.recheck_verified_user(&snapshot, &digest, 3).await;
        dropped_rx
            .await
            .expect("proxy must observe and withhold PostgreSQL COMMIT completion");

        // The transaction outcome is unknown after the COMMIT acknowledgement is lost.
        // Unavailable prevents this storage result from being treated as a credential grant.
        assert_eq!(decision, LoginRecheckDecision::Unavailable);
        let state_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&observer)
        .await
        .expect("read login state after unknown commit outcome");
        assert!(matches!(state_count, 0 | 1));
        let audit_count = recheck_audits(&observer, &snapshot.id).await;
        assert!(matches!(audit_count, 0 | 1));
        fault_pool.close().await;
    };

    let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            () = exercise => {},
            result = proxy => panic!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
        }
    })
    .await
    .expect("COMMIT acknowledgement loss and unknown outcome must be bounded");

    cleanup_recheck_fixture(&observer, &digest, &snapshot.id).await;
    observer.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock08_postgres_complete_success_lost_commit_ack_is_unavailable() {
    use chrono::TimeZone;
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::oneshot};

    // LOCK-08 uses the fixed-vector state: one active failure at t=111,
    // expiring at t=130, with complete_success expected to clear it. Seed the
    // row with an old created_at so the schema's expiry check remains valid.
    let observer = test_pool().await;
    let digest = [0xC3; 32];
    let snapshot = recheck_fixture(&observer, &digest).await;
    let mut cleanup_guard = RecheckCleanupGuard::new(&observer, digest, snapshot.id.clone());
    let fixed_now = chrono::Utc
        .timestamp_opt(111, 0)
        .single()
        .expect("fixed LOCK-08 time");
    let failure_expires_at = chrono::Utc
        .timestamp_opt(130, 0)
        .single()
        .expect("fixed LOCK-08 failure expiry");
    let created_at = chrono::Utc
        .timestamp_opt(0, 0)
        .single()
        .expect("fixed LOCK-08 created time");
    cleanup(&observer, &digest).await;
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, failure_expires_at, locked_until,
              credential_version, created_at, updated_at)
         VALUES ($1, 1, $2, NULL, 0, $3, $3)",
    )
    .bind(digest)
    .bind(failure_expires_at)
    .bind(created_at)
    .execute(&observer)
    .await
    .expect("seed fixed LOCK-08 failure state");
    assert_eq!(recheck_audits(&observer, &snapshot.id).await, 0);

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
    let options: PgConnectOptions = database_url.parse().expect("parse PostgreSQL test URL");
    let upstream_host = options.get_host().to_owned();
    let upstream_port = options.get_port();
    assert!(
        matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "plaintext protocol fault proxy requires an isolated loopback database"
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let exercise = async {
        let fault_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .expect("connect through PostgreSQL fault proxy");
        let store = PostgresSecurityStateStore::new_with_fixed_time(&fault_pool, fixed_now);
        let decision = store.recheck_verified_user(&snapshot, &digest, 2).await;
        dropped_rx
            .await
            .expect("proxy must observe and withhold PostgreSQL COMMIT completion");

        // The COMMIT result is unknown. complete_success must not be treated
        // as a confirmed clear or as a successful credential decision.
        assert_eq!(decision, LoginRecheckDecision::Unavailable);
        let state_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&observer)
        .await
        .expect("read login state after unknown complete_success outcome");
        assert!(matches!(state_count, 0 | 1));
        let audit_count = recheck_audits(&observer, &snapshot.id).await;
        assert!(matches!(audit_count, 0 | 1));

        // A new operation must still be bounded and use a healthy replacement
        // connection. The result cannot grant credentials or alter the unknown
        // commit interpretation.
        let recovered = tokio::time::timeout(
            Duration::from_secs(5),
            PostgresSecurityStateStore::new_with_fixed_time(&fault_pool, fixed_now)
                .check_login_lock(&digest),
        )
        .await
        .expect("pool recovery after complete_success acknowledgement loss");
        assert_eq!(recovered, LoginLockDecision::Unlocked);
        fault_pool.close().await;
    };

    let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            () = exercise => {},
            result = proxy => panic!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
        }
    })
    .await
    .expect("LOCK-08 complete_success COMMIT acknowledgement loss must be bounded");

    cleanup_guard.cleanup().await;
    observer.close().await;
}

const RECHECK_PASSWORD: &str = "K1.2-Fixture-Password-42!";

async fn recheck_fixture(pool: &PgPool, digest: &[u8; 32]) -> keylo::models::User {
    cleanup(pool, digest).await;
    let username = format!("k12-recheck-{}", uuid::Uuid::new_v4().simple());
    let email = format!("{username}@example.invalid");
    keylo::db::create_user(pool, &username, &email, Some(RECHECK_PASSWORD))
        .await
        .expect("create isolated human account");
    // The real password verifier runs before opening the recheck transaction.
    keylo::db::validate_user_credentials(pool, &username, RECHECK_PASSWORD)
        .await
        .expect("verify fixture password")
        .expect("valid fixture credential")
}

async fn recheck_audits(pool: &PgPool, user_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.audit_logs
         WHERE event_type = 'auth.login.recheck' AND actor = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read candidate recheck audit count")
}

struct RecheckCleanupGuard {
    pool: PgPool,
    digest: [u8; 32],
    user_id: String,
    cleaned: bool,
}

impl RecheckCleanupGuard {
    fn new(pool: &PgPool, digest: [u8; 32], user_id: String) -> Self {
        Self {
            pool: pool.clone(),
            digest,
            user_id,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_recheck_fixture(&self.pool, &self.digest, &self.user_id).await;
        self.cleaned = true;
    }
}

impl Drop for RecheckCleanupGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let digest = self.digest;
        let user_id = self.user_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_recheck_fixture(&pool, &digest, &user_id).await;
            });
        }
    }
}

async fn cleanup_recheck_fixture(pool: &PgPool, digest: &[u8; 32], user_id: &str) {
    cleanup(pool, digest).await;
    assert!(keylo::db::delete_user(pool, user_id, Some(user_id))
        .await
        .expect("delete isolated human account"));
    sqlx::query("DELETE FROM public.audit_logs WHERE actor = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("delete isolated audit fixtures");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock05_postgres_verified_user_clears_failures_and_records_recheck() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB3; 32];
    let snapshot = recheck_fixture(&pool, &digest).await;
    assert_eq!(
        store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );

    assert_eq!(
        store.recheck_verified_user(&snapshot, &digest, 3).await,
        LoginRecheckDecision::Cleared
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("read cleared state");
    assert_eq!(remaining, 0);
    assert_eq!(recheck_audits(&pool, &snapshot.id).await, 1);

    cleanup_recheck_fixture(&pool, &digest, &snapshot.id).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock06_postgres_threshold_count_without_lock_cannot_be_cleared() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB7; 32];
    let snapshot = recheck_fixture(&pool, &digest).await;
    assert_eq!(
        store.record_login_failure(&digest, 2, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    sqlx::query(
        "UPDATE public.security_login_states
         SET failed_count = 2,
             failure_expires_at = CURRENT_TIMESTAMP + INTERVAL '1 hour',
             locked_until = NULL
         WHERE key_digest = $1",
    )
    .bind(digest)
    .execute(&pool)
    .await
    .expect("seed threshold failure without lock");

    assert_eq!(
        store.recheck_verified_user(&snapshot, &digest, 2).await,
        LoginRecheckDecision::Locked
    );
    let state: (i64, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT failed_count, locked_until
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("read preserved threshold failure");
    assert_eq!(state, (2, None));
    assert_eq!(recheck_audits(&pool, &snapshot.id).await, 0);

    cleanup_recheck_fixture(&pool, &digest, &snapshot.id).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock05_postgres_stale_password_preserves_failures_and_writes_no_recheck() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB4; 32];
    let snapshot = recheck_fixture(&pool, &digest).await;
    assert_eq!(
        store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    // Use the real credential update path after successful password validation.
    let updated = keylo::db::update_user(
        &pool,
        &snapshot.id,
        None,
        None,
        Some("K1.2-Replacement-Password-84!"),
        None,
        Some(&snapshot.id),
    )
    .await
    .expect("change credential")
    .expect("fixture account still exists");
    assert!(updated.password_hash != snapshot.password_hash);

    assert_eq!(
        store.recheck_verified_user(&snapshot, &digest, 3).await,
        LoginRecheckDecision::StaleCredentialOrSubject
    );
    assert_eq!(recheck_audits(&pool, &snapshot.id).await, 0);
    assert_eq!(
        store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 2 }
    );

    cleanup_recheck_fixture(&pool, &digest, &snapshot.id).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock05_postgres_disabled_principal_or_user_cannot_complete_recheck() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB5; 32];
    let snapshot = recheck_fixture(&pool, &digest).await;
    assert_eq!(
        store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    sqlx::query(
        "UPDATE public.principals SET active = FALSE
         WHERE principal_type = 'user' AND ref_id = $1",
    )
    .bind(&snapshot.id)
    .execute(&pool)
    .await
    .expect("disable isolated principal");
    assert_eq!(
        store.recheck_verified_user(&snapshot, &digest, 3).await,
        LoginRecheckDecision::StaleCredentialOrSubject
    );
    sqlx::query(
        "UPDATE public.principals SET active = TRUE
         WHERE principal_type = 'user' AND ref_id = $1",
    )
    .bind(&snapshot.id)
    .execute(&pool)
    .await
    .expect("restore isolated principal");
    sqlx::query("UPDATE public.users SET active = FALSE WHERE id = $1")
        .bind(&snapshot.id)
        .execute(&pool)
        .await
        .expect("disable isolated user");
    assert_eq!(
        store.recheck_verified_user(&snapshot, &digest, 3).await,
        LoginRecheckDecision::StaleCredentialOrSubject
    );
    assert_eq!(recheck_audits(&pool, &snapshot.id).await, 0);
    assert_eq!(
        store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 2 }
    );

    cleanup_recheck_fixture(&pool, &digest, &snapshot.id).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock05_postgres_in_flight_new_lock_survives_late_verified_user() {
    let pool = test_pool().await;
    let store = PostgresSecurityStateStore::new(&pool);
    let digest = [0xB6; 32];
    let snapshot = recheck_fixture(&pool, &digest).await;
    assert_eq!(
        store.record_login_failure(&digest, 2, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );

    let mut writer = pool.begin().await.expect("begin competing lock writer");
    let until: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "UPDATE public.security_login_states
         SET failed_count = 0, failure_expires_at = NULL,
             locked_until = clock_timestamp() + INTERVAL '1 hour'
         WHERE key_digest = $1 RETURNING locked_until",
    )
    .bind(digest)
    .fetch_one(&mut *writer)
    .await
    .expect("establish competing uncommitted lock");

    {
        let pending = store.recheck_verified_user(&snapshot, &digest, 2);
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut pending)
                .await
                .is_err(),
            "recheck must not complete while the competing writer holds the row"
        );
        writer.commit().await.expect("commit competing lock");
        assert_eq!(pending.await, LoginRecheckDecision::Locked);
    }
    let actual: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT locked_until FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("read original lock deadline");
    assert_eq!(actual, until);
    assert_eq!(recheck_audits(&pool, &snapshot.id).await, 0);

    cleanup_recheck_fixture(&pool, &digest, &snapshot.id).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn lock08_postgres_recheck_lost_commit_ack_returns_unavailable_without_replay() {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::oneshot};

    let observer = test_pool().await;
    let digest = [0xB7; 32];
    let snapshot = recheck_fixture(&observer, &digest).await;
    let observer_store = PostgresSecurityStateStore::new(&observer);
    assert_eq!(
        observer_store.record_login_failure(&digest, 3, 3600).await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    assert_eq!(recheck_audits(&observer, &snapshot.id).await, 0);

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let options: PgConnectOptions = database_url.parse().expect("parse PostgreSQL test URL");
    let upstream_host = options.get_host().to_owned();
    let upstream_port = options.get_port();
    assert!(
        matches!(upstream_host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "plaintext protocol fault proxy requires an isolated loopback database"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let exercise = async {
        let fault_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .expect("connect through PostgreSQL fault proxy");
        let store = PostgresSecurityStateStore::new(&fault_pool);
        let decision = store.recheck_verified_user(&snapshot, &digest, 3).await;
        dropped_rx
            .await
            .expect("proxy must observe and withhold PostgreSQL COMMIT completion");
        assert_eq!(decision, LoginRecheckDecision::Unavailable);

        // The server committed both effects, but the client cannot confirm
        // success. An implicit replay would create a second audit event.
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&observer)
        .await
        .expect("read committed login state through independent connection");
        assert_eq!(remaining, 0);
        assert_eq!(recheck_audits(&observer, &snapshot.id).await, 1);

        // A new failure and an explicitly requested recheck can recover on
        // a healthy connection, without treating the first call as success.
        assert_eq!(
            observer_store.record_login_failure(&digest, 3, 3600).await,
            LoginFailureDecision::Recorded { count: 1 }
        );
        assert_eq!(
            store.recheck_verified_user(&snapshot, &digest, 3).await,
            LoginRecheckDecision::Cleared
        );
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest)
        .fetch_one(&observer)
        .await
        .expect("read state cleared by the new recheck");
        assert_eq!(remaining, 0);
        assert_eq!(recheck_audits(&observer, &snapshot.id).await, 2);
        fault_pool.close().await;
    };

    let proxy = commit_ack_fault_proxy(listener, &upstream_host, upstream_port, dropped_tx);
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            () = exercise => {},
            result = proxy => panic!("PostgreSQL fault proxy stopped unexpectedly: {result:?}"),
        }
    })
    .await
    .expect("recheck COMMIT acknowledgement loss and recovery must be bounded");

    cleanup_recheck_fixture(&observer, &digest, &snapshot.id).await;
    observer.close().await;
}
