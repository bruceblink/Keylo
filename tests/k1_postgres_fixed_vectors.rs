use chrono::{DateTime, TimeZone, Utc};
use keylo::db::{
    init_db_pool, run_migrations, LoginClearDecision, LoginFailureDecision, LoginLockDecision,
    LoginRecheckDecision, PostgresSecurityStateStore, RateDecision, RatePairDecision,
    SequentialRateDecision,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::OnceLock;

const VECTOR_FIXTURE: &str = include_str!("../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json");
const RECHECK_PASSWORD: &str = "K1.2-Fixed-Vector-Password-42!";

/// 读取固定向量，避免测试只维护一份与设计文件脱离的编号列表。
fn vector_case(id: &str) -> Value {
    let fixture: Value = serde_json::from_str(VECTOR_FIXTURE).expect("valid K1 vector JSON");
    fixture["cases"]
        .as_array()
        .expect("vector cases array")
        .iter()
        .find(|case| case["id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("missing fixed vector {id}"))
}

fn vector_step(case: &Value, index: usize) -> &Value {
    &case["steps"].as_array().expect("vector steps array")[index]
}

fn number(value: &Value, path: &str) -> i64 {
    value[path]
        .as_i64()
        .unwrap_or_else(|| panic!("vector field {path} must be an integer"))
}

fn at(unix_seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(unix_seconds, 0)
        .single()
        .unwrap_or_else(|| panic!("invalid fixture time {unix_seconds}"))
}

fn digest(label: &str) -> [u8; 32] {
    static RUN_ID: OnceLock<String> = OnceLock::new();
    let run_id = RUN_ID.get_or_init(|| uuid::Uuid::new_v4().simple().to_string());
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(run_id.as_bytes());
    hasher.finalize().into()
}

fn assert_fixture_ids(domain: &str, expected: &[&str]) {
    let fixture: Value = serde_json::from_str(VECTOR_FIXTURE).expect("valid K1 vector JSON");
    let mut actual = fixture["cases"]
        .as_array()
        .expect("vector cases array")
        .iter()
        .filter(|case| case["domain"] == domain)
        .filter_map(|case| case["id"].as_str())
        .collect::<Vec<_>>();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected, "fixed vector fixture domain changed");
}

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to isolated PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    pool
}

async fn cleanup(pool: &PgPool, key_digest: &[u8; 32]) {
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_digest = $1")
        .bind(key_digest)
        .execute(pool)
        .await
        .expect("clean fixed-vector rate state");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(key_digest)
        .execute(pool)
        .await
        .expect("clean fixed-vector login state");
}

async fn seed_rate(
    pool: &PgPool,
    scope: &str,
    key_digest: &[u8; 32],
    bucket_index: i64,
    window_seconds: i64,
    count: i64,
) {
    let bucket_start = at(bucket_index * window_seconds);
    let expires_at = at((bucket_index + 1) * window_seconds);
    sqlx::query(
        "INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, \"count\", expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $6)",
    )
    .bind(scope)
    .bind(key_digest)
    .bind(bucket_start)
    .bind(count)
    .bind(expires_at)
    .bind(at(0))
    .execute(pool)
    .await
    .expect("seed fixed-vector rate bucket");
}

async fn rate_count(pool: &PgPool, key_digest: &[u8; 32]) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(\"count\"), 0)::BIGINT
         FROM public.security_rate_buckets WHERE key_digest = $1",
    )
    .bind(key_digest)
    .fetch_one(pool)
    .await
    .expect("read fixed-vector rate count")
}

async fn seed_login(
    pool: &PgPool,
    key_digest: &[u8; 32],
    failed_count: i64,
    failure_expires_at: Option<i64>,
    locked_until: Option<i64>,
) {
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, failure_expires_at, locked_until, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $5)",
    )
    .bind(key_digest)
    .bind(failed_count)
    .bind(failure_expires_at.map(at))
    .bind(locked_until.map(at))
    .bind(at(0))
    .execute(pool)
    .await
    .expect("seed fixed-vector login state");
}

async fn login_state(
    pool: &PgPool,
    key_digest: &[u8; 32],
) -> Option<(i64, Option<DateTime<Utc>>, Option<DateTime<Utc>>)> {
    sqlx::query_as(
        "SELECT failed_count, failure_expires_at, locked_until
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(key_digest)
    .fetch_optional(pool)
    .await
    .expect("read fixed-vector login state")
}

fn assert_rate(result: RateDecision, expected_count: i64, exhausted: bool) {
    let expected = if exhausted {
        RateDecision::Exhausted {
            count: expected_count,
        }
    } else {
        RateDecision::Allowed {
            count: expected_count,
        }
    };
    assert_eq!(result, expected);
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 Rust acceptance step"]
async fn k12_fixed_vector_rate_matrix_uses_real_postgresql() {
    assert_fixture_ids(
        "rate",
        &[
            "RATE-01", "RATE-02", "RATE-03", "RATE-04", "RATE-05", "RATE-06", "RATE-07", "RATE-08",
            "RATE-09",
        ],
    );
    let pool = test_pool().await;

    let case = vector_case("RATE-01");
    let key = digest("RATE-01/source-A");
    cleanup(&pool, &key).await;
    for (index, expected_exhausted) in [false, false, true, false].into_iter().enumerate() {
        let step = vector_step(&case, index);
        let store =
            PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
        assert_rate(
            store
                .consume_rate(
                    "source",
                    &key,
                    number(step, "window"),
                    number(step, "limit"),
                )
                .await,
            number(&step["expect"], "count"),
            expected_exhausted,
        );
    }
    cleanup(&pool, &key).await;

    let case = vector_case("RATE-02");
    let first = digest("RATE-02/source-A");
    let second = digest("RATE-02/source-B");
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;
    seed_rate(&pool, "source", &first, 2, 60, 2).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_rate(
        store
            .consume_rate(
                "source",
                &second,
                number(step, "window"),
                number(step, "limit"),
            )
            .await,
        number(&step["expect"], "count"),
        false,
    );
    let step = vector_step(&case, 1);
    assert_rate(
        store
            .consume_rate(
                "source",
                &first,
                number(step, "window"),
                number(step, "limit"),
            )
            .await,
        number(&step["expect"], "count"),
        true,
    );
    cleanup(&pool, &first).await;
    cleanup(&pool, &second).await;

    let case = vector_case("RATE-03");
    let account = digest("RATE-03/account-A");
    let source = digest("RATE-03/source-A");
    cleanup(&pool, &account).await;
    cleanup(&pool, &source).await;
    seed_rate(&pool, "principal", &account, 2, 60, 2).await;
    seed_rate(&pool, "source", &source, 2, 60, 0).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store
            .consume_rate_pair(
                "principal",
                &account,
                number(&step["a"], "limit"),
                "source",
                &source,
                number(&step["b"], "limit"),
                number(step, "window"),
            )
            .await,
        RatePairDecision::Exhausted {
            count_a: number(&step["expect"], "count_a"),
            count_b: number(&step["expect"], "count_b"),
        }
    );
    cleanup(&pool, &account).await;
    cleanup(&pool, &source).await;

    let case = vector_case("RATE-04");
    let source = digest("RATE-04/source-A");
    let account = digest("RATE-04/account-A");
    cleanup(&pool, &source).await;
    cleanup(&pool, &account).await;
    seed_rate(&pool, "source", &source, 2, 60, 5).await;
    seed_rate(&pool, "principal", &account, 2, 60, 0).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store
            .consume_rate_sequential(
                "source",
                &source,
                number(&step["a"], "limit"),
                "principal",
                &account,
                number(&step["b"], "limit"),
                number(step, "window"),
            )
            .await,
        SequentialRateDecision::Exhausted {
            count_a: number(&step["expect"], "count_a"),
            count_b: None,
        }
    );
    assert_eq!(rate_count(&pool, &account).await, 0);
    cleanup(&pool, &source).await;
    cleanup(&pool, &account).await;

    let case = vector_case("RATE-07");
    let key = digest("RATE-07/account-A");
    cleanup(&pool, &key).await;
    let pool_b = test_pool().await;
    let parallel = &case["parallel"];
    let window = number(parallel, "window");
    let limit = number(parallel, "limit");
    let now = at(number(parallel, "time"));
    let store_a = PostgresSecurityStateStore::new_with_fixed_time(&pool, now);
    let store_b = PostgresSecurityStateStore::new_with_fixed_time(&pool_b, now);
    let (first, second, third, fourth, fifth) = tokio::join!(
        store_a.consume_rate("principal", &key, window, limit),
        store_b.consume_rate("principal", &key, window, limit),
        store_a.consume_rate("principal", &key, window, limit),
        store_b.consume_rate("principal", &key, window, limit),
        store_a.consume_rate("principal", &key, window, limit),
    );
    let results = [first, second, third, fourth, fifth];
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, RateDecision::Allowed { .. }))
            .count(),
        number(&case["expect"], "allowed") as usize
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, RateDecision::Exhausted { .. }))
            .count(),
        number(&case["expect"], "exhausted") as usize
    );
    assert_eq!(
        rate_count(&pool, &key).await,
        number(&case["expect"], "final_count")
    );
    assert!(results
        .iter()
        .all(|result| !matches!(result, RateDecision::Unavailable)));
    cleanup(&pool, &key).await;
    pool_b.close().await;

    let case = vector_case("RATE-08");
    let invalid = digest("RATE-08/invalid");
    let overflow = digest("RATE-08/overflow");
    cleanup(&pool, &invalid).await;
    cleanup(&pool, &overflow).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store
            .consume_rate(
                "source",
                &invalid,
                number(step, "window"),
                number(step, "limit")
            )
            .await,
        RateDecision::Unavailable
    );
    let step = vector_step(&case, 1);
    assert_eq!(
        store
            .consume_rate(
                "source",
                &invalid,
                number(step, "window"),
                number(step, "limit")
            )
            .await,
        RateDecision::Unavailable
    );
    let step = vector_step(&case, 2);
    seed_rate(
        &pool,
        "source",
        &overflow,
        2,
        number(step, "window"),
        i64::MAX,
    )
    .await;
    assert_eq!(
        store
            .consume_rate(
                "source",
                &overflow,
                number(step, "window"),
                number(step, "limit")
            )
            .await,
        RateDecision::Unavailable
    );
    assert_eq!(rate_count(&pool, &overflow).await, i64::MAX);
    assert_eq!(rate_count(&pool, &invalid).await, 0);
    cleanup(&pool, &invalid).await;
    cleanup(&pool, &overflow).await;

    let case = vector_case("RATE-09");
    let key = digest("RATE-09/introspect:source-A");
    cleanup(&pool, &key).await;
    seed_rate(&pool, "source", &key, 2, 60, 59).await;
    let first = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(first, "time")));
    assert_rate(
        store
            .consume_rate(
                "source",
                &key,
                number(first, "window"),
                number(first, "limit"),
            )
            .await,
        number(&first["expect"], "count"),
        false,
    );
    let second = vector_step(&case, 1);
    assert_rate(
        store
            .consume_rate(
                "source",
                &key,
                number(second, "window"),
                number(second, "limit"),
            )
            .await,
        number(&second["expect"], "count"),
        true,
    );
    cleanup(&pool, &key).await;

    // RATE-05 and the confirmed-rollback half of RATE-06 use real connections.
    let unavailable_pool = test_pool().await;
    let unavailable_store = PostgresSecurityStateStore::new_with_fixed_time(
        &unavailable_pool,
        at(number(vector_step(&vector_case("RATE-05"), 0), "time")),
    );
    unavailable_pool.close().await;
    assert_eq!(
        unavailable_store
            .consume_rate("source", &digest("RATE-05/source-A"), 60, 2)
            .await,
        RateDecision::Unavailable
    );

    let rollback_pool = test_pool().await;
    let first = digest("RATE-06/account-A");
    let second = digest("RATE-06/source-A");
    cleanup(&rollback_pool, &first).await;
    cleanup(&rollback_pool, &second).await;
    seed_rate(&rollback_pool, "source", &second, 2, 60, 0).await;
    let mut blocker = rollback_pool.begin().await.expect("begin rollback blocker");
    sqlx::query(
        "SELECT 1 FROM public.security_rate_buckets
         WHERE scope = 'source' AND key_digest = $1 AND bucket_start = $2 FOR UPDATE",
    )
    .bind(second)
    .bind(at(120))
    .fetch_one(&mut *blocker)
    .await
    .expect("hold second fixed bucket lock");
    let store = PostgresSecurityStateStore::new_with_fixed_time(&rollback_pool, at(150));
    assert_eq!(
        store
            .consume_rate_pair("principal", &first, 2, "source", &second, 5, 60)
            .await,
        RatePairDecision::Unavailable
    );
    assert_eq!(rate_count(&rollback_pool, &first).await, 0);
    assert_eq!(rate_count(&rollback_pool, &second).await, 0);
    blocker.rollback().await.expect("release rollback blocker");
    cleanup(&rollback_pool, &first).await;
    cleanup(&rollback_pool, &second).await;
    rollback_pool.close().await;
    pool.close().await;
}

async fn recheck_fixture(pool: &PgPool, key_digest: &[u8; 32]) -> keylo::models::User {
    cleanup(pool, key_digest).await;
    let username = format!("k12-fixed-vector-{}", uuid::Uuid::new_v4().simple());
    let email = format!("{username}@example.invalid");
    keylo::db::create_user(pool, &username, &email, Some(RECHECK_PASSWORD))
        .await
        .expect("create fixed-vector human account");
    keylo::db::validate_user_credentials(pool, &username, RECHECK_PASSWORD)
        .await
        .expect("verify fixed-vector password")
        .expect("fixed-vector credential is valid")
}

async fn cleanup_recheck(pool: &PgPool, key_digest: &[u8; 32], user_id: &str) {
    cleanup(pool, key_digest).await;
    assert!(keylo::db::delete_user(pool, user_id, Some(user_id))
        .await
        .expect("delete fixed-vector human account"));
    sqlx::query("DELETE FROM public.audit_logs WHERE actor = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("delete fixed-vector audit rows");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 Rust acceptance step"]
async fn k12_fixed_vector_lock_matrix_uses_real_postgresql() {
    assert_fixture_ids(
        "lock",
        &[
            "LOCK-01", "LOCK-02", "LOCK-03", "LOCK-04", "LOCK-05", "LOCK-06", "LOCK-07", "LOCK-08",
        ],
    );
    let pool = test_pool().await;

    let case = vector_case("LOCK-01");
    let key = digest("LOCK-01/principal-A");
    cleanup(&pool, &key).await;
    let first = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(first, "time")));
    assert_eq!(
        store
            .record_login_failure(&key, number(first, "threshold"), number(first, "ttl"),)
            .await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    let second = vector_step(&case, 1);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(second, "time")));
    assert_eq!(
        store
            .record_login_failure(&key, number(second, "threshold"), number(second, "ttl"),)
            .await,
        LoginFailureDecision::Locked
    );
    for index in [2_usize, 3] {
        let step = vector_step(&case, index);
        let store =
            PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
        assert_eq!(
            store.check_login_lock(&key).await,
            if index == 2 {
                LoginLockDecision::Locked
            } else {
                LoginLockDecision::Unlocked
            }
        );
    }
    let last = vector_step(&case, 4);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(last, "time")));
    assert_eq!(
        store
            .record_login_failure(&key, number(last, "threshold"), number(last, "ttl"))
            .await,
        LoginFailureDecision::Recorded { count: 1 }
    );
    cleanup(&pool, &key).await;

    let case = vector_case("LOCK-02");
    let key = digest("LOCK-02/principal-A");
    cleanup(&pool, &key).await;
    seed_login(&pool, &key, 1, Some(130), None).await;
    for (index, expected_count) in [(0_usize, 2_i64), (1, 1)] {
        let step = vector_step(&case, index);
        let store =
            PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
        assert_eq!(
            store
                .record_login_failure(&key, number(step, "threshold"), number(step, "ttl"),)
                .await,
            LoginFailureDecision::Recorded {
                count: expected_count,
            }
        );
    }
    cleanup(&pool, &key).await;

    let case = vector_case("LOCK-03");
    let key = digest("LOCK-03/principal-A");
    cleanup(&pool, &key).await;
    seed_login(&pool, &key, 0, None, Some(140)).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store
            .record_login_failure(&key, number(step, "threshold"), number(step, "ttl"))
            .await,
        LoginFailureDecision::Locked
    );
    let step = vector_step(&case, 1);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store.clear_login_failures(&key).await,
        LoginClearDecision::Locked
    );
    assert!(login_state(&pool, &key).await.is_some());
    cleanup(&pool, &key).await;

    let case = vector_case("LOCK-04");
    let key = digest("LOCK-04/principal-A");
    let snapshot = recheck_fixture(&pool, &key).await;
    seed_login(&pool, &key, 1, Some(130), None).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store.recheck_verified_user(&snapshot, &key, 2).await,
        LoginRecheckDecision::Cleared
    );
    assert!(login_state(&pool, &key).await.is_none());
    cleanup_recheck(&pool, &key, &snapshot.id).await;

    let case = vector_case("LOCK-05");
    let key = digest("LOCK-05/principal-A");
    let snapshot = recheck_fixture(&pool, &key).await;
    seed_login(&pool, &key, 1, Some(130), None).await;
    keylo::db::update_user(
        &pool,
        &snapshot.id,
        None,
        None,
        Some("K1.2-Fixed-Vector-Replacement-84!"),
        None,
        Some(&snapshot.id),
    )
    .await
    .expect("update fixed-vector password")
    .expect("fixed-vector user still exists");
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(login_state(&pool, &key).await.unwrap().0, 1);
    assert_eq!(
        store.recheck_verified_user(&snapshot, &key, 2).await,
        LoginRecheckDecision::StaleCredentialOrSubject
    );
    assert_eq!(login_state(&pool, &key).await.unwrap().0, 1);
    cleanup_recheck(&pool, &key, &snapshot.id).await;

    let case = vector_case("LOCK-06");
    let key = digest("LOCK-06/principal-A");
    let snapshot = recheck_fixture(&pool, &key).await;
    seed_login(&pool, &key, 2, Some(130), None).await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(number(step, "time")));
    assert_eq!(
        store
            .recheck_verified_user(&snapshot, &key, step["threshold"].as_i64().unwrap_or(2),)
            .await,
        LoginRecheckDecision::Locked
    );
    let state = login_state(&pool, &key)
        .await
        .expect("threshold state preserved");
    assert_eq!(state.0, 2);
    assert!(state.2.is_none());
    cleanup_recheck(&pool, &key, &snapshot.id).await;

    vector_case("LOCK-07");
    let key = digest("LOCK-07/principal-A");
    let snapshot = recheck_fixture(&pool, &key).await;
    seed_login(&pool, &key, 1, Some(130), None).await;
    let store_a = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(110));
    assert_eq!(
        store_a.record_login_failure(&key, 2, 30).await,
        LoginFailureDecision::Locked
    );
    let store_b = PostgresSecurityStateStore::new_with_fixed_time(&pool, at(111));
    assert_eq!(
        store_b.recheck_verified_user(&snapshot, &key, 2).await,
        LoginRecheckDecision::Locked
    );
    let locked_until: DateTime<Utc> = sqlx::query_scalar(
        "SELECT locked_until FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(key)
    .fetch_one(&pool)
    .await
    .expect("read fixed-vector lock deadline");
    assert_eq!(locked_until, at(140));
    cleanup_recheck(&pool, &key, &snapshot.id).await;

    let case = vector_case("LOCK-08");
    let key = digest("LOCK-08/principal-A");
    let unavailable_pool = test_pool().await;
    let step = vector_step(&case, 0);
    let store = PostgresSecurityStateStore::new_with_fixed_time(
        &unavailable_pool,
        at(number(step, "time")),
    );
    unavailable_pool.close().await;
    assert_eq!(
        store.check_login_lock(&key).await,
        LoginLockDecision::Unavailable
    );
    pool.close().await;
}
