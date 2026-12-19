//! 纯 Rust 迁移计划分类测试，不连接 Redis 或 PostgreSQL。
//! 结果只包含 family、reason 和计数，不包含原 key、state 或 digest。

use chrono::{TimeZone, Utc};
use keylo::db::{init_db_pool, run_migrations};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use keylo::redis_inventory::{map_legacy_suffix, LegacyKeyMapping};
use keylo::redis_state_migration::{
    apply_lock_state_migration, apply_oauth_state_migration, apply_rate_state_migration,
    build_redis_state_migration_plan, build_redis_state_migration_plan_with_target,
    classify_mapping, MigrationClassification, MigrationPlanSummary, MigrationTargetState,
    MigrationValueKind,
};
use keylo::security_state_key::SecurityStateKey;
use redis::AsyncCommands;
use uuid::Uuid;

type LockApplyRow = (
    i64,
    Option<chrono::DateTime<Utc>>,
    Option<chrono::DateTime<Utc>>,
    i16,
    i16,
    String,
    String,
);

#[test]
fn valid_rate_is_ready_and_negative_count_is_invalid() {
    let mapping = map_legacy_suffix("fixture", "auth:rate:source:synthetic:42");
    assert!(matches!(
        classify_mapping(
            &mapping,
            60_000,
            MigrationValueKind::Rate { count: 5 },
            MigrationTargetState::Missing,
        ),
        MigrationClassification::Ready
    ));

    let mut summary = MigrationPlanSummary::default();
    summary.record_for_family(
        mapping.family(),
        classify_mapping(
            &mapping,
            60_000,
            MigrationValueKind::Rate { count: 5 },
            MigrationTargetState::Missing,
        ),
    );
    summary.record_for_family(
        mapping.family(),
        classify_mapping(
            &mapping,
            60_000,
            MigrationValueKind::Rate { count: -1 },
            MigrationTargetState::Missing,
        ),
    );
    assert_eq!(summary.ready, 1);
    assert_eq!(summary.invalid, 1);
    assert_eq!(summary.by_reason["auth:rate:negative_rate_count"], 1);
}

#[test]
fn fail_and_lock_keep_shared_digest_but_report_separate_families() {
    let fail = map_legacy_suffix("fixture", "auth:fail:principal");
    let lock = map_legacy_suffix("fixture", "auth:lock:principal");
    let (
        LegacyKeyMapping::Lock {
            digest: fail_digest,
            ..
        },
        LegacyKeyMapping::Lock {
            digest: lock_digest,
            ..
        },
    ) = (&fail, &lock)
    else {
        panic!("expected lock mappings");
    };
    assert_eq!(fail_digest, lock_digest);

    let mut summary = MigrationPlanSummary::default();
    summary.record_for_family(
        fail.family(),
        classify_mapping(
            &fail,
            300_000,
            MigrationValueKind::FailureCount { count: 2 },
            MigrationTargetState::Missing,
        ),
    );
    summary.record_for_family(
        lock.family(),
        classify_mapping(
            &lock,
            300_000,
            MigrationValueKind::LockMarker { valid: true },
            MigrationTargetState::Matching,
        ),
    );
    assert_eq!(summary.ready, 1);
    assert_eq!(summary.already_present, 1);
    assert_eq!(summary.by_family["auth:fail"].ready, 1);
    assert_eq!(summary.by_family["auth:lock"].already_present, 1);
}

#[test]
fn oauth_requires_canonical_state_and_valid_payload() {
    let valid = map_legacy_suffix(
        "fixture",
        "oauth:state:00000000-0000-4000-8000-000000000001",
    );
    assert!(matches!(
        classify_mapping(
            &valid,
            300_000,
            MigrationValueKind::OAuth {
                version: 1,
                state_matches: true,
                payload_valid: true,
            },
            MigrationTargetState::Matching,
        ),
        MigrationClassification::AlreadyPresent
    ));
    let invalid = map_legacy_suffix("fixture", "oauth:state:not-canonical");
    let classification = classify_mapping(
        &invalid,
        300_000,
        MigrationValueKind::OAuth {
            version: 1,
            state_matches: true,
            payload_valid: true,
        },
        MigrationTargetState::Missing,
    );
    assert!(matches!(
        classification,
        MigrationClassification::Invalid {
            family: "oauth:state",
            reason: "mapping_invalid"
        }
    ));
}

#[test]
fn ttl_and_target_conflicts_are_counted_without_sensitive_values() {
    let mapping = map_legacy_suffix("fixture", "auth:rate:source:synthetic:42");
    let mut summary = MigrationPlanSummary::default();
    summary.record_for_family(
        mapping.family(),
        classify_mapping(
            &mapping,
            -1,
            MigrationValueKind::Rate { count: 1 },
            MigrationTargetState::Missing,
        ),
    );
    summary.record_for_family(
        mapping.family(),
        classify_mapping(
            &mapping,
            60_000,
            MigrationValueKind::Rate { count: 1 },
            MigrationTargetState::Legacy,
        ),
    );
    assert_eq!(summary.conflicts, 2);
    assert_eq!(summary.by_reason["auth:rate:ttl_missing_or_expired"], 1);
    assert_eq!(summary.by_reason["auth:rate:legacy_target_row"], 1);
    let serialized = serde_json::to_string(&summary).expect("serialize summary");
    assert!(!serialized.contains("synthetic"));
    assert!(!serialized.contains("00000000"));
}

#[tokio::test]
#[ignore = "requires an isolated Redis 8 fixture; run in the K1.5 Rust acceptance step"]
async fn redis_only_scanner_is_read_only_and_classifies_known_families() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let prefix = format!("keylo-migration-plan-{}", Uuid::new_v4().simple());
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    let state = Uuid::new_v4().to_string();
    let provider = OAuthProvider {
        id: "migration-plan-provider".to_owned(),
        name: "Migration plan provider".to_owned(),
        client_id: "migration-plan-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: Utc::now().naive_utc(),
        updated_at: Utc::now().naive_utc(),
    };
    let transaction = OAuthAuthorizationTransaction::new(
        state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        "migration-plan-proof",
    );
    let keys = vec![
        format!("{prefix}:auth:rate:source:fixture:42"),
        format!("{prefix}:auth:fail:principal"),
        format!("{prefix}:auth:lock:principal"),
        format!("{prefix}:oauth:state:{state}"),
        format!("{prefix}:auth:lock:invalid"),
        format!("{prefix}:auth:rate:source:bad:42"),
        format!("{prefix}:oauth:state:{}", Uuid::new_v4()),
    ];
    let values = [
        "5".to_owned(),
        "2".to_owned(),
        (Utc::now().timestamp() + 300).to_string(),
        serde_json::to_string(&transaction).expect("serialize OAuth transaction"),
        "0".to_owned(),
        "-1".to_owned(),
        serde_json::json!({"version": 99, "state": state}).to_string(),
    ];
    for (key, value) in keys.iter().zip(values.iter()) {
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(60_000)
            .query_async::<()>(&mut connection)
            .await
            .expect("seed Redis migration plan key");
    }
    let before: Vec<Option<String>> = read_values(&mut connection, &keys).await;
    let summary = build_redis_state_migration_plan(&redis_url, &prefix, 60)
        .await
        .expect("build read-only Redis migration plan");
    let after: Vec<Option<String>> = read_values(&mut connection, &keys).await;
    assert_eq!(before, after);
    assert_eq!(summary.total, 7);
    assert_eq!(summary.ready, 4);
    assert_eq!(summary.invalid, 3);
    assert_eq!(summary.by_family["auth:fail"].ready, 1);
    assert_eq!(summary.by_family["auth:lock"].ready, 1);
    assert_eq!(summary.by_family["auth:lock"].invalid, 1);
    assert_eq!(summary.by_family["oauth:state"].ready, 1);
    assert_eq!(summary.by_family["oauth:state"].invalid, 1);
    assert_eq!(summary.by_family["auth:rate"].ready, 1);
    assert_eq!(summary.by_family["auth:rate"].invalid, 1);

    let _: usize = redis::cmd("DEL")
        .arg(&keys)
        .query_async(&mut connection)
        .await
        .expect("clean Redis migration plan keys");
}

async fn read_values(
    connection: &mut redis::aio::MultiplexedConnection,
    keys: &[String],
) -> Vec<Option<String>> {
    let mut values = Vec::with_capacity(keys.len());
    for key in keys {
        values.push(connection.get(key).await.expect("read Redis value"));
    }
    values
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn redis_scanner_reads_postgres_target_metadata_without_writes() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");

    let prefix = format!("keylo-target-plan-{}", Uuid::new_v4().simple());
    let now = Utc::now().timestamp();
    let lock_deadline = now + 300;
    let lock_key = SecurityStateKey::lock(&prefix, "typed-principal").expect("lock key");
    let rate_key = SecurityStateKey::rate(&prefix, "source:legacy").expect("rate key");
    let state = Uuid::new_v4().to_string();
    let provider = OAuthProvider {
        id: "target-plan-provider".to_owned(),
        name: "Target plan provider".to_owned(),
        client_id: "target-plan-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: Utc::now().naive_utc(),
        updated_at: Utc::now().naive_utc(),
    };
    let transaction = OAuthAuthorizationTransaction::new(
        state.clone(),
        now + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        "target-plan-proof",
    );
    let oauth_key = SecurityStateKey::oauth(&prefix, &state).expect("OAuth key");
    let lock_until = Utc
        .timestamp_opt(lock_deadline, 0)
        .single()
        .expect("lock deadline");
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, locked_until, key_version, key_family,
              key_namespace, key_logical_key)
         VALUES ($1, 0, $2, 1, 2, $3, $4)",
    )
    .bind(lock_key.digest())
    .bind(lock_until)
    .bind(&prefix)
    .bind("typed-principal")
    .execute(&pool)
    .await
    .expect("seed typed lock target");
    let bucket_start = Utc
        .timestamp_opt(42 * 60, 0)
        .single()
        .expect("rate bucket start");
    let bucket_expires = Utc
        .timestamp_opt(43 * 60, 0)
        .single()
        .expect("rate bucket expiry");
    sqlx::query(
        "INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, \"count\", expires_at)
         VALUES ('source', $1, $2, 5, $3)",
    )
    .bind(rate_key.digest())
    .bind(bucket_start)
    .bind(bucket_expires)
    .execute(&pool)
    .await
    .expect("seed legacy rate target");
    sqlx::query(
        "INSERT INTO public.oauth_authorization_transactions
             (state, transaction, expires_at, state_digest, state_key_version,
              state_key_family, state_key_namespace, state_key_logical_key)
         VALUES ($1, $2, $3, $4, 1, 3, $5, $1)",
    )
    .bind(&state)
    .bind(serde_json::to_value(&transaction).expect("serialize target transaction"))
    .bind(
        Utc.timestamp_opt(transaction.expires_at(), 0)
            .single()
            .unwrap(),
    )
    .bind(oauth_key.digest())
    .bind(&prefix)
    .execute(&pool)
    .await
    .expect("seed typed OAuth target");

    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    let keys = vec![
        format!("{prefix}:auth:rate:source:legacy:42"),
        format!("{prefix}:auth:rate:source:bad:42"),
        format!("{prefix}:auth:lock:typed-principal"),
        format!("{prefix}:oauth:state:{state}"),
    ];
    let values = [
        "5".to_owned(),
        "bad".to_owned(),
        lock_deadline.to_string(),
        serde_json::to_string(&transaction).expect("serialize Redis transaction"),
    ];
    for (key, value) in keys.iter().zip(values.iter()) {
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(60_000)
            .query_async::<()>(&mut connection)
            .await
            .expect("seed Redis target plan key");
    }
    let before_values = read_values(&mut connection, &keys).await;
    let before_rate: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.security_rate_buckets")
        .fetch_one(&pool)
        .await
        .expect("count rate rows before plan");
    let before_lock: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.security_login_states")
        .fetch_one(&pool)
        .await
        .expect("count lock rows before plan");
    let before_oauth: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.oauth_authorization_transactions")
            .fetch_one(&pool)
            .await
            .expect("count OAuth rows before plan");
    let summary = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("build target-aware read-only plan");
    assert_eq!(summary.ready, 0);
    assert_eq!(summary.already_present, 2);
    assert_eq!(summary.conflicts, 1);
    assert_eq!(summary.invalid, 1);
    assert_eq!(summary.by_reason["auth:rate:legacy_target_row"], 1);
    assert_eq!(summary.by_reason["auth:rate:invalid_rate_count"], 1);
    assert_eq!(summary.by_family["auth:lock"].already_present, 1);
    assert_eq!(summary.by_family["oauth:state"].already_present, 1);
    assert_eq!(before_values, read_values(&mut connection, &keys).await);
    let after_rate: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.security_rate_buckets")
        .fetch_one(&pool)
        .await
        .expect("count rate rows after plan");
    let after_lock: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.security_login_states")
        .fetch_one(&pool)
        .await
        .expect("count lock rows after plan");
    let after_oauth: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.oauth_authorization_transactions")
            .fetch_one(&pool)
            .await
            .expect("count OAuth rows after plan");
    assert_eq!(
        (after_rate, after_lock, after_oauth),
        (before_rate, before_lock, before_oauth)
    );

    let _: usize = redis::cmd("DEL")
        .arg(&keys)
        .query_async(&mut connection)
        .await
        .expect("clean Redis target plan keys");
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(&state)
        .execute(&pool)
        .await
        .expect("clean OAuth target");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(lock_key.digest())
        .execute(&pool)
        .await
        .expect("clean lock target");
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_digest = $1")
        .bind(rate_key.digest())
        .execute(&pool)
        .await
        .expect("clean rate target");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn oauth_apply_requires_expected_plan_and_keeps_redis_state() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    let prefix = format!("keylo-oauth-apply-{}", Uuid::new_v4().simple());
    let state = Uuid::new_v4().to_string();
    let provider = OAuthProvider {
        id: "oauth-apply-provider".to_owned(),
        name: "OAuth apply provider".to_owned(),
        client_id: "oauth-apply-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: Utc::now().naive_utc(),
        updated_at: Utc::now().naive_utc(),
    };
    let transaction = OAuthAuthorizationTransaction::new(
        state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        "oauth-apply-proof",
    );
    let key = format!("{prefix}:oauth:state:{state}");
    let value = serde_json::to_string(&transaction).expect("serialize apply transaction");
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    redis::cmd("SET")
        .arg(&key)
        .arg(&value)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed OAuth apply key");
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read expected OAuth plan");
    assert_eq!(expected.ready, 1);
    let before_value: Option<String> = connection
        .get(&key)
        .await
        .expect("read Redis before dry run");
    let before_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("count OAuth rows before apply");
    let dry_run = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("run OAuth dry run");
    assert_eq!(dry_run, expected);
    assert_eq!(before_rows, 0);
    assert_eq!(
        connection.get::<_, Option<String>>(&key).await.unwrap(),
        before_value
    );

    let applied = apply_oauth_state_migration(&redis_url, &pool, &prefix, 60, &expected)
        .await
        .expect("apply OAuth state plan");
    assert_eq!(applied.already_present, 1);
    let metadata: (i16, i16, String, String, Vec<u8>) = sqlx::query_as(
        "SELECT state_key_version, state_key_family, state_key_namespace,
                state_key_logical_key, state_digest
         FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read applied OAuth metadata");
    let expected_digest = SecurityStateKey::oauth(&prefix, &state).unwrap();
    assert_eq!(metadata.0, 1);
    assert_eq!(metadata.1, 3);
    assert_eq!(metadata.2, prefix);
    assert_eq!(metadata.3, state);
    assert_eq!(metadata.4, expected_digest.digest());
    assert_eq!(
        connection.get::<_, Option<String>>(&key).await.unwrap(),
        before_value
    );

    let expected_after =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
            .await
            .expect("read idempotent OAuth plan");
    let repeated = apply_oauth_state_migration(&redis_url, &pool, &prefix, 60, &expected_after)
        .await
        .expect("repeat OAuth apply");
    assert_eq!(repeated.already_present, 1);
    let rows_after: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("count OAuth rows after repeat");
    assert_eq!(rows_after, 1);

    let _: usize = redis::cmd("DEL")
        .arg(&key)
        .query_async(&mut connection)
        .await
        .expect("clean OAuth apply key");
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(&state)
        .execute(&pool)
        .await
        .expect("clean OAuth apply row");

    let conflict_prefix = format!("keylo-oauth-conflict-{}", Uuid::new_v4().simple());
    let conflict_state = Uuid::new_v4().to_string();
    let conflict_transaction = OAuthAuthorizationTransaction::new(
        conflict_state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        "oauth-conflict-proof",
    );
    let conflict_key = format!("{conflict_prefix}:oauth:state:{conflict_state}");
    let conflict_value =
        serde_json::to_string(&conflict_transaction).expect("serialize conflict transaction");
    redis::cmd("SET")
        .arg(&conflict_key)
        .arg(&conflict_value)
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed conflict OAuth key");
    sqlx::query(
        "INSERT INTO public.oauth_authorization_transactions
             (state, transaction, expires_at)
         VALUES ($1, $2, $3)",
    )
    .bind(&conflict_state)
    .bind(serde_json::to_value(&conflict_transaction).expect("serialize conflict row"))
    .bind(
        Utc.timestamp_opt(conflict_transaction.expires_at(), 0)
            .single()
            .expect("conflict expiry"),
    )
    .execute(&pool)
    .await
    .expect("seed legacy conflict row");
    let conflict_expected =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict plan");
    let conflict_before: Option<String> = connection
        .get(&conflict_key)
        .await
        .expect("read conflict Redis value");
    assert!(apply_oauth_state_migration(
        &redis_url,
        &pool,
        &conflict_prefix,
        60,
        &conflict_expected
    )
    .await
    .is_err());
    let conflict_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&conflict_state)
    .fetch_one(&pool)
    .await
    .expect("count conflict row");
    assert_eq!(conflict_rows, 1);
    assert_eq!(
        connection
            .get::<_, Option<String>>(&conflict_key)
            .await
            .expect("read conflict Redis after apply"),
        conflict_before
    );
    let _: usize = redis::cmd("DEL")
        .arg(&conflict_key)
        .query_async(&mut connection)
        .await
        .expect("clean conflict Redis key");
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(&conflict_state)
        .execute(&pool)
        .await
        .expect("clean conflict row");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn rate_apply_preserves_ttl_and_rejects_legacy_target() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    let prefix = format!("keylo-rate-apply-{}", Uuid::new_v4().simple());
    let logical = "source:apply";
    let rate_key = SecurityStateKey::rate(&prefix, logical).expect("rate key");
    let redis_key = format!("{prefix}:auth:rate:{logical}:42");
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    redis::cmd("SET")
        .arg(&redis_key)
        .arg("5")
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed rate apply key");
    let before_value: Option<String> = connection.get(&redis_key).await.expect("read rate before");
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read rate apply plan");
    assert_eq!(expected.ready, 1);
    let applied = apply_rate_state_migration(&redis_url, &pool, &prefix, 60, &expected)
        .await
        .expect("apply rate state");
    assert_eq!(applied.already_present, 1);
    let row: (i64, chrono::DateTime<Utc>, i16, i16, String, String) = sqlx::query_as(
        "SELECT \"count\", expires_at, key_version, key_family,
                key_namespace, key_logical_key
         FROM public.security_rate_buckets WHERE key_digest = $1",
    )
    .bind(rate_key.digest())
    .fetch_one(&pool)
    .await
    .expect("read applied rate row");
    assert_eq!(row.0, 5);
    assert_eq!(row.2, 1);
    assert_eq!(row.3, 1);
    assert_eq!(row.4, prefix);
    assert_eq!(row.5, logical);
    assert!(row.1 > Utc.timestamp_opt(42 * 60, 0).unwrap());
    assert_eq!(
        connection
            .get::<_, Option<String>>(&redis_key)
            .await
            .unwrap(),
        before_value
    );
    let expected_after =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
            .await
            .expect("read repeated rate plan");
    let repeated = apply_rate_state_migration(&redis_url, &pool, &prefix, 60, &expected_after)
        .await
        .expect("repeat rate apply");
    assert_eq!(repeated.already_present, 1);
    let row_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_rate_buckets WHERE key_digest = $1",
    )
    .bind(rate_key.digest())
    .fetch_one(&pool)
    .await
    .expect("count repeated rate rows");
    assert_eq!(row_count, 1);

    let conflict_prefix = format!("keylo-rate-conflict-{}", Uuid::new_v4().simple());
    let conflict_logical = "source:conflict";
    let conflict_key =
        SecurityStateKey::rate(&conflict_prefix, conflict_logical).expect("conflict rate key");
    let conflict_redis_key = format!("{conflict_prefix}:auth:rate:{conflict_logical}:42");
    redis::cmd("SET")
        .arg(&conflict_redis_key)
        .arg("3")
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed conflict rate key");
    sqlx::query(
        "INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, \"count\", expires_at)
         VALUES ('source', $1, $2, 3, $3)",
    )
    .bind(conflict_key.digest())
    .bind(Utc.timestamp_opt(42 * 60, 0).unwrap())
    .bind(Utc.timestamp_opt(43 * 60, 0).unwrap())
    .execute(&pool)
    .await
    .expect("seed legacy rate row");
    let conflict_expected =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict rate plan");
    assert!(apply_rate_state_migration(
        &redis_url,
        &pool,
        &conflict_prefix,
        60,
        &conflict_expected
    )
    .await
    .is_err());
    let conflict_metadata: (Option<i16>, Option<i16>) = sqlx::query_as(
        "SELECT key_version, key_family FROM public.security_rate_buckets WHERE key_digest = $1",
    )
    .bind(conflict_key.digest())
    .fetch_one(&pool)
    .await
    .expect("read unchanged legacy rate metadata");
    assert_eq!(conflict_metadata, (None, None));
    assert_eq!(
        connection
            .get::<_, Option<String>>(&conflict_redis_key)
            .await
            .unwrap(),
        Some("3".to_owned())
    );

    let _: usize = redis::cmd("DEL")
        .arg(&[redis_key, conflict_redis_key])
        .query_async(&mut connection)
        .await
        .expect("clean rate apply keys");
    sqlx::query(
        "DELETE FROM public.security_rate_buckets WHERE key_digest = $1 OR key_digest = $2",
    )
    .bind(rate_key.digest())
    .bind(conflict_key.digest())
    .execute(&pool)
    .await
    .expect("clean rate apply rows");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires isolated Redis 8 and PostgreSQL 17 fixtures"]
async fn lock_apply_merges_fail_and_lock_and_is_idempotent() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL fixture");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    let prefix = format!("keylo-lock-apply-{}", Uuid::new_v4().simple());
    let principal = "merged-principal";
    let lock_key = SecurityStateKey::lock(&prefix, principal).expect("lock key");
    let fail_redis_key = format!("{prefix}:auth:fail:{principal}");
    let lock_redis_key = format!("{prefix}:auth:lock:{principal}");
    let lock_deadline = Utc::now().timestamp() + 300;
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");
    for (key, value) in [
        (&fail_redis_key, "2".to_owned()),
        (&lock_redis_key, lock_deadline.to_string()),
    ] {
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(60_000)
            .query_async::<()>(&mut connection)
            .await
            .expect("seed lock apply key");
    }
    let before_fail: Option<String> = connection.get(&fail_redis_key).await.unwrap();
    let before_lock: Option<String> = connection.get(&lock_redis_key).await.unwrap();
    let expected = build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
        .await
        .expect("read lock apply plan");
    assert_eq!(expected.ready, 2);
    let applied = apply_lock_state_migration(&redis_url, &pool, &prefix, &expected)
        .await
        .expect("apply merged lock state");
    assert_eq!(applied.already_present, 2);
    let row: LockApplyRow = sqlx::query_as(
        "SELECT failed_count, failure_expires_at, locked_until,
                key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(lock_key.digest())
    .fetch_one(&pool)
    .await
    .expect("read merged lock row");
    assert_eq!(row.0, 2);
    assert!(row.1.is_some());
    assert_eq!(row.2.unwrap().timestamp(), lock_deadline);
    assert_eq!(row.3, 1);
    assert_eq!(row.4, 2);
    assert_eq!(row.5, prefix);
    assert_eq!(row.6, principal);
    assert_eq!(
        connection
            .get::<_, Option<String>>(&fail_redis_key)
            .await
            .unwrap(),
        before_fail
    );
    assert_eq!(
        connection
            .get::<_, Option<String>>(&lock_redis_key)
            .await
            .unwrap(),
        before_lock
    );
    let expected_after =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &prefix, 60)
            .await
            .expect("read repeated lock plan");
    let repeated = apply_lock_state_migration(&redis_url, &pool, &prefix, &expected_after)
        .await
        .expect("repeat lock apply");
    assert_eq!(repeated.already_present, 2);
    let row_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(lock_key.digest())
    .fetch_one(&pool)
    .await
    .expect("count repeated lock rows");
    assert_eq!(row_count, 1);

    let _: usize = redis::cmd("DEL")
        .arg(&[fail_redis_key, lock_redis_key])
        .query_async(&mut connection)
        .await
        .expect("clean lock apply keys");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(lock_key.digest())
        .execute(&pool)
        .await
        .expect("clean lock apply row");

    let conflict_prefix = format!("keylo-lock-conflict-{}", Uuid::new_v4().simple());
    let conflict_principal = "legacy-principal";
    let conflict_key =
        SecurityStateKey::lock(&conflict_prefix, conflict_principal).expect("conflict lock key");
    let conflict_fail = format!("{conflict_prefix}:auth:fail:{conflict_principal}");
    let conflict_lock = format!("{conflict_prefix}:auth:lock:{conflict_principal}");
    redis::cmd("SET")
        .arg(&conflict_fail)
        .arg("1")
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed conflict failure key");
    redis::cmd("SET")
        .arg(&conflict_lock)
        .arg((Utc::now().timestamp() + 300).to_string())
        .arg("PX")
        .arg(60_000)
        .query_async::<()>(&mut connection)
        .await
        .expect("seed conflict lock key");
    sqlx::query(
        "INSERT INTO public.security_login_states (key_digest, failed_count)
         VALUES ($1, 1)",
    )
    .bind(conflict_key.digest())
    .execute(&pool)
    .await
    .expect("seed legacy lock row");
    let conflict_expected =
        build_redis_state_migration_plan_with_target(&redis_url, &pool, &conflict_prefix, 60)
            .await
            .expect("read conflict lock plan");
    assert!(
        apply_lock_state_migration(&redis_url, &pool, &conflict_prefix, &conflict_expected)
            .await
            .is_err()
    );
    let conflict_metadata: (Option<i16>, Option<i16>) = sqlx::query_as(
        "SELECT key_version, key_family FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(conflict_key.digest())
    .fetch_one(&pool)
    .await
    .expect("read unchanged legacy lock metadata");
    assert_eq!(conflict_metadata, (None, None));
    let _: usize = redis::cmd("DEL")
        .arg(&[conflict_fail, conflict_lock])
        .query_async(&mut connection)
        .await
        .expect("clean conflict lock keys");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(conflict_key.digest())
        .execute(&pool)
        .await
        .expect("clean legacy lock row");
    pool.close().await;
}
