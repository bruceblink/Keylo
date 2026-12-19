//! 纯 Rust 迁移计划分类测试，不连接 Redis 或 PostgreSQL。
//! 结果只包含 family、reason 和计数，不包含原 key、state 或 digest。

use chrono::{TimeZone, Utc};
use keylo::db::{init_db_pool, run_migrations};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use keylo::redis_inventory::{map_legacy_suffix, LegacyKeyMapping};
use keylo::redis_state_migration::{
    build_redis_state_migration_plan, build_redis_state_migration_plan_with_target,
    classify_mapping, MigrationClassification, MigrationPlanSummary, MigrationTargetState,
    MigrationValueKind,
};
use keylo::security_state_key::SecurityStateKey;
use redis::AsyncCommands;
use uuid::Uuid;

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
