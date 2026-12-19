//! 纯 Rust 迁移计划分类测试，不连接 Redis 或 PostgreSQL。
//! 结果只包含 family、reason 和计数，不包含原 key、state 或 digest。

use chrono::Utc;
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use keylo::redis_inventory::{map_legacy_suffix, LegacyKeyMapping};
use keylo::redis_state_migration::{
    build_redis_state_migration_plan, classify_mapping, MigrationClassification,
    MigrationPlanSummary, MigrationTargetState, MigrationValueKind,
};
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
        format!("{prefix}:auth:rate:source:bad"),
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
