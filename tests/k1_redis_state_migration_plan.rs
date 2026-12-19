//! 纯 Rust 迁移计划分类测试，不连接 Redis 或 PostgreSQL。
//! 结果只包含 family、reason 和计数，不包含原 key、state 或 digest。

use keylo::redis_inventory::{map_legacy_suffix, LegacyKeyMapping};
use keylo::redis_state_migration::{
    classify_mapping, MigrationClassification, MigrationPlanSummary, MigrationTargetState,
    MigrationValueKind,
};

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
