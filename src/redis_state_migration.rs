//! legacy Redis 安全状态迁移计划的纯函数分类。
//!
//! 本模块不连接 Redis 或 PostgreSQL，也不执行迁移写入。它只接收已经
//! 读取的脱敏映射、TTL、值类型和目标行状态，并生成计数与原因标签。

use crate::redis_inventory::LegacyKeyMapping;
use serde::Serialize;
use std::collections::BTreeMap;

/// 目标 PostgreSQL 行在分类前的只读状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationTargetState {
    Missing,
    Matching,
    Legacy,
    Mismatch,
}

/// Redis 值的已验证类型。原始值不进入该枚举，避免分类结果携带敏感内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationValueKind {
    Rate {
        count: i64,
    },
    FailureCount {
        count: i64,
    },
    LockMarker {
        valid: bool,
    },
    OAuth {
        version: u64,
        state_matches: bool,
        payload_valid: bool,
    },
    Invalid,
}

/// 一个候选值的脱敏分类结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationClassification {
    Ready,
    AlreadyPresent,
    Conflict {
        family: &'static str,
        reason: &'static str,
    },
    Invalid {
        family: &'static str,
        reason: &'static str,
    },
}

/// 每个安全状态 family 的脱敏计数。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationFamilySummary {
    pub ready: u64,
    pub already_present: u64,
    pub conflicts: u64,
    pub invalid: u64,
}

/// legacy Redis 迁移计划的脱敏摘要。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationPlanSummary {
    pub total: u64,
    pub ready: u64,
    pub already_present: u64,
    pub conflicts: u64,
    pub invalid: u64,
    pub by_family: BTreeMap<String, MigrationFamilySummary>,
    pub by_reason: BTreeMap<String, u64>,
}

impl MigrationPlanSummary {
    /// 记录一个分类结果，只保存 family、reason 和计数。
    pub fn record_for_family(
        &mut self,
        family: &'static str,
        classification: MigrationClassification,
    ) {
        self.total += 1;
        match classification {
            MigrationClassification::Ready => {
                self.ready += 1;
                self.by_family.entry(family.to_owned()).or_default().ready += 1;
            }
            MigrationClassification::AlreadyPresent => {
                self.already_present += 1;
                self.by_family
                    .entry(family.to_owned())
                    .or_default()
                    .already_present += 1;
            }
            MigrationClassification::Conflict { reason, .. } => {
                self.conflicts += 1;
                self.by_family
                    .entry(family.to_owned())
                    .or_default()
                    .conflicts += 1;
                *self
                    .by_reason
                    .entry(format!("{family}:{reason}"))
                    .or_default() += 1;
            }
            MigrationClassification::Invalid { reason, .. } => {
                self.invalid += 1;
                self.by_family.entry(family.to_owned()).or_default().invalid += 1;
                *self
                    .by_reason
                    .entry(format!("{family}:{reason}"))
                    .or_default() += 1;
            }
        }
    }
}

/// 按 v1 key 映射、TTL、值类型和目标行状态生成脱敏分类。
pub fn classify_mapping(
    mapping: &LegacyKeyMapping,
    ttl_ms: i64,
    value: MigrationValueKind,
    target: MigrationTargetState,
) -> MigrationClassification {
    let family = mapping.family();
    if matches!(mapping, LegacyKeyMapping::Invalid { .. }) {
        return MigrationClassification::Invalid {
            family,
            reason: "mapping_invalid",
        };
    }
    if ttl_ms <= 0 {
        return MigrationClassification::Conflict {
            family,
            reason: "ttl_missing_or_expired",
        };
    }
    let value_error = match (mapping, value) {
        (LegacyKeyMapping::Rate { bucket, .. }, MigrationValueKind::Rate { count })
            if *bucket >= 0 && count >= 0 =>
        {
            None
        }
        (
            LegacyKeyMapping::Lock {
                family: "auth:fail",
                ..
            },
            MigrationValueKind::FailureCount { count },
        ) if count >= 0 => None,
        (
            LegacyKeyMapping::Lock {
                family: "auth:lock",
                ..
            },
            MigrationValueKind::LockMarker { valid },
        ) if valid => None,
        (
            LegacyKeyMapping::OAuth { .. },
            MigrationValueKind::OAuth {
                version: 1,
                state_matches: true,
                payload_valid: true,
            },
        ) => None,
        (_, MigrationValueKind::Invalid) => Some("invalid_value"),
        (LegacyKeyMapping::Rate { .. }, MigrationValueKind::Rate { .. }) => {
            Some("negative_rate_count")
        }
        (
            LegacyKeyMapping::Lock {
                family: "auth:fail",
                ..
            },
            MigrationValueKind::FailureCount { .. },
        ) => Some("negative_failure_count"),
        (
            LegacyKeyMapping::Lock {
                family: "auth:lock",
                ..
            },
            MigrationValueKind::LockMarker { .. },
        ) => Some("invalid_lock_marker"),
        (LegacyKeyMapping::OAuth { .. }, MigrationValueKind::OAuth { version, .. })
            if version != 1 =>
        {
            Some("unknown_oauth_version")
        }
        (
            LegacyKeyMapping::OAuth { .. },
            MigrationValueKind::OAuth {
                state_matches: false,
                ..
            },
        ) => Some("oauth_state_mismatch"),
        (
            LegacyKeyMapping::OAuth { .. },
            MigrationValueKind::OAuth {
                payload_valid: false,
                ..
            },
        ) => Some("invalid_oauth_payload"),
        _ => Some("value_family_mismatch"),
    };
    if let Some(reason) = value_error {
        return MigrationClassification::Invalid { family, reason };
    }
    match target {
        MigrationTargetState::Missing => MigrationClassification::Ready,
        MigrationTargetState::Matching => MigrationClassification::AlreadyPresent,
        MigrationTargetState::Legacy => MigrationClassification::Conflict {
            family,
            reason: "legacy_target_row",
        },
        MigrationTargetState::Mismatch => MigrationClassification::Conflict {
            family,
            reason: "target_metadata_mismatch",
        },
    }
}
