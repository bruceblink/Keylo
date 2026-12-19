//! legacy Redis 安全状态迁移计划的纯函数分类。
//!
//! 本模块不连接 Redis 或 PostgreSQL，也不执行迁移写入。它只接收已经
//! 读取的脱敏映射、TTL、值类型和目标行状态，并生成计数与原因标签。

use crate::models::OAuthAuthorizationTransaction;
use crate::redis_inventory::LegacyKeyMapping;
use redis::AsyncCommands;
use serde::Serialize;
use serde_json::Value;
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

/// 只读扫描 legacy Redis 状态并生成脱敏迁移计划摘要。
///
/// 本函数不连接 PostgreSQL，也不执行 Redis 写入、删除或 TTL 修改。目标
/// PostgreSQL 行状态统一按 `Missing` 分类，metadata 核对属于后续切片。
pub async fn build_redis_state_migration_plan(
    redis_url: &str,
    key_prefix: &str,
    rate_window_seconds: i64,
) -> anyhow::Result<MigrationPlanSummary> {
    let client =
        redis::Client::open(redis_url).map_err(|_| anyhow::anyhow!("redis unavailable"))?;
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|_| anyhow::anyhow!("redis unavailable"))?;
    let server_time_ms = redis_server_time_ms(&mut connection)
        .await
        .map_err(|_| anyhow::anyhow!("redis time unavailable"))?;
    let now_seconds = server_time_ms / 1_000;
    let window_valid = (1..=365 * 24 * 60 * 60).contains(&rate_window_seconds);
    let mut summary = MigrationPlanSummary::default();
    let pattern = format!("{key_prefix}:*");
    let mut cursor = 0_u64;
    loop {
        let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(256)
            .query_async(&mut connection)
            .await
            .map_err(|_| anyhow::anyhow!("redis scan unavailable"))?;
        for key in keys {
            let suffix = key.strip_prefix(&format!("{key_prefix}:"));
            let Some(suffix) = suffix else {
                continue;
            };
            let ttl_ms: i64 = redis::cmd("PTTL")
                .arg(&key)
                .query_async(&mut connection)
                .await
                .map_err(|_| anyhow::anyhow!("redis ttl unavailable"))?;
            let mapping = crate::redis_inventory::map_legacy_suffix(key_prefix, suffix);
            let value = match connection.get::<_, Option<String>>(&key).await {
                Ok(value) => value,
                Err(_) => {
                    summary.record_for_family(
                        mapping.family(),
                        MigrationClassification::Invalid {
                            family: mapping.family(),
                            reason: "value_unreadable",
                        },
                    );
                    continue;
                }
            };
            let Some(value) = value else {
                summary.record_for_family(
                    mapping.family(),
                    MigrationClassification::Invalid {
                        family: mapping.family(),
                        reason: "value_missing",
                    },
                );
                continue;
            };
            let classification = classify_redis_value(
                &mapping,
                suffix,
                &value,
                ttl_ms,
                now_seconds,
                rate_window_seconds,
                window_valid,
            );
            summary.record_for_family(mapping.family(), classification);
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    Ok(summary)
}

async fn redis_server_time_ms(
    connection: &mut redis::aio::MultiplexedConnection,
) -> Result<i64, redis::RedisError> {
    let (seconds, micros): (i64, i64) = redis::cmd("TIME").query_async(connection).await?;
    Ok(seconds.saturating_mul(1_000) + micros / 1_000)
}

fn classify_redis_value(
    mapping: &LegacyKeyMapping,
    suffix: &str,
    value: &str,
    ttl_ms: i64,
    now_seconds: i64,
    rate_window_seconds: i64,
    window_valid: bool,
) -> MigrationClassification {
    if matches!(mapping, LegacyKeyMapping::Invalid { .. }) {
        return classify_mapping(
            mapping,
            ttl_ms,
            MigrationValueKind::Invalid,
            MigrationTargetState::Missing,
        );
    }
    if suffix.starts_with("auth:rate:") {
        if !window_valid {
            return MigrationClassification::Invalid {
                family: "auth:rate",
                reason: "invalid_rate_window",
            };
        }
        let Some(bucket) = mapping_bucket(mapping) else {
            return MigrationClassification::Invalid {
                family: "auth:rate",
                reason: "invalid_bucket",
            };
        };
        if bucket.checked_mul(rate_window_seconds).is_none() {
            return MigrationClassification::Invalid {
                family: "auth:rate",
                reason: "invalid_bucket",
            };
        }
        let Ok(count) = value.parse::<i64>() else {
            return MigrationClassification::Invalid {
                family: "auth:rate",
                reason: "invalid_rate_count",
            };
        };
        let window_ms = rate_window_seconds.saturating_mul(1_000);
        if ttl_ms > window_ms.saturating_add(1_000) {
            return MigrationClassification::Conflict {
                family: "auth:rate",
                reason: "ttl_inconsistent",
            };
        }
        return classify_mapping(
            mapping,
            ttl_ms,
            MigrationValueKind::Rate { count },
            MigrationTargetState::Missing,
        );
    }
    if suffix.starts_with("auth:fail:") {
        let Ok(count) = value.parse::<i64>() else {
            return MigrationClassification::Invalid {
                family: "auth:fail",
                reason: "invalid_failure_count",
            };
        };
        return classify_mapping(
            mapping,
            ttl_ms,
            MigrationValueKind::FailureCount { count },
            MigrationTargetState::Missing,
        );
    }
    if suffix.starts_with("auth:lock:") {
        let valid = value
            .parse::<i64>()
            .ok()
            .is_some_and(|deadline| deadline > now_seconds);
        return classify_mapping(
            mapping,
            ttl_ms,
            MigrationValueKind::LockMarker { valid },
            MigrationTargetState::Missing,
        );
    }
    if suffix.starts_with("oauth:state:") {
        let state = suffix.strip_prefix("oauth:state:").unwrap_or_default();
        let Ok(payload) = serde_json::from_str::<Value>(value) else {
            return classify_mapping(
                mapping,
                ttl_ms,
                MigrationValueKind::OAuth {
                    version: 0,
                    state_matches: false,
                    payload_valid: false,
                },
                MigrationTargetState::Missing,
            );
        };
        let version = payload.get("version").and_then(Value::as_u64).unwrap_or(0);
        let state_matches = payload.get("state").and_then(Value::as_str) == Some(state);
        let payload_valid = serde_json::from_value::<OAuthAuthorizationTransaction>(payload)
            .ok()
            .is_some_and(|transaction| transaction.valid_at(state, now_seconds));
        return classify_mapping(
            mapping,
            ttl_ms,
            MigrationValueKind::OAuth {
                version,
                state_matches,
                payload_valid,
            },
            MigrationTargetState::Missing,
        );
    }
    classify_mapping(
        mapping,
        ttl_ms,
        MigrationValueKind::Invalid,
        MigrationTargetState::Missing,
    )
}

fn mapping_bucket(mapping: &LegacyKeyMapping) -> Option<i64> {
    match mapping {
        LegacyKeyMapping::Rate { bucket, .. } => Some(*bucket),
        _ => None,
    }
}
