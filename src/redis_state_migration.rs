//! legacy Redis 安全状态迁移计划的纯函数分类。
//!
//! 默认路径只生成脱敏分类和只读迁移计划。OAuth apply API 是单独的显式
//! 写入入口；它不会删除 Redis 状态，不处理 rate/lock，也不接入 AppState。

use crate::models::OAuthAuthorizationTransaction;
use crate::redis_inventory::LegacyKeyMapping;
use chrono::{DateTime, TimeZone, Utc};
use redis::AsyncCommands;
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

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

/// OAuth 迁移 apply 结果，包含显式回滚所需的批次标识。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStateMigrationReceipt {
    pub batch_id: String,
    pub summary: MigrationPlanSummary,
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
    build_redis_state_migration_plan_inner(redis_url, None, key_prefix, rate_window_seconds).await
}

/// 只读扫描 Redis，并核对 PostgreSQL 目标 metadata 和状态值。
///
/// 该函数只执行 Redis 读取和 PostgreSQL `SELECT`。它不会写入、删除或
/// 修改任何 Redis/PostgreSQL 记录，也不会执行 TTL 转换或 AppState 切换。
pub async fn build_redis_state_migration_plan_with_target(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
) -> anyhow::Result<MigrationPlanSummary> {
    build_redis_state_migration_plan_inner(redis_url, Some(pool), key_prefix, rate_window_seconds)
        .await
}

async fn build_redis_state_migration_plan_inner(
    redis_url: &str,
    pool: Option<&PgPool>,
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
            let classification = if let Some(pool) = pool {
                let context = RedisValueContext {
                    mapping: &mapping,
                    suffix,
                    value: &value,
                    ttl_ms,
                    now_seconds,
                    rate_window_seconds,
                    window_valid,
                    key_prefix,
                };
                classify_redis_value_with_target(pool, &context).await?
            } else {
                classify_redis_value(
                    &mapping,
                    suffix,
                    &value,
                    ttl_ms,
                    now_seconds,
                    rate_window_seconds,
                    window_valid,
                )
            };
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

struct RedisValueContext<'a> {
    mapping: &'a LegacyKeyMapping,
    suffix: &'a str,
    value: &'a str,
    ttl_ms: i64,
    now_seconds: i64,
    rate_window_seconds: i64,
    window_valid: bool,
    key_prefix: &'a str,
}

type RateTargetRow = (
    i64,
    DateTime<Utc>,
    Option<i16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);
type LockTargetRow = (
    i64,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<i16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);
type OAuthTargetRow = (
    Value,
    DateTime<Utc>,
    Option<i16>,
    Option<i16>,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
);

async fn classify_redis_value_with_target(
    pool: &PgPool,
    context: &RedisValueContext<'_>,
) -> anyhow::Result<MigrationClassification> {
    let base = classify_redis_value(
        context.mapping,
        context.suffix,
        context.value,
        context.ttl_ms,
        context.now_seconds,
        context.rate_window_seconds,
        context.window_valid,
    );
    if !matches!(base, MigrationClassification::Ready) {
        return Ok(base);
    }
    let target = target_state(pool, context).await?;
    Ok(apply_target_state(base, context.mapping.family(), target))
}

fn apply_target_state(
    base: MigrationClassification,
    family: &'static str,
    target: MigrationTargetState,
) -> MigrationClassification {
    if !matches!(base, MigrationClassification::Ready) {
        return base;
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

async fn target_state(
    pool: &PgPool,
    context: &RedisValueContext<'_>,
) -> anyhow::Result<MigrationTargetState> {
    let mapping = context.mapping;
    let suffix = context.suffix;
    let value = context.value;
    let ttl_ms = context.ttl_ms;
    let now_seconds = context.now_seconds;
    let rate_window_seconds = context.rate_window_seconds;
    let key_prefix = context.key_prefix;
    if suffix.starts_with("auth:rate:") {
        let logical_key = suffix
            .strip_prefix("auth:rate:")
            .and_then(|rest| rest.rsplit_once(':'))
            .map(|(logical, _)| logical)
            .unwrap_or_default();
        let Some(scope) = legacy_rate_scope(logical_key) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let Some(bucket) = mapping_bucket(mapping) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let Some(bucket_epoch) = bucket.checked_mul(rate_window_seconds) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let Some(bucket_start) = Utc.timestamp_opt(bucket_epoch, 0).single() else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let count = value.parse::<i64>().unwrap_or_default();
        let Some(digest) = mapping_digest(mapping) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let row: Option<RateTargetRow> = sqlx::query_as(
            "SELECT \"count\", expires_at, key_version, key_family,
                    key_namespace, key_logical_key
             FROM public.security_rate_buckets
             WHERE scope = $1 AND key_digest = $2 AND bucket_start = $3",
        )
        .bind(scope)
        .bind(digest.to_vec())
        .bind(bucket_start)
        .fetch_optional(pool)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        return Ok(match row {
            None => MigrationTargetState::Missing,
            Some((_, _, None, None, None, None)) => MigrationTargetState::Legacy,
            Some((
                stored_count,
                _stored_expires,
                Some(1),
                Some(1),
                Some(namespace),
                Some(logical),
            )) if stored_count == count && namespace == key_prefix && logical == logical_key => {
                MigrationTargetState::Matching
            }
            Some(_) => MigrationTargetState::Mismatch,
        });
    }
    if suffix.starts_with("auth:fail:") || suffix.starts_with("auth:lock:") {
        let Some(digest) = mapping_digest(mapping) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let principal = suffix
            .strip_prefix("auth:fail:")
            .or_else(|| suffix.strip_prefix("auth:lock:"))
            .unwrap_or_default();
        let (failed_count, failure_expires_at, locked_until) = if suffix.starts_with("auth:fail:") {
            let count = value.parse::<i64>().unwrap_or_default();
            let expiry = Utc
                .timestamp_millis_opt(now_seconds.saturating_mul(1_000).saturating_add(ttl_ms))
                .single();
            (count, expiry, None)
        } else {
            let deadline = value.parse::<i64>().unwrap_or_default();
            let expiry = Utc.timestamp_opt(deadline, 0).single();
            (0, None, expiry)
        };
        let row: Option<LockTargetRow> = sqlx::query_as(
            "SELECT failed_count, failure_expires_at, locked_until,
                    key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(digest.to_vec())
        .fetch_optional(pool)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        return Ok(match row {
            None => MigrationTargetState::Missing,
            Some((_, _, _, None, None, None, None)) => MigrationTargetState::Legacy,
            Some((
                stored_count,
                stored_failure,
                stored_lock,
                Some(1),
                Some(2),
                Some(namespace),
                Some(logical),
            )) if namespace == key_prefix
                && logical == principal
                && if suffix.starts_with("auth:fail:") {
                    stored_count == failed_count
                        && datetime_close(stored_failure, failure_expires_at)
                } else {
                    stored_lock == locked_until
                } =>
            {
                MigrationTargetState::Matching
            }
            Some(_) => MigrationTargetState::Mismatch,
        });
    }
    if suffix.starts_with("oauth:state:") {
        let state = suffix.strip_prefix("oauth:state:").unwrap_or_default();
        let payload: Value = serde_json::from_str(value).unwrap_or(Value::Null);
        let transaction: OAuthAuthorizationTransaction = serde_json::from_value(payload.clone())
            .map_err(|_| anyhow::anyhow!("oauth payload invalid"))?;
        let Some(digest) = mapping_digest(mapping) else {
            return Ok(MigrationTargetState::Mismatch);
        };
        let expires_at = Utc
            .timestamp_opt(transaction.expires_at(), 0)
            .single()
            .ok_or_else(|| anyhow::anyhow!("oauth expiry invalid"))?;
        let row: Option<OAuthTargetRow> = sqlx::query_as(
            "SELECT transaction, expires_at, state_key_version, state_key_family,
                    state_key_namespace, state_key_logical_key, state_digest
             FROM public.oauth_authorization_transactions WHERE state_digest = $1",
        )
        .bind(digest.to_vec())
        .fetch_optional(pool)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        if let Some((stored_payload, stored_expires, version, family, namespace, logical, _)) = row
        {
            if version.is_none() && family.is_none() && namespace.is_none() && logical.is_none() {
                return Ok(MigrationTargetState::Legacy);
            }
            return Ok(
                if version == Some(1)
                    && family == Some(3)
                    && namespace.as_deref() == Some(key_prefix)
                    && logical.as_deref() == Some(state)
                    && stored_payload == payload
                    && stored_expires == expires_at
                {
                    MigrationTargetState::Matching
                } else {
                    MigrationTargetState::Mismatch
                },
            );
        }
        let legacy_exists: Option<i64> = sqlx::query_scalar(
            "SELECT 1::BIGINT FROM public.oauth_authorization_transactions WHERE state = $1",
        )
        .bind(state)
        .fetch_optional(pool)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        return Ok(if legacy_exists.is_some() {
            MigrationTargetState::Legacy
        } else {
            MigrationTargetState::Missing
        });
    }
    Ok(MigrationTargetState::Mismatch)
}

fn mapping_digest(mapping: &LegacyKeyMapping) -> Option<&[u8; 32]> {
    match mapping {
        LegacyKeyMapping::Rate { digest, .. }
        | LegacyKeyMapping::Lock { digest, .. }
        | LegacyKeyMapping::OAuth { digest } => Some(digest),
        LegacyKeyMapping::Invalid { .. } => None,
    }
}

fn datetime_close(left: Option<DateTime<Utc>>, right: Option<DateTime<Utc>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            (left.timestamp_millis() - right.timestamp_millis()).abs() <= 2_000
        }
        (None, None) => true,
        _ => false,
    }
}

fn legacy_rate_scope(logical: &str) -> Option<&'static str> {
    if logical.starts_with("source:")
        || logical.starts_with("global:")
        || logical.starts_with("introspect:")
        || logical.starts_with("mfa:source:")
        || logical.starts_with("password-reset:ip:")
        || logical.starts_with("password-reset:confirm:")
        || logical.starts_with("email-verification:ip:")
        || logical.starts_with("email-verification:confirm:")
    {
        return Some("source");
    }
    if logical.starts_with("principal:")
        || logical.starts_with("mfa:account:")
        || logical.starts_with("password-reset:identifier:")
        || logical.starts_with("email-verification:user:")
    {
        return Some("principal");
    }
    if logical.starts_with("service-token:") || logical.starts_with("service:") {
        return Some("service");
    }
    if logical.starts_with("machine-api-key:") || logical.starts_with("machine:") {
        return Some("machine");
    }
    None
}

struct OAuthMigrationCandidate {
    state: String,
    payload: Value,
    expires_at: DateTime<Utc>,
    digest: [u8; 32],
}

pub(crate) struct RateMigrationCandidate {
    pub(crate) scope: &'static str,
    pub(crate) logical_key: String,
    pub(crate) digest: [u8; 32],
    pub(crate) bucket_start: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) count: i64,
}

/// 显式执行 rate Redis→PostgreSQL apply。
///
/// 该入口只处理 `auth:rate`。它要求传入的只读计划保持不变，并在一个
/// PostgreSQL 事务中写入 v1 metadata。Redis key 不会删除或修改；lock、
/// OAuth、AppState、TTL 转换策略和回滚不属于该入口。
pub async fn apply_rate_state_migration(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<MigrationPlanSummary> {
    let current = build_redis_state_migration_plan_with_target(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
    )
    .await?;
    if &current != expected {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    if current
        .by_family
        .get("auth:rate")
        .is_some_and(|family| family.conflicts > 0 || family.invalid > 0)
    {
        return Err(anyhow::anyhow!("rate_migration_conflict"));
    }
    let candidates = read_rate_candidates(redis_url, key_prefix, rate_window_seconds).await?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    for candidate in candidates {
        let row: Option<RateTargetRow> = sqlx::query_as(
            "SELECT \"count\", expires_at, key_version, key_family,
                    key_namespace, key_logical_key
             FROM public.security_rate_buckets
             WHERE scope = $1 AND key_digest = $2 AND bucket_start = $3",
        )
        .bind(candidate.scope)
        .bind(candidate.digest.to_vec())
        .bind(candidate.bucket_start)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        match row {
            None => {
                sqlx::query(
                    "INSERT INTO public.security_rate_buckets
                         (scope, key_digest, bucket_start, \"count\", expires_at,
                          key_version, key_family, key_namespace, key_logical_key)
                     VALUES ($1, $2, $3, $4, $5, 1, 1, $6, $7)",
                )
                .bind(candidate.scope)
                .bind(candidate.digest.to_vec())
                .bind(candidate.bucket_start)
                .bind(candidate.count)
                .bind(candidate.expires_at)
                .bind(key_prefix)
                .bind(&candidate.logical_key)
                .execute(&mut *transaction)
                .await
                .map_err(|_| anyhow::anyhow!("rate migration insert failed"))?;
            }
            Some((stored_count, _, Some(1), Some(1), Some(namespace), Some(logical)))
                if stored_count == candidate.count
                    && namespace == key_prefix
                    && logical == candidate.logical_key => {}
            Some((_, _, None, None, None, None)) => {
                return Err(anyhow::anyhow!("rate_migration_conflict"));
            }
            Some(_) => return Err(anyhow::anyhow!("rate_migration_conflict")),
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("rate migration commit failed"))?;
    build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, rate_window_seconds)
        .await
}

pub(crate) async fn read_rate_candidates(
    redis_url: &str,
    key_prefix: &str,
    rate_window_seconds: i64,
) -> anyhow::Result<Vec<RateMigrationCandidate>> {
    if !(1..=365 * 24 * 60 * 60).contains(&rate_window_seconds) {
        return Err(anyhow::anyhow!("invalid_rate_window"));
    }
    let client =
        redis::Client::open(redis_url).map_err(|_| anyhow::anyhow!("redis unavailable"))?;
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|_| anyhow::anyhow!("redis unavailable"))?;
    let server_time_ms = redis_server_time_ms(&mut connection)
        .await
        .map_err(|_| anyhow::anyhow!("redis time unavailable"))?;
    let pattern = format!("{key_prefix}:auth:rate:*");
    let mut cursor = 0_u64;
    let mut candidates = Vec::new();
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
            let suffix = key
                .strip_prefix(&format!("{key_prefix}:"))
                .unwrap_or_default();
            let Some(rest) = suffix.strip_prefix("auth:rate:") else {
                continue;
            };
            let Some((logical_key, bucket_text)) = rest.rsplit_once(':') else {
                return Err(anyhow::anyhow!("rate key invalid"));
            };
            let bucket = bucket_text
                .parse::<i64>()
                .ok()
                .filter(|bucket| *bucket >= 0)
                .ok_or_else(|| anyhow::anyhow!("rate bucket invalid"))?;
            let Some(scope) = legacy_rate_scope(logical_key) else {
                return Err(anyhow::anyhow!("rate scope unmapped"));
            };
            let mapping = crate::redis_inventory::map_legacy_suffix(key_prefix, suffix);
            let Some(digest) = mapping_digest(&mapping) else {
                return Err(anyhow::anyhow!("rate mapping invalid"));
            };
            let count_text: String = connection
                .get(&key)
                .await
                .map_err(|_| anyhow::anyhow!("rate value unavailable"))?;
            let count = count_text
                .parse::<i64>()
                .ok()
                .filter(|count| *count >= 0)
                .ok_or_else(|| anyhow::anyhow!("rate count invalid"))?;
            let ttl_ms: i64 = redis::cmd("PTTL")
                .arg(&key)
                .query_async(&mut connection)
                .await
                .map_err(|_| anyhow::anyhow!("redis ttl unavailable"))?;
            if ttl_ms <= 0 {
                return Err(anyhow::anyhow!("rate ttl invalid"));
            }
            let bucket_epoch = bucket
                .checked_mul(rate_window_seconds)
                .ok_or_else(|| anyhow::anyhow!("rate bucket invalid"))?;
            let bucket_start = Utc
                .timestamp_opt(bucket_epoch, 0)
                .single()
                .ok_or_else(|| anyhow::anyhow!("rate bucket invalid"))?;
            let expires_at = Utc
                .timestamp_millis_opt(server_time_ms.saturating_add(ttl_ms))
                .single()
                .ok_or_else(|| anyhow::anyhow!("rate expiry invalid"))?;
            if expires_at <= bucket_start {
                return Err(anyhow::anyhow!("rate expiry invalid"));
            }
            candidates.push(RateMigrationCandidate {
                scope,
                logical_key: logical_key.to_owned(),
                digest: *digest,
                bucket_start,
                expires_at,
                count,
            });
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    Ok(candidates)
}

pub(crate) struct LockMigrationCandidate {
    pub(crate) principal: String,
    pub(crate) digest: [u8; 32],
    pub(crate) failed_count: i64,
    pub(crate) failure_expires_at: Option<DateTime<Utc>>,
    pub(crate) locked_until: Option<DateTime<Utc>>,
    pub(crate) saw_failure: bool,
    pub(crate) saw_lock: bool,
    /// Redis TIME at which the candidate TTL values were observed.
    pub(crate) observed_at_ms: i64,
    /// PTTL snapshots let rollback reject an out-of-band expiry change.
    pub(crate) failure_ttl_ms: Option<i64>,
    pub(crate) lock_ttl_ms: Option<i64>,
}

/// 显式执行 fail/lock Redis→PostgreSQL apply。
///
/// `auth:fail` 和 `auth:lock` 使用同一 digest，并在一个 PostgreSQL 事务
/// 中合并为一行。Redis key 不会删除或修改；rate、OAuth、AppState、TTL
/// 转换策略和回滚不属于该入口。
pub async fn apply_lock_state_migration(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<MigrationPlanSummary> {
    let current =
        build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, 60).await?;
    if &current != expected {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    for family in ["auth:fail", "auth:lock"] {
        if current
            .by_family
            .get(family)
            .is_some_and(|summary| summary.conflicts > 0 || summary.invalid > 0)
        {
            return Err(anyhow::anyhow!("lock_migration_conflict"));
        }
    }
    let candidates = read_lock_candidates(redis_url, key_prefix).await?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    for candidate in candidates {
        let row: Option<LockTargetRow> = sqlx::query_as(
            "SELECT failed_count, failure_expires_at, locked_until,
                    key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states WHERE key_digest = $1",
        )
        .bind(candidate.digest.to_vec())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
        match row {
            None => {
                sqlx::query(
                    "INSERT INTO public.security_login_states
                         (key_digest, failed_count, failure_expires_at, locked_until,
                          key_version, key_family, key_namespace, key_logical_key)
                     VALUES ($1, $2, $3, $4, 1, 2, $5, $6)",
                )
                .bind(candidate.digest.to_vec())
                .bind(candidate.failed_count)
                .bind(candidate.failure_expires_at)
                .bind(candidate.locked_until)
                .bind(key_prefix)
                .bind(&candidate.principal)
                .execute(&mut *transaction)
                .await
                .map_err(|_| anyhow::anyhow!("lock migration insert failed"))?;
            }
            Some((
                stored_count,
                stored_failure,
                stored_lock,
                Some(1),
                Some(2),
                Some(namespace),
                Some(logical),
            )) if stored_count == candidate.failed_count
                && datetime_close(stored_failure, candidate.failure_expires_at)
                && datetime_close(stored_lock, candidate.locked_until)
                && namespace == key_prefix
                && logical == candidate.principal => {}
            Some((_, _, _, None, None, None, None)) => {
                return Err(anyhow::anyhow!("lock_migration_conflict"));
            }
            Some(_) => return Err(anyhow::anyhow!("lock_migration_conflict")),
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("lock migration commit failed"))?;
    build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, 60).await
}

pub(crate) async fn read_lock_candidates(
    redis_url: &str,
    key_prefix: &str,
) -> anyhow::Result<Vec<LockMigrationCandidate>> {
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
    let pattern = format!("{key_prefix}:auth:*");
    let mut cursor = 0_u64;
    let mut candidates: BTreeMap<[u8; 32], LockMigrationCandidate> = BTreeMap::new();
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
            let suffix = key
                .strip_prefix(&format!("{key_prefix}:"))
                .unwrap_or_default();
            let is_failure = suffix.starts_with("auth:fail:");
            let is_lock = suffix.starts_with("auth:lock:");
            if !is_failure && !is_lock {
                continue;
            }
            let principal = suffix
                .strip_prefix("auth:fail:")
                .or_else(|| suffix.strip_prefix("auth:lock:"))
                .unwrap_or_default();
            if principal.is_empty() {
                return Err(anyhow::anyhow!("lock key invalid"));
            }
            let mapping = crate::redis_inventory::map_legacy_suffix(key_prefix, suffix);
            let Some(digest) = mapping_digest(&mapping) else {
                return Err(anyhow::anyhow!("lock mapping invalid"));
            };
            let raw: String = connection
                .get(&key)
                .await
                .map_err(|_| anyhow::anyhow!("lock value unavailable"))?;
            let ttl_ms: i64 = redis::cmd("PTTL")
                .arg(&key)
                .query_async(&mut connection)
                .await
                .map_err(|_| anyhow::anyhow!("redis ttl unavailable"))?;
            if ttl_ms <= 0 {
                return Err(anyhow::anyhow!("lock ttl invalid"));
            }
            let entry = candidates
                .entry(*digest)
                .or_insert_with(|| LockMigrationCandidate {
                    principal: principal.to_owned(),
                    digest: *digest,
                    failed_count: 0,
                    failure_expires_at: None,
                    locked_until: None,
                    saw_failure: false,
                    saw_lock: false,
                    observed_at_ms: server_time_ms,
                    failure_ttl_ms: None,
                    lock_ttl_ms: None,
                });
            if is_failure {
                if entry.saw_failure {
                    return Err(anyhow::anyhow!("lock duplicate failure key"));
                }
                entry.failed_count = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|count| *count >= 0)
                    .ok_or_else(|| anyhow::anyhow!("failure count invalid"))?;
                entry.failure_expires_at = Utc
                    .timestamp_millis_opt(server_time_ms.saturating_add(ttl_ms))
                    .single();
                if entry.failure_expires_at.is_none() {
                    return Err(anyhow::anyhow!("failure expiry invalid"));
                }
                entry.failure_ttl_ms = Some(ttl_ms);
                entry.saw_failure = true;
            } else {
                if entry.saw_lock {
                    return Err(anyhow::anyhow!("lock duplicate marker"));
                }
                let deadline = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|deadline| *deadline > now_seconds)
                    .ok_or_else(|| anyhow::anyhow!("lock deadline invalid"))?;
                entry.locked_until = Utc.timestamp_opt(deadline, 0).single();
                if entry.locked_until.is_none() {
                    return Err(anyhow::anyhow!("lock deadline invalid"));
                }
                entry.lock_ttl_ms = Some(ttl_ms);
                entry.saw_lock = true;
            }
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    Ok(candidates.into_values().collect())
}

/// 显式执行 OAuth Redis→PostgreSQL apply。
///
/// 函数先重新生成完整只读计划，并要求它与 `expected` 完全一致。只有
/// 计划未变化、OAuth 候选全部有效且目标没有 legacy/mismatch 行时，才在
/// 一个 PostgreSQL 事务中写入 typed OAuth metadata。Redis key 不会删除或
/// 修改；rate、lock 和 AppState 不属于该入口。
pub async fn apply_oauth_state_migration(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<MigrationPlanSummary> {
    apply_oauth_state_migration_inner(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
        expected,
        None,
    )
    .await
}

/// 执行 OAuth 状态迁移，并记录本批次新增行以支持显式回滚。
pub async fn apply_oauth_state_migration_with_journal(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<OAuthStateMigrationReceipt> {
    let batch_id = Uuid::new_v4().to_string();
    let summary = apply_oauth_state_migration_inner(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
        expected,
        Some(&batch_id),
    )
    .await?;
    Ok(OAuthStateMigrationReceipt { batch_id, summary })
}

async fn apply_oauth_state_migration_inner(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
    expected: &MigrationPlanSummary,
    batch_id: Option<&str>,
) -> anyhow::Result<MigrationPlanSummary> {
    let current = build_redis_state_migration_plan_with_target(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
    )
    .await?;
    if &current != expected {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    if current
        .by_family
        .get("oauth:state")
        .is_some_and(|family| family.conflicts > 0 || family.invalid > 0)
    {
        return Err(anyhow::anyhow!("oauth_migration_conflict"));
    }
    let candidates = read_oauth_candidates(redis_url, key_prefix).await?;
    let expected_oauth_count = current
        .by_family
        .get("oauth:state")
        .map(|family| family.ready + family.already_present)
        .unwrap_or(0);
    if candidates.len() as u64 != expected_oauth_count {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    let journal_plan = batch_id.map(|_| oauth_applied_plan(&current)).transpose()?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    if let Some(batch_id) = batch_id {
        let source_plan = serde_json::to_value(expected)
            .map_err(|_| anyhow::anyhow!("migration plan serialization failed"))?;
        let applied_plan = serde_json::to_value(
            journal_plan
                .as_ref()
                .expect("journal plan must exist when batch id is set"),
        )
        .map_err(|_| anyhow::anyhow!("migration plan serialization failed"))?;
        sqlx::query(
            "INSERT INTO public.security_state_migration_batches
                 (batch_id, family, key_namespace, rate_window_seconds,
                  source_plan, applied_plan, status)
             VALUES ($1, 'oauth:state', $2, $3, $4, $5, 'applied')",
        )
        .bind(batch_id)
        .bind(key_prefix)
        .bind(rate_window_seconds)
        .bind(source_plan)
        .bind(applied_plan)
        .execute(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("migration journal insert failed"))?;
    }
    for candidate in candidates {
        match oauth_target_state_in_transaction(&mut transaction, key_prefix, &candidate).await? {
            MigrationTargetState::Missing => {
                sqlx::query(
                    "INSERT INTO public.oauth_authorization_transactions
                         (state, transaction, expires_at, state_digest, state_key_version,
                          state_key_family, state_key_namespace, state_key_logical_key)
                     VALUES ($1, $2, $3, $4, 1, 3, $5, $1)",
                )
                .bind(&candidate.state)
                .bind(&candidate.payload)
                .bind(candidate.expires_at)
                .bind(candidate.digest.to_vec())
                .bind(key_prefix)
                .execute(&mut *transaction)
                .await
                .map_err(|_| anyhow::anyhow!("oauth migration insert failed"))?;
                if let Some(batch_id) = batch_id {
                    sqlx::query(
                        "INSERT INTO public.security_state_migration_items
                             (batch_id, state, state_digest, payload, expires_at)
                         VALUES ($1, $2, $3, $4, $5)",
                    )
                    .bind(batch_id)
                    .bind(&candidate.state)
                    .bind(candidate.digest.to_vec())
                    .bind(&candidate.payload)
                    .bind(candidate.expires_at)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|_| anyhow::anyhow!("migration journal item insert failed"))?;
                }
            }
            MigrationTargetState::Matching => {}
            MigrationTargetState::Legacy | MigrationTargetState::Mismatch => {
                return Err(anyhow::anyhow!("oauth_migration_conflict"));
            }
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("oauth migration commit failed"))?;
    if let Some(journal_plan) = journal_plan {
        return Ok(journal_plan);
    }
    build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, rate_window_seconds)
        .await
}

fn oauth_applied_plan(plan: &MigrationPlanSummary) -> anyhow::Result<MigrationPlanSummary> {
    let mut applied = plan.clone();
    let Some(family) = applied.by_family.get_mut("oauth:state") else {
        return Ok(applied);
    };
    let moved = family.ready;
    family.ready = 0;
    family.already_present += moved;
    applied.ready = applied
        .ready
        .checked_sub(moved)
        .ok_or_else(|| anyhow::anyhow!("oauth migration plan count invalid"))?;
    applied.already_present += moved;
    Ok(applied)
}

/// 只回滚 journal 标记为本批次新增且当前仍完全匹配的 OAuth 行。
/// Redis 只用于迁移计划一致性检查，不会被修改。
pub async fn rollback_oauth_state_migration(
    redis_url: &str,
    pool: &PgPool,
    batch_id: &str,
    key_prefix: &str,
    rate_window_seconds: i64,
) -> anyhow::Result<u64> {
    let batch: Option<(String, String, String, Option<Value>)> = sqlx::query_as(
        "SELECT family, key_namespace, status, applied_plan
         FROM public.security_state_migration_batches
         WHERE batch_id = $1",
    )
    .bind(batch_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| anyhow::anyhow!("migration journal read failed"))?;
    let Some((family, namespace, status, applied_plan)) = batch else {
        return Err(anyhow::anyhow!("migration_batch_not_found"));
    };
    if family != "oauth:state" || namespace != key_prefix {
        return Err(anyhow::anyhow!("migration_batch_mismatch"));
    }
    if status != "applied" {
        return Err(anyhow::anyhow!("migration_batch_not_active"));
    }
    let Some(applied_plan) = applied_plan else {
        return Err(anyhow::anyhow!("migration_plan_unavailable"));
    };
    let current_plan = build_redis_state_migration_plan_with_target(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
    )
    .await?;
    let current_plan = serde_json::to_value(current_plan)
        .map_err(|_| anyhow::anyhow!("migration plan serialization failed"))?;
    if current_plan != applied_plan {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    let locked_batch: Option<(String, String, String)> = sqlx::query_as(
        "SELECT family, key_namespace, status
         FROM public.security_state_migration_batches
         WHERE batch_id = $1
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("migration journal lock failed"))?;
    let Some((locked_family, locked_namespace, locked_status)) = locked_batch else {
        return Err(anyhow::anyhow!("migration_batch_not_found"));
    };
    if locked_family != "oauth:state"
        || locked_namespace != key_prefix
        || locked_status != "applied"
    {
        return Err(anyhow::anyhow!("migration_batch_not_active"));
    }
    let items: Vec<(String, Vec<u8>, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT state, state_digest, payload, expires_at
         FROM public.security_state_migration_items
         WHERE batch_id = $1
         ORDER BY state
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("migration journal items read failed"))?;
    for (state, digest, payload, expires_at) in &items {
        let result = sqlx::query(
            "DELETE FROM public.oauth_authorization_transactions
             WHERE state = $1
               AND state_digest = $2
               AND transaction = $3
               AND expires_at = $4
               AND state_key_version = 1
               AND state_key_family = 3
               AND state_key_namespace = $5
               AND state_key_logical_key = $1",
        )
        .bind(state)
        .bind(digest)
        .bind(payload)
        .bind(expires_at)
        .bind(key_prefix)
        .execute(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("oauth migration rollback delete failed"))?;
        if result.rows_affected() != 1 {
            return Err(anyhow::anyhow!("oauth_migration_rollback_conflict"));
        }
    }
    sqlx::query(
        "UPDATE public.security_state_migration_batches
         SET status = 'rolled_back', rolled_back_at = CURRENT_TIMESTAMP
         WHERE batch_id = $1 AND status = 'applied'",
    )
    .bind(batch_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("migration journal update failed"))?;
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("migration rollback commit failed"))?;
    Ok(items.len() as u64)
}

async fn read_oauth_candidates(
    redis_url: &str,
    key_prefix: &str,
) -> anyhow::Result<Vec<OAuthMigrationCandidate>> {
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
    let pattern = format!("{key_prefix}:oauth:state:*");
    let mut cursor = 0_u64;
    let mut candidates = Vec::new();
    let mut states = HashSet::new();
    let mut digests = HashSet::new();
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
            let suffix = key
                .strip_prefix(&format!("{key_prefix}:"))
                .unwrap_or_default();
            let state = suffix.strip_prefix("oauth:state:").unwrap_or_default();
            let typed_key = crate::security_state_key::SecurityStateKey::oauth(key_prefix, state)
                .map_err(|_| anyhow::anyhow!("oauth migration key invalid"))?;
            let ttl_ms: i64 = redis::cmd("PTTL")
                .arg(&key)
                .query_async(&mut connection)
                .await
                .map_err(|_| anyhow::anyhow!("redis ttl unavailable"))?;
            if ttl_ms <= 0 {
                return Err(anyhow::anyhow!("oauth migration ttl invalid"));
            }
            let raw: String = connection
                .get(&key)
                .await
                .map_err(|_| anyhow::anyhow!("oauth migration value unavailable"))?;
            let payload: Value =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("oauth payload invalid"))?;
            if payload.get("version").and_then(Value::as_u64) != Some(1)
                || payload.get("state").and_then(Value::as_str) != Some(state)
            {
                return Err(anyhow::anyhow!("oauth payload invalid"));
            }
            let transaction: OAuthAuthorizationTransaction =
                serde_json::from_value(payload.clone())
                    .map_err(|_| anyhow::anyhow!("oauth payload invalid"))?;
            if !transaction.valid_at(state, now_seconds) {
                return Err(anyhow::anyhow!("oauth payload invalid"));
            }
            let expires_at = Utc
                .timestamp_opt(transaction.expires_at(), 0)
                .single()
                .ok_or_else(|| anyhow::anyhow!("oauth expiry invalid"))?;
            if !states.insert(state.to_owned()) || !digests.insert(*typed_key.digest()) {
                return Err(anyhow::anyhow!("oauth migration duplicate"));
            }
            candidates.push(OAuthMigrationCandidate {
                state: state.to_owned(),
                payload,
                expires_at,
                digest: *typed_key.digest(),
            });
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    Ok(candidates)
}

async fn oauth_target_state_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    key_prefix: &str,
    candidate: &OAuthMigrationCandidate,
) -> anyhow::Result<MigrationTargetState> {
    let row: Option<OAuthTargetRow> = sqlx::query_as(
        "SELECT transaction, expires_at, state_key_version, state_key_family,
                state_key_namespace, state_key_logical_key, state_digest
         FROM public.oauth_authorization_transactions WHERE state_digest = $1",
    )
    .bind(candidate.digest.to_vec())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
    if let Some((payload, expires_at, version, family, namespace, logical, _)) = row {
        if version.is_none() && family.is_none() && namespace.is_none() && logical.is_none() {
            return Ok(MigrationTargetState::Legacy);
        }
        return Ok(
            if version == Some(1)
                && family == Some(3)
                && namespace.as_deref() == Some(key_prefix)
                && logical.as_deref() == Some(candidate.state.as_str())
                && payload == candidate.payload
                && expires_at == candidate.expires_at
            {
                MigrationTargetState::Matching
            } else {
                MigrationTargetState::Mismatch
            },
        );
    }
    let legacy_exists: Option<i64> = sqlx::query_scalar(
        "SELECT 1::BIGINT FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&candidate.state)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("postgres read unavailable"))?;
    Ok(if legacy_exists.is_some() {
        MigrationTargetState::Legacy
    } else {
        MigrationTargetState::Missing
    })
}
