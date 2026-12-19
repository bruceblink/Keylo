//! 只读 Redis 状态盘点工具。
//!
//! 该模块只读取 key、TTL、Redis server time 和 OAuth state JSON 元数据。
//! 它不会删除、更新或复制任何 Redis 记录。当前包含 legacy key 的只读
//! mapping preflight；`mapping_missing` 只记录未能安全编码的 family，不能
//! 解释为旧状态已经迁移或 AppState 已经切换。

use crate::security_state_key::SecurityStateKey;
use redis::AsyncCommands;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RedisInventoryReport {
    pub key_prefix: String,
    pub server_time_unix_ms: i64,
    pub total_keys: u64,
    pub families: BTreeMap<String, FamilySummary>,
    pub oauth: OAuthSummary,
    /// 可按 v1 规则编码的 legacy key family 计数，不包含原 key 或 digest。
    pub mapping_ready: BTreeMap<String, u64>,
    /// 无法安全编码的 legacy key family 计数，不包含原 key 或 state。
    pub mapping_invalid: BTreeMap<String, u64>,
    /// 兼容旧报告的未映射 family 列表；只写 family 标签。
    pub mapping_missing: Vec<String>,
}

/// legacy Redis key 的只读映射结果。
///
/// 该值只供盘点和 Rust 验收使用，不执行数据库写入或 Redis 状态变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyKeyMapping {
    Rate {
        digest: [u8; 32],
        bucket: i64,
    },
    Lock {
        digest: [u8; 32],
        family: &'static str,
    },
    OAuth {
        digest: [u8; 32],
    },
    Invalid {
        family: &'static str,
    },
}

impl LegacyKeyMapping {
    pub fn family(&self) -> &'static str {
        match self {
            Self::Rate { .. } => "auth:rate",
            Self::Lock { family, .. } => family,
            Self::OAuth { .. } => "oauth:state",
            Self::Invalid { family } => family,
        }
    }

    fn is_ready(&self) -> bool {
        !matches!(self, Self::Invalid { .. })
    }
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct FamilySummary {
    pub key_count: u64,
    pub expired_or_missing_ttl: u64,
    pub persistent_ttl: u64,
    pub min_ttl_ms: Option<i64>,
    pub max_ttl_ms: Option<i64>,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct OAuthSummary {
    pub total_keys: u64,
    pub canonical_state_keys: u64,
    pub noncanonical_state_keys: u64,
    pub expired_or_missing_ttl: u64,
    pub valid_payloads: u64,
    pub unknown_version_payloads: u64,
    pub malformed_payloads: u64,
}

/// Scan one configured Redis key namespace without changing Redis state.
pub async fn scan_inventory(
    redis_url: &str,
    key_prefix: &str,
) -> Result<RedisInventoryReport, redis::RedisError> {
    let client = redis::Client::open(redis_url)?;
    let mut connection = client.get_multiplexed_async_connection().await?;
    let server_time_unix_ms = redis_server_time_ms(&mut connection).await?;
    let pattern = format!("{key_prefix}:*");
    let mut cursor = 0_u64;
    let mut report = RedisInventoryReport {
        key_prefix: key_prefix.to_owned(),
        server_time_unix_ms,
        total_keys: 0,
        families: BTreeMap::new(),
        oauth: OAuthSummary::default(),
        mapping_ready: BTreeMap::new(),
        mapping_invalid: BTreeMap::new(),
        mapping_missing: Vec::new(),
    };

    loop {
        let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(256)
            .query_async(&mut connection)
            .await?;
        for key in keys {
            inspect_key(&mut connection, key_prefix, &key, &mut report).await?;
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }

    report.mapping_missing.sort();
    report.mapping_missing.dedup();
    Ok(report)
}

async fn redis_server_time_ms(
    connection: &mut redis::aio::MultiplexedConnection,
) -> Result<i64, redis::RedisError> {
    let (seconds, micros): (i64, i64) = redis::cmd("TIME").query_async(connection).await?;
    Ok(seconds.saturating_mul(1_000) + micros / 1_000)
}

async fn inspect_key(
    connection: &mut redis::aio::MultiplexedConnection,
    key_prefix: &str,
    key: &str,
    report: &mut RedisInventoryReport,
) -> Result<(), redis::RedisError> {
    report.total_keys += 1;
    let suffix = key.strip_prefix(&format!("{key_prefix}:"));
    let Some(suffix) = suffix else {
        add_family(report, "unknown", None);
        return Ok(());
    };
    let family = suffix.split(':').next().unwrap_or("unknown");
    let ttl: i64 = redis::cmd("PTTL").arg(key).query_async(connection).await?;
    add_family(report, family, Some(ttl));

    if family == "oauth" && suffix.starts_with("oauth:state:") {
        inspect_oauth_state(connection, key_prefix, key, suffix, ttl, report).await?;
    } else {
        record_mapping(report, &map_legacy_suffix(key_prefix, suffix));
    }
    Ok(())
}

async fn inspect_oauth_state(
    connection: &mut redis::aio::MultiplexedConnection,
    key_prefix: &str,
    key: &str,
    suffix: &str,
    ttl: i64,
    report: &mut RedisInventoryReport,
) -> Result<(), redis::RedisError> {
    report.oauth.total_keys += 1;
    if ttl <= 0 {
        report.oauth.expired_or_missing_ttl += 1;
    }
    let state = suffix.strip_prefix("oauth:state:").unwrap_or_default();
    let mapping = map_legacy_suffix(key_prefix, suffix);
    if canonical_uuid_v4(state) {
        report.oauth.canonical_state_keys += 1;
    } else {
        report.oauth.noncanonical_state_keys += 1;
    }
    let payload: Option<String> = connection.get(key).await?;
    let Some(payload) = payload else {
        report.oauth.malformed_payloads += 1;
        record_mapping_invalid(report, mapping.family());
        return Ok(());
    };
    let value: Value = match serde_json::from_str(&payload) {
        Ok(value) => value,
        Err(_) => {
            report.oauth.malformed_payloads += 1;
            record_mapping_invalid(report, mapping.family());
            return Ok(());
        }
    };
    if value.get("version").and_then(Value::as_u64) != Some(1) {
        report.oauth.unknown_version_payloads += 1;
        record_mapping_invalid(report, mapping.family());
    } else if ttl > 0 && value.get("state").and_then(Value::as_str) == Some(state) {
        report.oauth.valid_payloads += 1;
        record_mapping(report, &mapping);
    } else {
        report.oauth.malformed_payloads += 1;
        record_mapping_invalid(report, mapping.family());
    }
    Ok(())
}

/// 解析一个 legacy suffix 并计算 v1 摘要，不暴露来源标识符。
/// Rate bucket 单独保存，不拼入摘要身份。
pub fn map_legacy_suffix(key_prefix: &str, suffix: &str) -> LegacyKeyMapping {
    if let Some(rest) = suffix.strip_prefix("auth:rate:") {
        let Some((logical_key, bucket)) = rest.rsplit_once(':') else {
            return LegacyKeyMapping::Invalid {
                family: "auth:rate",
            };
        };
        let Ok(bucket) = bucket.parse::<i64>() else {
            return LegacyKeyMapping::Invalid {
                family: "auth:rate",
            };
        };
        if bucket < 0 || logical_key.is_empty() {
            return LegacyKeyMapping::Invalid {
                family: "auth:rate",
            };
        }
        return SecurityStateKey::rate(key_prefix, logical_key)
            .map(|key| LegacyKeyMapping::Rate {
                digest: *key.digest(),
                bucket,
            })
            .unwrap_or(LegacyKeyMapping::Invalid {
                family: "auth:rate",
            });
    }
    if let Some(principal) = suffix.strip_prefix("auth:fail:") {
        return map_lock_key(key_prefix, principal, "auth:fail");
    }
    if let Some(principal) = suffix.strip_prefix("auth:lock:") {
        return map_lock_key(key_prefix, principal, "auth:lock");
    }
    if let Some(state) = suffix.strip_prefix("oauth:state:") {
        return SecurityStateKey::oauth(key_prefix, state)
            .map(|key| LegacyKeyMapping::OAuth {
                digest: *key.digest(),
            })
            .unwrap_or(LegacyKeyMapping::Invalid {
                family: "oauth:state",
            });
    }
    if suffix.starts_with("auth:rate") {
        return LegacyKeyMapping::Invalid {
            family: "auth:rate",
        };
    }
    if suffix.starts_with("auth:fail") {
        return LegacyKeyMapping::Invalid {
            family: "auth:fail",
        };
    }
    if suffix.starts_with("auth:lock") {
        return LegacyKeyMapping::Invalid {
            family: "auth:lock",
        };
    }
    if suffix.starts_with("oauth:state") {
        return LegacyKeyMapping::Invalid {
            family: "oauth:state",
        };
    }
    LegacyKeyMapping::Invalid { family: "unknown" }
}

fn map_lock_key(key_prefix: &str, principal: &str, family: &'static str) -> LegacyKeyMapping {
    if principal.is_empty() {
        return LegacyKeyMapping::Invalid { family };
    }
    SecurityStateKey::lock(key_prefix, principal)
        .map(|key| LegacyKeyMapping::Lock {
            digest: *key.digest(),
            family,
        })
        .unwrap_or(LegacyKeyMapping::Invalid { family })
}

fn record_mapping(report: &mut RedisInventoryReport, mapping: &LegacyKeyMapping) {
    if mapping.is_ready() {
        *report
            .mapping_ready
            .entry(mapping.family().to_owned())
            .or_default() += 1;
    } else {
        record_mapping_invalid(report, mapping.family());
    }
}

fn record_mapping_invalid(report: &mut RedisInventoryReport, family: &str) {
    *report.mapping_invalid.entry(family.to_owned()).or_default() += 1;
    report.mapping_missing.push(family.to_owned());
}

fn add_family(report: &mut RedisInventoryReport, family: &str, ttl: Option<i64>) {
    let summary = report.families.entry(family.to_owned()).or_default();
    summary.key_count += 1;
    let Some(ttl) = ttl else {
        return;
    };
    if ttl <= 0 {
        summary.expired_or_missing_ttl += 1;
    } else {
        summary.min_ttl_ms = Some(summary.min_ttl_ms.map_or(ttl, |value| value.min(ttl)));
        summary.max_ttl_ms = Some(summary.max_ttl_ms.map_or(ttl, |value| value.max(ttl)));
    }
    if ttl == -1 {
        summary.persistent_ttl += 1;
    }
}

fn canonical_uuid_v4(value: &str) -> bool {
    let Ok(uuid) = Uuid::parse_str(value) else {
        return false;
    };
    uuid.to_string() == value && uuid.get_version() == Some(uuid::Version::Random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uuid_v4_classification_is_strict() {
        let uuid = Uuid::new_v4().to_string();
        assert!(canonical_uuid_v4(&uuid));
        assert!(!canonical_uuid_v4(&uuid.to_uppercase()));
        assert!(!canonical_uuid_v4("legacy-state"));
    }

    #[test]
    fn family_summary_tracks_ttl_without_key_values() {
        let mut report = RedisInventoryReport {
            key_prefix: "fixture".to_owned(),
            server_time_unix_ms: 1,
            total_keys: 0,
            families: BTreeMap::new(),
            oauth: OAuthSummary::default(),
            mapping_ready: BTreeMap::new(),
            mapping_invalid: BTreeMap::new(),
            mapping_missing: Vec::new(),
        };
        add_family(&mut report, "auth", Some(2000));
        add_family(&mut report, "auth", Some(1000));
        add_family(&mut report, "auth", Some(-1));
        let family = report.families.get("auth").expect("auth summary");
        assert_eq!(family.key_count, 3);
        assert_eq!(family.min_ttl_ms, Some(1000));
        assert_eq!(family.max_ttl_ms, Some(2000));
        assert_eq!(family.persistent_ttl, 1);
        assert_eq!(family.expired_or_missing_ttl, 1);
    }

    #[test]
    fn rate_mapping_keeps_internal_colons_and_bucket_separate() {
        let mapping = map_legacy_suffix("fixture", "auth:rate:logical:with:colon:42");
        let LegacyKeyMapping::Rate { digest, bucket } = mapping else {
            panic!("expected rate mapping");
        };
        assert_eq!(bucket, 42);
        let expected =
            SecurityStateKey::rate("fixture", "logical:with:colon").expect("expected rate key");
        assert_eq!(digest, *expected.digest());
    }

    #[test]
    fn fail_and_lock_mapping_share_one_digest() {
        let fail = map_legacy_suffix("fixture", "auth:fail:principal");
        let lock = map_legacy_suffix("fixture", "auth:lock:principal");
        let LegacyKeyMapping::Lock {
            digest: fail_digest,
            family: fail_family,
        } = fail
        else {
            panic!("expected fail lock mapping");
        };
        let LegacyKeyMapping::Lock {
            digest: lock_digest,
            family: lock_family,
        } = lock
        else {
            panic!("expected lock mapping");
        };
        assert_eq!(fail_digest, lock_digest);
        assert_eq!(fail_family, "auth:fail");
        assert_eq!(lock_family, "auth:lock");
    }

    #[test]
    fn malformed_mapping_reports_only_family_label() {
        assert_eq!(
            map_legacy_suffix("fixture", "auth:rate:principal:-1"),
            LegacyKeyMapping::Invalid {
                family: "auth:rate"
            }
        );
        assert_eq!(
            map_legacy_suffix("fixture", "oauth:state:not-canonical"),
            LegacyKeyMapping::Invalid {
                family: "oauth:state"
            }
        );
        assert_eq!(
            map_legacy_suffix("fixture", "unknown:raw-value"),
            LegacyKeyMapping::Invalid { family: "unknown" }
        );
    }
}
