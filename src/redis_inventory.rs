//! 只读 Redis 状态盘点工具。
//!
//! 该模块只读取 key、TTL、Redis server time 和 OAuth state JSON 元数据。
//! 它不会删除、更新或复制任何 Redis 记录。安全状态 key 仍需要稳定的
//! Redis key 到 PostgreSQL digest 映射，因此报告会保留 `mapping_missing`。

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
    pub mapping_missing: Vec<String>,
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
        inspect_oauth_state(connection, key, suffix, ttl, report).await?;
    } else if matches!(family, "auth") {
        let nested = suffix.split(':').nth(1).unwrap_or("unknown");
        if matches!(nested, "rate" | "fail" | "lock") {
            report.mapping_missing.push(format!("auth:{nested}"));
        }
    }
    Ok(())
}

async fn inspect_oauth_state(
    connection: &mut redis::aio::MultiplexedConnection,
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
    if canonical_uuid_v4(state) {
        report.oauth.canonical_state_keys += 1;
    } else {
        report.oauth.noncanonical_state_keys += 1;
    }
    let payload: Option<String> = connection.get(key).await?;
    let Some(payload) = payload else {
        report.oauth.malformed_payloads += 1;
        return Ok(());
    };
    let value: Value = match serde_json::from_str(&payload) {
        Ok(value) => value,
        Err(_) => {
            report.oauth.malformed_payloads += 1;
            return Ok(());
        }
    };
    if value.get("version").and_then(Value::as_u64) != Some(1) {
        report.oauth.unknown_version_payloads += 1;
    } else if ttl > 0 && value.get("state").and_then(Value::as_str) == Some(state) {
        report.oauth.valid_payloads += 1;
    } else {
        report.oauth.malformed_payloads += 1;
    }
    Ok(())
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
}
