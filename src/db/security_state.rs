use crate::security_state_key::SecurityStateKey;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;

const MAX_COUNT: i64 = i64::MAX;
const MAX_TTL_SECONDS: i64 = 365 * 24 * 60 * 60;

// Keep each security-state operation bounded while preserving an explicit
// Unavailable result when a database decision cannot be confirmed.
const SECURITY_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(1);
const SECURITY_STATEMENT_TIMEOUT: Duration = Duration::from_secs(3);
const SECURITY_LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const SECURITY_STATE_NOW_SETTING: &str = "keylo.security_state_now";
const SECURITY_STATE_NOW_SQL: &str =
    "COALESCE(current_setting('keylo.security_state_now', true)::timestamptz, CURRENT_TIMESTAMP)";

/// K1.1 PostgreSQL 安全状态操作的固定时间预算。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityStateTimeoutBudget {
    /// 获取连接和建立事务的最长等待时间。
    pub acquire: Duration,
    /// 事务内 SQL 的最长执行时间。
    pub statement: Duration,
    /// PostgreSQL 行锁等待的最长时间。
    pub lock: Duration,
}

/// 返回经过代码使用的安全状态时间预算，供 Rust 验收和运行诊断复核。
pub const fn security_state_timeout_budget() -> SecurityStateTimeoutBudget {
    SecurityStateTimeoutBudget {
        acquire: SECURITY_ACQUIRE_TIMEOUT,
        statement: SECURITY_STATEMENT_TIMEOUT,
        lock: SECURITY_LOCK_TIMEOUT,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allowed { count: i64 },
    Exhausted { count: i64 },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatePairDecision {
    Allowed { count_a: i64, count_b: i64 },
    Exhausted { count_a: i64, count_b: i64 },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// 顺序额度结果保留后项是否实际执行，避免把跳过写入误报为零计数。
pub enum SequentialRateDecision {
    Allowed { count_a: i64, count_b: i64 },
    Exhausted { count_a: i64, count_b: Option<i64> },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginLockDecision {
    Unlocked,
    Locked,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupDecision {
    Removed { rows: u64 },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailureDecision {
    Recorded { count: i64 },
    Locked,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginClearDecision {
    Cleared,
    Locked,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginRecheckDecision {
    Cleared,
    Locked,
    StaleCredentialOrSubject,
    Unavailable,
}

/// PostgreSQL-backed security-state operations for K1.2.
///
/// This adapter is intentionally separate from AppState while the fixed-vector
/// and failure-injection acceptance is running. Existing Redis entry points
/// remain authoritative until a later切换 PR is accepted.
pub struct PostgresSecurityStateStore<'a> {
    pool: &'a PgPool,
    fixed_now: Option<DateTime<Utc>>,
}

impl<'a> PostgresSecurityStateStore<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self {
            pool,
            fixed_now: None,
        }
    }

    /// 为固定向量提供测试专用的数据库时间，不用于运行时入口。
    #[doc(hidden)]
    pub fn new_with_fixed_time(pool: &'a PgPool, now: DateTime<Utc>) -> Self {
        Self {
            pool,
            fixed_now: Some(now),
        }
    }
}

mod lock;
mod login;
mod maintenance;
mod rate;

async fn begin_security_transaction(
    pool: &PgPool,
    fixed_now: Option<DateTime<Utc>>,
) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut transaction = tokio::time::timeout(SECURITY_ACQUIRE_TIMEOUT, pool.begin())
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!("{}ms", SECURITY_STATEMENT_TIMEOUT.as_millis()))
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(format!("{}ms", SECURITY_LOCK_TIMEOUT.as_millis()))
        .execute(&mut *transaction)
        .await?;
    if let Some(now) = fixed_now {
        sqlx::query("SELECT set_config($1, $2, true)")
            .bind(SECURITY_STATE_NOW_SETTING)
            .bind(now.to_rfc3339())
            .execute(&mut *transaction)
            .await?;
    }
    Ok(transaction)
}
async fn database_now(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {SECURITY_STATE_NOW_SQL}"
    )))
    .fetch_one(&mut **transaction)
    .await
}

fn valid_scope(scope: &str) -> bool {
    matches!(scope, "source" | "principal" | "service" | "machine")
}

fn valid_digest(key_digest: &[u8]) -> bool {
    key_digest.len() == 32
}

fn lock_metadata_is_valid(
    typed_key: Option<&SecurityStateKey>,
    version: Option<i16>,
    family: Option<i16>,
    namespace: Option<&str>,
    logical_key: Option<&str>,
) -> bool {
    match typed_key {
        Some(key) => lock_metadata_matches(key, version, family, namespace, logical_key),
        None => lock_metadata_is_legacy(version, family, namespace, logical_key),
    }
}

fn lock_metadata_matches(
    key: &SecurityStateKey,
    version: Option<i16>,
    family: Option<i16>,
    namespace: Option<&str>,
    logical_key: Option<&str>,
) -> bool {
    version == Some(i16::from(key.version()))
        && family == Some(i16::from(key.family() as u8))
        && namespace == Some(key.namespace())
        && logical_key == Some(key.logical_key())
}

fn lock_metadata_is_legacy(
    version: Option<i16>,
    family: Option<i16>,
    namespace: Option<&str>,
    logical_key: Option<&str>,
) -> bool {
    version.is_none() && family.is_none() && namespace.is_none() && logical_key.is_none()
}

/// 同一作用域和摘要不能在成对操作中重复计数。
fn same_rate_key(scope_a: &str, key_digest_a: &[u8], scope_b: &str, key_digest_b: &[u8]) -> bool {
    scope_a == scope_b && key_digest_a == key_digest_b
}

#[cfg(test)]
mod tests {
    use super::{security_state_timeout_budget, valid_digest, valid_scope};

    #[test]
    fn validates_fixed_security_state_boundaries() {
        assert!(valid_scope("source"));
        assert!(valid_scope("principal"));
        assert!(valid_scope("service"));
        assert!(valid_scope("machine"));
        assert!(!valid_scope("unknown"));
        assert!(valid_digest(&[0; 32]));
        assert!(!valid_digest(&[0; 31]));
        assert!(!valid_digest(&[0; 33]));
    }

    #[test]
    fn exposes_the_fixed_security_state_timeout_budget() {
        let budget = security_state_timeout_budget();
        assert_eq!(budget.acquire, std::time::Duration::from_secs(1));
        assert_eq!(budget.lock, std::time::Duration::from_secs(1));
        assert_eq!(budget.statement, std::time::Duration::from_secs(3));
        assert!(budget.acquire <= budget.lock);
        assert!(budget.lock <= budget.statement);
    }
}
