use crate::security_state_key::{SecurityStateKey, SecurityStateKeyFamily};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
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

    /// 校验 typed key 状态族后消耗一个限流桶。
    ///
    /// 该包装在同一 PostgreSQL 事务中写入 digest metadata。
    pub async fn consume_rate_typed(
        &self,
        scope: &str,
        key: &SecurityStateKey,
        window_seconds: i64,
        limit: i64,
    ) -> RateDecision {
        if key.family() != SecurityStateKeyFamily::Rate
            || !valid_scope(scope)
            || !valid_digest(key.digest())
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit <= 0
        {
            return RateDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return RateDecision::Unavailable,
        };
        let result =
            consume_rate_in_transaction_typed(&mut transaction, scope, key, window_seconds, limit)
                .await;
        let Some((count, allowed)) = result.ok().flatten() else {
            return RateDecision::Unavailable;
        };
        if transaction.commit().await.is_err() {
            return RateDecision::Unavailable;
        }
        if allowed {
            RateDecision::Allowed { count }
        } else {
            RateDecision::Exhausted { count }
        }
    }

    /// 校验两个 typed key 状态族后消耗两个限流桶。
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_rate_pair_typed(
        &self,
        scope_a: &str,
        key_a: &SecurityStateKey,
        limit_a: i64,
        scope_b: &str,
        key_b: &SecurityStateKey,
        limit_b: i64,
        window_seconds: i64,
    ) -> RatePairDecision {
        if key_a.family() != SecurityStateKeyFamily::Rate
            || key_b.family() != SecurityStateKeyFamily::Rate
            || !valid_scope(scope_a)
            || !valid_scope(scope_b)
            || !valid_digest(key_a.digest())
            || !valid_digest(key_b.digest())
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit_a <= 0
            || limit_b <= 0
            || same_rate_key(scope_a, key_a.digest(), scope_b, key_b.digest())
        {
            return RatePairDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return RatePairDecision::Unavailable,
        };
        let first = consume_rate_in_transaction_typed(
            &mut transaction,
            scope_a,
            key_a,
            window_seconds,
            limit_a,
        )
        .await;
        let second = consume_rate_in_transaction_typed(
            &mut transaction,
            scope_b,
            key_b,
            window_seconds,
            limit_b,
        )
        .await;
        let Some((count_a, allowed_a)) = first.ok().flatten() else {
            return RatePairDecision::Unavailable;
        };
        let Some((count_b, allowed_b)) = second.ok().flatten() else {
            return RatePairDecision::Unavailable;
        };
        if transaction.commit().await.is_err() {
            return RatePairDecision::Unavailable;
        }
        if allowed_a && allowed_b {
            RatePairDecision::Allowed { count_a, count_b }
        } else {
            RatePairDecision::Exhausted { count_a, count_b }
        }
    }

    /// 校验状态族后按旧顺序消耗两个限流桶。
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_rate_sequential_typed(
        &self,
        scope_a: &str,
        key_a: &SecurityStateKey,
        limit_a: i64,
        scope_b: &str,
        key_b: &SecurityStateKey,
        limit_b: i64,
        window_seconds: i64,
    ) -> SequentialRateDecision {
        if key_a.family() != SecurityStateKeyFamily::Rate
            || key_b.family() != SecurityStateKeyFamily::Rate
            || !valid_scope(scope_a)
            || !valid_scope(scope_b)
            || !valid_digest(key_a.digest())
            || !valid_digest(key_b.digest())
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit_a <= 0
            || limit_b <= 0
            || same_rate_key(scope_a, key_a.digest(), scope_b, key_b.digest())
        {
            return SequentialRateDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return SequentialRateDecision::Unavailable,
        };
        let Some((count_a, allowed_a)) = consume_rate_in_transaction_typed(
            &mut transaction,
            scope_a,
            key_a,
            window_seconds,
            limit_a,
        )
        .await
        .ok()
        .flatten() else {
            return SequentialRateDecision::Unavailable;
        };
        if !allowed_a {
            if transaction.commit().await.is_err() {
                return SequentialRateDecision::Unavailable;
            }
            return SequentialRateDecision::Exhausted {
                count_a,
                count_b: None,
            };
        }
        let Some((count_b, allowed_b)) = consume_rate_in_transaction_typed(
            &mut transaction,
            scope_b,
            key_b,
            window_seconds,
            limit_b,
        )
        .await
        .ok()
        .flatten() else {
            return SequentialRateDecision::Unavailable;
        };
        if transaction.commit().await.is_err() {
            return SequentialRateDecision::Unavailable;
        }
        if allowed_b {
            SequentialRateDecision::Allowed { count_a, count_b }
        } else {
            SequentialRateDecision::Exhausted {
                count_a,
                count_b: Some(count_b),
            }
        }
    }

    /// Atomically increments one fixed-window quota bucket.
    pub async fn consume_rate(
        &self,
        scope: &str,
        key_digest: &[u8],
        window_seconds: i64,
        limit: i64,
    ) -> RateDecision {
        if !valid_scope(scope)
            || !valid_digest(key_digest)
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit <= 0
        {
            return RateDecision::Unavailable;
        }

        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return RateDecision::Unavailable,
        };
        let result =
            consume_rate_in_transaction(&mut transaction, scope, key_digest, window_seconds, limit)
                .await;

        let (count, allowed) = match result {
            Ok(value) => value,
            Err(_) => return RateDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return RateDecision::Unavailable;
        }
        if allowed {
            RateDecision::Allowed { count }
        } else {
            RateDecision::Exhausted { count }
        }
    }

    /// Atomically consumes two quota buckets in one PostgreSQL transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_rate_pair(
        &self,
        scope_a: &str,
        key_digest_a: &[u8],
        limit_a: i64,
        scope_b: &str,
        key_digest_b: &[u8],
        limit_b: i64,
        window_seconds: i64,
    ) -> RatePairDecision {
        if !valid_scope(scope_a)
            || !valid_scope(scope_b)
            || !valid_digest(key_digest_a)
            || !valid_digest(key_digest_b)
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit_a <= 0
            || limit_b <= 0
            || same_rate_key(scope_a, key_digest_a, scope_b, key_digest_b)
        {
            return RatePairDecision::Unavailable;
        }

        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return RatePairDecision::Unavailable,
        };
        let first = consume_rate_in_transaction(
            &mut transaction,
            scope_a,
            key_digest_a,
            window_seconds,
            limit_a,
        )
        .await;
        let second = consume_rate_in_transaction(
            &mut transaction,
            scope_b,
            key_digest_b,
            window_seconds,
            limit_b,
        )
        .await;

        let (count_a, allowed_a) = match first {
            Ok(value) => value,
            Err(_) => return RatePairDecision::Unavailable,
        };
        let (count_b, allowed_b) = match second {
            Ok(value) => value,
            Err(_) => return RatePairDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return RatePairDecision::Unavailable;
        }
        if allowed_a && allowed_b {
            RatePairDecision::Allowed { count_a, count_b }
        } else {
            RatePairDecision::Exhausted { count_a, count_b }
        }
    }

    /// 按旧认证入口的顺序执行两个额度；首项超限时提交首项计数并跳过后项。
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_rate_sequential(
        &self,
        scope_a: &str,
        key_digest_a: &[u8],
        limit_a: i64,
        scope_b: &str,
        key_digest_b: &[u8],
        limit_b: i64,
        window_seconds: i64,
    ) -> SequentialRateDecision {
        if !valid_scope(scope_a)
            || !valid_scope(scope_b)
            || !valid_digest(key_digest_a)
            || !valid_digest(key_digest_b)
            || window_seconds <= 0
            || window_seconds > MAX_TTL_SECONDS
            || limit_a <= 0
            || limit_b <= 0
            || same_rate_key(scope_a, key_digest_a, scope_b, key_digest_b)
        {
            return SequentialRateDecision::Unavailable;
        }

        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return SequentialRateDecision::Unavailable,
        };
        let (count_a, allowed_a) = match consume_rate_in_transaction(
            &mut transaction,
            scope_a,
            key_digest_a,
            window_seconds,
            limit_a,
        )
        .await
        {
            Ok(value) => value,
            Err(_) => return SequentialRateDecision::Unavailable,
        };
        if !allowed_a {
            if transaction.commit().await.is_err() {
                return SequentialRateDecision::Unavailable;
            }
            return SequentialRateDecision::Exhausted {
                count_a,
                count_b: None,
            };
        }

        let (count_b, allowed_b) = match consume_rate_in_transaction(
            &mut transaction,
            scope_b,
            key_digest_b,
            window_seconds,
            limit_b,
        )
        .await
        {
            Ok(value) => value,
            Err(_) => return SequentialRateDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return SequentialRateDecision::Unavailable;
        }
        if allowed_b {
            SequentialRateDecision::Allowed { count_a, count_b }
        } else {
            SequentialRateDecision::Exhausted {
                count_a,
                count_b: Some(count_b),
            }
        }
    }

    /// Deletes at most `batch_size` expired rows per table without waiting for
    /// row locks held by online writers. Active locks and valid windows remain.
    pub async fn cleanup_expired(&self, batch_size: i64) -> CleanupDecision {
        if !(1..=1000).contains(&batch_size) {
            return CleanupDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return CleanupDecision::Unavailable,
        };
        let rates = match sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM public.security_rate_buckets
             WHERE ctid IN (
                 SELECT ctid
                 FROM public.security_rate_buckets
                 WHERE expires_at <= {SECURITY_STATE_NOW_SQL}
                 ORDER BY expires_at
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )"
        )))
        .bind(batch_size)
        .execute(&mut *transaction)
        .await
        {
            Ok(result) => result.rows_affected(),
            Err(_) => return CleanupDecision::Unavailable,
        };
        let locks = match sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM public.security_login_states
             WHERE ctid IN (
                 SELECT ctid
                 FROM public.security_login_states
                 WHERE (failure_expires_at IS NOT NULL
                        AND failure_expires_at <= {SECURITY_STATE_NOW_SQL}
                        AND (locked_until IS NULL OR locked_until <= {SECURITY_STATE_NOW_SQL}))
                    OR (failure_expires_at IS NULL
                        AND locked_until IS NOT NULL
                        AND locked_until <= {SECURITY_STATE_NOW_SQL})
                 ORDER BY COALESCE(failure_expires_at, locked_until)
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )"
        )))
        .bind(batch_size)
        .execute(&mut *transaction)
        .await
        {
            Ok(result) => result.rows_affected(),
            Err(_) => return CleanupDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return CleanupDecision::Unavailable;
        }
        CleanupDecision::Removed {
            rows: rates + locks,
        }
    }

    /// 读取 typed lock 标记。若摘要对应旧行或 metadata 不匹配，则保守拒绝。
    pub async fn check_login_lock_typed(&self, key: &SecurityStateKey) -> LoginLockDecision {
        if key.family() != SecurityStateKeyFamily::Lock {
            return LoginLockDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1",
        )
        .bind(key.digest())
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(row) => row,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginLockDecision::Unavailable;
            }
            return LoginLockDecision::Unlocked;
        };
        if !lock_metadata_matches(
            key,
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginLockDecision::Unavailable;
        }
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let decision = if locked_until.is_some_and(|until| until > now) {
            LoginLockDecision::Locked
        } else {
            LoginLockDecision::Unlocked
        };
        if transaction.commit().await.is_err() {
            return LoginLockDecision::Unavailable;
        }
        decision
    }

    /// Reads the authoritative lock marker using PostgreSQL time.
    pub async fn check_login_lock(&self, key_digest: &[u8]) -> LoginLockDecision {
        if !valid_digest(key_digest) {
            return LoginLockDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let result = sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(sqlx::AssertSqlSafe(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1",
        ))
        .bind(key_digest)
        .fetch_optional(&mut *transaction)
        .await;
        let decision = match result {
            Ok(Some((locked_until, version, family, namespace, logical_key)))
                if lock_metadata_is_legacy(
                    version,
                    family,
                    namespace.as_deref(),
                    logical_key.as_deref(),
                ) =>
            {
                let now = match database_now(&mut transaction).await {
                    Ok(now) => now,
                    Err(_) => return LoginLockDecision::Unavailable,
                };
                if locked_until.is_some_and(|until| until > now) {
                    LoginLockDecision::Locked
                } else {
                    LoginLockDecision::Unlocked
                }
            }
            Ok(Some(_)) => return LoginLockDecision::Unavailable,
            Ok(None) => LoginLockDecision::Unlocked,
            Err(_) => LoginLockDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return LoginLockDecision::Unavailable;
        }
        decision
    }

    /// Records one raw login failure and establishes a lock at the threshold.
    /// New rows keep typed metadata NULL for legacy API compatibility.
    pub async fn record_login_failure(
        &self,
        key_digest: &[u8],
        threshold: i64,
        ttl_seconds: i64,
    ) -> LoginFailureDecision {
        if !valid_digest(key_digest)
            || threshold <= 0
            || ttl_seconds <= 0
            || ttl_seconds > MAX_TTL_SECONDS
        {
            return LoginFailureDecision::Unavailable;
        }

        let transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginFailureDecision::Unavailable,
        };
        match record_login_failure_in_transaction(
            transaction,
            key_digest,
            threshold,
            ttl_seconds,
            None,
            self.fixed_now,
        )
        .await
        {
            Ok(Some(decision)) => decision,
            Ok(None) | Err(_) => LoginFailureDecision::Unavailable,
        }
    }

    /// 使用现有锁定转换记录一次 typed 登录失败。
    pub async fn record_login_failure_typed(
        &self,
        key: &SecurityStateKey,
        threshold: i64,
        ttl_seconds: i64,
    ) -> LoginFailureDecision {
        if key.family() != SecurityStateKeyFamily::Lock
            || !valid_digest(key.digest())
            || threshold <= 0
            || ttl_seconds <= 0
            || ttl_seconds > MAX_TTL_SECONDS
        {
            return LoginFailureDecision::Unavailable;
        }
        let transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginFailureDecision::Unavailable,
        };
        match record_login_failure_in_transaction(
            transaction,
            key.digest(),
            threshold,
            ttl_seconds,
            Some(key),
            self.fixed_now,
        )
        .await
        {
            Ok(Some(decision)) => decision,
            Ok(None) | Err(_) => LoginFailureDecision::Unavailable,
        }
    }

    /// Candidate human-password recheck; not wired to authentication handlers.
    ///
    /// The caller must have verified the exact snapshot outside the transaction
    /// and must supply its existing shared login-state digest. Comparing the
    /// stored hash and account snapshot is a conservative interim revision
    /// check, not a new monotonic credential version or a token-issuance API.
    /// `failure_threshold` 用于识别达到阈值但缺少活动锁的迁移异常。
    /// Raw rows inserted by this path keep typed metadata NULL.
    pub async fn recheck_verified_user(
        &self,
        snapshot: &crate::models::User,
        key_digest: &[u8],
        failure_threshold: i64,
    ) -> LoginRecheckDecision {
        if !valid_digest(key_digest) || failure_threshold <= 0 {
            return LoginRecheckDecision::Unavailable;
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            recheck_verified_user_transaction(
                self.pool,
                snapshot,
                key_digest,
                failure_threshold,
                None,
                self.fixed_now,
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => LoginRecheckDecision::Unavailable,
        }
    }

    /// 使用 typed lock key 复核已验证用户。
    pub async fn recheck_verified_user_typed(
        &self,
        snapshot: &crate::models::User,
        key: &SecurityStateKey,
        failure_threshold: i64,
    ) -> LoginRecheckDecision {
        if key.family() != SecurityStateKeyFamily::Lock || failure_threshold <= 0 {
            return LoginRecheckDecision::Unavailable;
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            recheck_verified_user_transaction(
                self.pool,
                snapshot,
                key.digest(),
                failure_threshold,
                Some(key),
                self.fixed_now,
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => LoginRecheckDecision::Unavailable,
        }
    }

    /// Clears raw failures only after confirming that no active lock exists.
    /// Typed rows are refused so a legacy caller cannot change typed state.
    pub async fn clear_login_failures(&self, key_digest: &[u8]) -> LoginClearDecision {
        if !valid_digest(key_digest) {
            return LoginClearDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1
             FOR UPDATE",
        )
        .bind(key_digest)
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(value) => value,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Cleared;
        };
        if !lock_metadata_is_legacy(
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginClearDecision::Unavailable;
        }

        if locked_until.is_some_and(|locked_until| locked_until > now) {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Locked;
        }

        if sqlx::query(
            "DELETE FROM public.security_login_states
             WHERE key_digest = $1",
        )
        .bind(key_digest)
        .execute(&mut *transaction)
        .await
        .is_err()
        {
            return LoginClearDecision::Unavailable;
        }
        if transaction.commit().await.is_err() {
            return LoginClearDecision::Unavailable;
        }
        LoginClearDecision::Cleared
    }

    /// 校验状态族后清除 typed lock key 的失败记录。
    pub async fn clear_login_failures_typed(&self, key: &SecurityStateKey) -> LoginClearDecision {
        if key.family() != SecurityStateKeyFamily::Lock {
            return LoginClearDecision::Unavailable;
        }
        if !valid_digest(key.digest()) {
            return LoginClearDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1
             FOR UPDATE",
        )
        .bind(key.digest())
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(row) => row,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Cleared;
        };
        if !lock_metadata_matches(
            key,
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginClearDecision::Unavailable;
        }
        if locked_until.is_some_and(|until| until > now) {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Locked;
        }
        if sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
            .bind(key.digest())
            .execute(&mut *transaction)
            .await
            .is_err()
        {
            return LoginClearDecision::Unavailable;
        }
        if transaction.commit().await.is_err() {
            return LoginClearDecision::Unavailable;
        }
        LoginClearDecision::Cleared
    }
}

/// 在一个事务中创建或更新锁定状态，并在 typed 路径校验完整 metadata。
///
/// `None` 表示发现旧行或 metadata 不匹配。该结果不提交事务，调用方会
/// 将其映射为 `Unavailable`，避免旧 digest 被继续计数或清除。
async fn record_login_failure_in_transaction(
    mut transaction: Transaction<'_, Postgres>,
    key_digest: &[u8],
    threshold: i64,
    ttl_seconds: i64,
    typed_key: Option<&SecurityStateKey>,
    fixed_now: Option<DateTime<Utc>>,
) -> Result<Option<LoginFailureDecision>, sqlx::Error> {
    let insert_state = if let Some(key) = typed_key {
        if let Some(now) = fixed_now {
            sqlx::query(
                "INSERT INTO public.security_login_states
                     (key_digest, key_version, key_family, key_namespace, key_logical_key,
                      created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $6)
                 ON CONFLICT (key_digest) DO NOTHING",
            )
            .bind(key_digest)
            .bind(i16::from(key.version()))
            .bind(i16::from(key.family() as u8))
            .bind(key.namespace())
            .bind(key.logical_key())
            .bind(now)
            .execute(&mut *transaction)
            .await
        } else {
            sqlx::query(
                "INSERT INTO public.security_login_states
                     (key_digest, key_version, key_family, key_namespace, key_logical_key)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (key_digest) DO NOTHING",
            )
            .bind(key_digest)
            .bind(i16::from(key.version()))
            .bind(i16::from(key.family() as u8))
            .bind(key.namespace())
            .bind(key.logical_key())
            .execute(&mut *transaction)
            .await
        }
    } else if let Some(now) = fixed_now {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key,
                  created_at, updated_at)
             VALUES ($1, NULL, NULL, NULL, NULL, $2, $2)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .bind(now)
        .execute(&mut *transaction)
        .await
    } else {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key)
             VALUES ($1, NULL, NULL, NULL, NULL)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .execute(&mut *transaction)
        .await
    };
    insert_state?;

    let row = sqlx::query_as::<
        _,
        (
            i64,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<i16>,
            Option<i16>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT failed_count, failure_expires_at, locked_until,
                key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states
         WHERE key_digest = $1
         FOR UPDATE",
    )
    .bind(key_digest)
    .fetch_one(&mut *transaction)
    .await?;
    if !lock_metadata_is_valid(typed_key, row.3, row.4, row.5.as_deref(), row.6.as_deref()) {
        return Ok(None);
    }

    let now = database_now(&mut transaction).await?;
    if row.2.is_some_and(|locked_until| locked_until > now) {
        transaction.commit().await?;
        return Ok(Some(LoginFailureDecision::Locked));
    }

    let base_count = if row
        .1
        .is_some_and(|failure_expires_at| failure_expires_at <= now)
    {
        0
    } else {
        row.0
    };
    let next_count = base_count.saturating_add(1);
    if next_count >= threshold {
        let Some(locked_until) = now.checked_add_signed(ChronoDuration::seconds(ttl_seconds))
        else {
            return Ok(None);
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE public.security_login_states
             SET failed_count = 0,
                 failure_expires_at = NULL,
                 locked_until = $2,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             WHERE key_digest = $1"
        )))
        .bind(key_digest)
        .bind(locked_until)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(LoginFailureDecision::Locked))
    } else {
        let Some(failure_expires_at) = now.checked_add_signed(ChronoDuration::seconds(ttl_seconds))
        else {
            return Ok(None);
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE public.security_login_states
             SET failed_count = $2,
                 failure_expires_at = $3,
                 locked_until = NULL,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             WHERE key_digest = $1"
        )))
        .bind(key_digest)
        .bind(next_count)
        .bind(failure_expires_at)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(LoginFailureDecision::Recorded { count: next_count }))
    }
}

// Lock the human account before its principal and login-state row. The
// candidate never hashes a password or signs credentials inside this scope.
// Existing session writers and other identity types require separate lock-order
// review before any handler can use this method.
async fn recheck_verified_user_transaction(
    pool: &PgPool,
    snapshot: &crate::models::User,
    key_digest: &[u8],
    failure_threshold: i64,
    typed_key: Option<&SecurityStateKey>,
    fixed_now: Option<DateTime<Utc>>,
) -> Result<LoginRecheckDecision, sqlx::Error> {
    let Some(verified_hash) = snapshot.password_hash.as_deref() else {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    };
    if !snapshot.active || verified_hash.is_empty() {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    }

    let mut transaction = begin_security_transaction(pool, fixed_now).await?;
    let current = sqlx::query_as::<
        _,
        (
            bool,
            Option<String>,
            chrono::NaiveDateTime,
            String,
            String,
            bool,
        ),
    >(
        "SELECT active, password_hash, updated_at, username, user_class, password_change_required
         FROM public.users WHERE id = $1 FOR UPDATE",
    )
    .bind(&snapshot.id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((active, password_hash, updated_at, username, user_class, password_change_required)) =
        current
    else {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    };
    if !active
        || password_hash.as_deref() != Some(verified_hash)
        || updated_at != snapshot.updated_at
        || username != snapshot.username
        || user_class != snapshot.user_class
        || password_change_required != snapshot.password_change_required
    {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    }

    let principal_active = sqlx::query_scalar::<_, bool>(
        "SELECT active FROM public.principals
         WHERE principal_type = 'user' AND ref_id = $1 FOR UPDATE",
    )
    .bind(&snapshot.id)
    .fetch_optional(&mut *transaction)
    .await?;
    if principal_active != Some(true) {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    }

    // Materialize an absent row so a concurrent failure cannot bypass the
    // lock by inserting the same digest between the check and completion.
    if let (Some(key), Some(now)) = (typed_key, fixed_now) {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key,
                  created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $6)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .bind(i16::from(key.version()))
        .bind(i16::from(key.family() as u8))
        .bind(key.namespace())
        .bind(key.logical_key())
        .bind(now)
        .execute(&mut *transaction)
        .await?;
    } else if let Some(key) = typed_key {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .bind(i16::from(key.version()))
        .bind(i16::from(key.family() as u8))
        .bind(key.namespace())
        .bind(key.logical_key())
        .execute(&mut *transaction)
        .await?;
    } else if let Some(now) = fixed_now {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key,
                  created_at, updated_at)
             VALUES ($1, NULL, NULL, NULL, NULL, $2, $2)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key)
             VALUES ($1, NULL, NULL, NULL, NULL)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .execute(&mut *transaction)
        .await?;
    }
    let (failed_count, failure_expires_at, locked_until, version, family, namespace, logical_key) =
        sqlx::query_as::<
            _,
            (
                i64,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT failed_count, failure_expires_at, locked_until,
                    key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states
         WHERE key_digest = $1 FOR UPDATE",
        )
        .bind(key_digest)
        .fetch_one(&mut *transaction)
        .await?;
    if !lock_metadata_is_valid(
        typed_key,
        version,
        family,
        namespace.as_deref(),
        logical_key.as_deref(),
    ) {
        return Ok(LoginRecheckDecision::Unavailable);
    }

    // Sample database wall time after acquiring the row locks.
    let now: DateTime<Utc> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {SECURITY_STATE_NOW_SQL}"
    )))
    .fetch_one(&mut *transaction)
    .await?;
    let active_lock = locked_until.is_some_and(|until| until > now);
    let current_threshold_failure = failed_count >= failure_threshold
        && failure_expires_at
            .map(|expires_at| expires_at > now)
            .unwrap_or(true);
    // 达到阈值但缺少锁字段属于迁移异常。保守拒绝成功清除，避免迟到凭据放行。
    if active_lock || current_threshold_failure {
        transaction.commit().await?;
        return Ok(LoginRecheckDecision::Locked);
    }

    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(key_digest)
        .execute(&mut *transaction)
        .await?;
    // This event acknowledges the isolated storage recheck, not a login,
    // a delivered token, a session creation, or a production cutover.
    sqlx::query(
        "INSERT INTO public.audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'auth.login.recheck', $2, NULL)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&snapshot.id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(LoginRecheckDecision::Cleared)
}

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

async fn consume_rate_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key_digest: &[u8],
    window_seconds: i64,
    limit: i64,
) -> Result<(i64, bool), sqlx::Error> {
    sqlx::query_as::<_, (i64, bool)>(sqlx::AssertSqlSafe(format!(
        r#"WITH clock AS (
             SELECT (
                 floor(extract(epoch FROM {SECURITY_STATE_NOW_SQL}) / $3)::BIGINT * $3
             ) AS bucket_epoch
         ),
         upsert AS (
             INSERT INTO public.security_rate_buckets
                 (scope, key_digest, bucket_start, "count", expires_at)
             SELECT $1, $2, to_timestamp(bucket_epoch),
                    1, to_timestamp(bucket_epoch + $3)
             FROM clock
             ON CONFLICT (scope, key_digest, bucket_start) DO UPDATE
             SET "count" = CASE
                     WHEN security_rate_buckets."count" >= $4 THEN NULL
                     ELSE security_rate_buckets."count" + 1
                 END,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             RETURNING "count"
         )
         SELECT "count", ("count" <= $5) AS allowed
         FROM upsert"#
    )))
    .bind(scope)
    .bind(key_digest)
    .bind(window_seconds)
    .bind(MAX_COUNT)
    .bind(limit)
    .fetch_one(&mut **transaction)
    .await
}

/// 在同一事务中写入 typed rate metadata。
///
/// `None` 表示目标桶存在旧值或 metadata 不匹配。调用方必须回滚事务，
/// 不能把旧摘要当作 v1 键继续计数，也不能先写计数再补 metadata。
async fn consume_rate_in_transaction_typed(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &SecurityStateKey,
    window_seconds: i64,
    limit: i64,
) -> Result<Option<(i64, bool)>, sqlx::Error> {
    sqlx::query_as::<_, (i64, bool)>(sqlx::AssertSqlSafe(format!(
        r#"WITH clock AS (
             SELECT (
                 floor(extract(epoch FROM {SECURITY_STATE_NOW_SQL}) / $3)::BIGINT * $3
             ) AS bucket_epoch
         ),
         upsert AS (
             INSERT INTO public.security_rate_buckets
                 (scope, key_digest, bucket_start, "count", expires_at,
                  key_version, key_family, key_namespace, key_logical_key)
             SELECT $1, $2, to_timestamp(bucket_epoch),
                    1, to_timestamp(bucket_epoch + $3),
                    $6, $7, $8, $9
             FROM clock
             ON CONFLICT (scope, key_digest, bucket_start) DO UPDATE
             SET "count" = CASE
                     WHEN security_rate_buckets."count" >= $4 THEN NULL
                     ELSE security_rate_buckets."count" + 1
                 END,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             WHERE security_rate_buckets.key_version = $6
               AND security_rate_buckets.key_family = $7
               AND security_rate_buckets.key_namespace = $8
               AND security_rate_buckets.key_logical_key = $9
             RETURNING "count"
         )
         SELECT "count", ("count" <= $5) AS allowed
         FROM upsert"#
    )))
    .bind(scope)
    .bind(key.digest().to_vec())
    .bind(window_seconds)
    .bind(MAX_COUNT)
    .bind(limit)
    .bind(i16::from(key.version()))
    .bind(i16::from(key.family() as u8))
    .bind(key.namespace())
    .bind(key.logical_key())
    .fetch_optional(&mut **transaction)
    .await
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
