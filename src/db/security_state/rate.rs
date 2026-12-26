use super::{
    begin_security_transaction, same_rate_key, valid_digest, valid_scope,
    PostgresSecurityStateStore, RateDecision, RatePairDecision, SequentialRateDecision, MAX_COUNT,
    MAX_TTL_SECONDS, SECURITY_STATE_NOW_SQL,
};
use crate::security_state_key::{SecurityStateKey, SecurityStateKeyFamily};
use sqlx::{Postgres, Transaction};

impl<'a> PostgresSecurityStateStore<'a> {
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
            Err(error) => {
                rate_failure("begin", &error);
                return RateDecision::Unavailable;
            }
        };
        let result =
            consume_rate_in_transaction_typed(&mut transaction, scope, key, window_seconds, limit)
                .await;
        let (count, allowed) = match result {
            Ok(Some(result)) => result,
            Ok(None) => {
                tracing::warn!(
                    stage = "consume",
                    failure = "metadata_mismatch",
                    "PostgreSQL rate decision unavailable"
                );
                return RateDecision::Unavailable;
            }
            Err(error) => {
                rate_failure("consume", &error);
                return RateDecision::Unavailable;
            }
        };
        if let Err(error) = transaction.commit().await {
            rate_failure("commit", &error);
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
}

/// Report only the failure stage and SQLSTATE, never SQL, keys or connection data.
fn rate_failure(stage: &'static str, error: &sqlx::Error) {
    let failure = match error {
        sqlx::Error::PoolTimedOut => "acquire_timeout",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::Io(_) => "connection",
        sqlx::Error::Database(_) => "database",
        _ => "driver",
    };
    let sqlstate = error.as_database_error().and_then(|error| error.code());
    tracing::warn!(
        stage,
        failure,
        sqlstate = sqlstate.as_deref().unwrap_or("none"),
        "PostgreSQL rate decision unavailable"
    );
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
