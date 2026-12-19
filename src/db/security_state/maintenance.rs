use super::{
    begin_security_transaction, CleanupDecision, PostgresSecurityStateStore, SECURITY_STATE_NOW_SQL,
};

impl<'a> PostgresSecurityStateStore<'a> {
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
}
