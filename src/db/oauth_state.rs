use crate::models::OAuthAuthorizationTransaction;
use chrono::{TimeZone, Utc};
use sqlx::PgPool;

/// Typed failures for the isolated PostgreSQL OAuth transaction store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthTransactionStoreError {
    Invalid,
    Duplicate,
    Unavailable,
}

/// PostgreSQL storage for OAuth transactions during K1.3 migration work.
/// The application state backend remains unchanged until this adapter passes
/// its fixed-vector and failure acceptance.
pub struct PostgresOAuthTransactionStore<'a> {
    pool: &'a PgPool,
}

impl<'a> PostgresOAuthTransactionStore<'a> {
    pub fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// Insert one validated transaction and reject a repeated state key.
    pub async fn store(
        &self,
        transaction: &OAuthAuthorizationTransaction,
    ) -> Result<(), OAuthTransactionStoreError> {
        let now = Utc::now().timestamp();
        if !transaction.valid_at(transaction.state(), now) {
            return Err(OAuthTransactionStoreError::Invalid);
        }
        let expires_at = Utc
            .timestamp_opt(transaction.expires_at(), 0)
            .single()
            .ok_or(OAuthTransactionStoreError::Invalid)?;
        let payload =
            serde_json::to_value(transaction).map_err(|_| OAuthTransactionStoreError::Invalid)?;
        match sqlx::query(
            "INSERT INTO public.oauth_authorization_transactions
                 (state, transaction, expires_at)
             VALUES ($1, $2, $3)",
        )
        .bind(transaction.state())
        .bind(payload)
        .bind(expires_at)
        .execute(self.pool)
        .await
        {
            Ok(_) => Ok(()),
            Err(error)
                if error
                    .as_database_error()
                    .is_some_and(|database| database.code().as_deref() == Some("23505")) =>
            {
                Err(OAuthTransactionStoreError::Duplicate)
            }
            Err(_) => Err(OAuthTransactionStoreError::Unavailable),
        }
    }

    /// Atomically consume one valid, unexpired transaction.
    pub async fn consume(
        &self,
        state: &str,
    ) -> Result<Option<OAuthAuthorizationTransaction>, OAuthTransactionStoreError> {
        if crate::models::canonical_oauth_state(state).is_none() {
            return Ok(None);
        }
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        let row = sqlx::query_scalar::<_, serde_json::Value>(
            "DELETE FROM public.oauth_authorization_transactions
             WHERE state = $1 AND expires_at > CURRENT_TIMESTAMP
             RETURNING transaction",
        )
        .bind(state)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        transaction
            .commit()
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        row.map(|payload| {
            serde_json::from_value(payload).map_err(|_| OAuthTransactionStoreError::Unavailable)
        })
        .transpose()
    }

    /// Remove expired records in bounded batches.
    pub async fn purge_expired(&self, batch_size: i64) -> Result<u64, OAuthTransactionStoreError> {
        if !(1..=1000).contains(&batch_size) {
            return Err(OAuthTransactionStoreError::Invalid);
        }
        sqlx::query(
            "DELETE FROM public.oauth_authorization_transactions
             WHERE ctid IN (
                 SELECT ctid
                 FROM public.oauth_authorization_transactions
                 WHERE expires_at <= CURRENT_TIMESTAMP
                 ORDER BY expires_at
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )",
        )
        .bind(batch_size)
        .execute(self.pool)
        .await
        .map(|result| result.rows_affected())
        .map_err(|_| OAuthTransactionStoreError::Unavailable)
    }
}
