use crate::models::OAuthAuthorizationTransaction;
use crate::security_state_key::{SecurityStateKey, SecurityStateKeyFamily};
use chrono::{TimeZone, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use tokio::time::timeout;

const OAUTH_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(1);
const OAUTH_STATEMENT_TIMEOUT: Duration = Duration::from_secs(3);
const OAUTH_LOCK_TIMEOUT: Duration = Duration::from_secs(1);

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
#[derive(Clone)]
pub struct PostgresOAuthTransactionStore {
    pool: PgPool,
}

impl PostgresOAuthTransactionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 校验 v1 typed key 并在同一事务中写入 digest 元数据。
    /// raw text state 仍由 `store` 单独保留，旧行不会被补写元数据。
    pub async fn store_typed(
        &self,
        key: &SecurityStateKey,
        transaction: &OAuthAuthorizationTransaction,
    ) -> Result<(), OAuthTransactionStoreError> {
        if key.family() != SecurityStateKeyFamily::OAuth || key.logical_key() != transaction.state()
        {
            return Err(OAuthTransactionStoreError::Invalid);
        }
        self.store_with_metadata(Some(key), transaction).await
    }

    /// 校验状态族和 canonical logical state 后消费 typed OAuth state。
    /// 只有完整匹配的 digest 元数据可以消费；旧 text-only 行安全返回 None。
    pub async fn consume_typed(
        &self,
        key: &SecurityStateKey,
    ) -> Result<Option<OAuthAuthorizationTransaction>, OAuthTransactionStoreError> {
        if key.family() != SecurityStateKeyFamily::OAuth
            || crate::models::canonical_oauth_state(key.logical_key()).is_none()
        {
            return Err(OAuthTransactionStoreError::Invalid);
        }
        let mut database_transaction = begin_oauth_transaction(&self.pool)
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        let row = sqlx::query_scalar::<_, serde_json::Value>(
            "DELETE FROM public.oauth_authorization_transactions
             WHERE state_digest = $1
               AND state_key_version = $2
               AND state_key_family = $3
               AND state_key_namespace = $4
               AND state_key_logical_key = $5
               AND state = $5
               AND expires_at > CURRENT_TIMESTAMP
             RETURNING transaction",
        )
        .bind(key.digest().to_vec())
        .bind(i16::from(key.version()))
        .bind(i16::from(key.family() as u8))
        .bind(key.namespace())
        .bind(key.logical_key())
        .fetch_optional(&mut *database_transaction)
        .await
        .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        database_transaction
            .commit()
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        row.map(|payload| {
            serde_json::from_value(payload).map_err(|_| OAuthTransactionStoreError::Unavailable)
        })
        .transpose()
    }

    /// Insert one validated transaction and reject a repeated state key.
    pub async fn store(
        &self,
        transaction: &OAuthAuthorizationTransaction,
    ) -> Result<(), OAuthTransactionStoreError> {
        self.store_with_metadata(None, transaction).await
    }

    async fn store_with_metadata(
        &self,
        key: Option<&SecurityStateKey>,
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
        let (
            state_digest,
            state_key_version,
            state_key_family,
            state_key_namespace,
            state_key_logical_key,
        ) = key.map_or((None, None, None, None, None), |key| {
            (
                Some(key.digest().to_vec()),
                Some(i16::from(key.version())),
                Some(i16::from(key.family() as u8)),
                Some(key.namespace().to_owned()),
                Some(key.logical_key().to_owned()),
            )
        });
        let mut database_transaction = begin_oauth_transaction(&self.pool)
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        match sqlx::query(
            "INSERT INTO public.oauth_authorization_transactions
                 (state, transaction, expires_at, state_digest, state_key_version,
                  state_key_family, state_key_namespace, state_key_logical_key)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(transaction.state())
        .bind(payload)
        .bind(expires_at)
        .bind(state_digest)
        .bind(state_key_version)
        .bind(state_key_family)
        .bind(state_key_namespace)
        .bind(state_key_logical_key)
        .execute(&mut *database_transaction)
        .await
        {
            Ok(_) => database_transaction
                .commit()
                .await
                .map_err(|_| OAuthTransactionStoreError::Unavailable),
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
        let mut transaction = begin_oauth_transaction(&self.pool)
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
        let mut transaction = begin_oauth_transaction(&self.pool)
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        let result = sqlx::query(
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
        .execute(&mut *transaction)
        .await
        .map(|result| result.rows_affected())
        .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        transaction
            .commit()
            .await
            .map_err(|_| OAuthTransactionStoreError::Unavailable)?;
        Ok(result)
    }
}

async fn begin_oauth_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut transaction = timeout(OAUTH_ACQUIRE_TIMEOUT, pool.begin())
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!("{}ms", OAUTH_STATEMENT_TIMEOUT.as_millis()))
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(format!("{}ms", OAUTH_LOCK_TIMEOUT.as_millis()))
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}
