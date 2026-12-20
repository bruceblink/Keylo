use anyhow::{Context, Result};
use chrono::NaiveDateTime;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::models::PasskeySummary;

async fn user_transaction<'a>(
    pool: &'a PgPool,
    user_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_user_scope(&mut transaction, user_id).await?;
    Ok(transaction)
}

/// Store a server-side WebAuthn ceremony state. The state is never accepted
/// from the browser and is consumed by an atomic update before verification.
pub async fn create_passkey_challenge(
    pool: &PgPool,
    user_id: &str,
    kind: &str,
    state: &serde_json::Value,
    expires_at: NaiveDateTime,
) -> Result<String> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO passkey_challenges (id, user_id, kind, state, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(kind)
    .bind(state)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(id)
}

/// Consume a ceremony exactly once and return its server-side state.
pub async fn consume_passkey_challenge(
    pool: &PgPool,
    user_id: &str,
    challenge_id: &str,
    kind: &str,
) -> Result<Option<serde_json::Value>> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let state = sqlx::query_scalar::<_, serde_json::Value>(
        "UPDATE passkey_challenges
         SET consumed_at = NOW()
         WHERE id = $1 AND user_id = $2 AND kind = $3
           AND consumed_at IS NULL AND expires_at > NOW()
         RETURNING state",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(kind)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(state)
}

pub async fn list_passkeys(pool: &PgPool, user_id: &str) -> Result<Vec<PasskeySummary>> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let rows = sqlx::query_as::<_, PasskeySummary>(
        "SELECT id, name, enabled, created_at, updated_at, last_used_at
         FROM passkey_credentials
         WHERE user_id = $1 AND enabled = TRUE AND revoked_at IS NULL
         ORDER BY created_at DESC, id",
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

pub async fn load_passkeys(pool: &PgPool, user_id: &str) -> Result<Vec<(String, Passkey)>> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let rows = sqlx::query_as::<_, (String, serde_json::Value)>(
        "SELECT id, credential
         FROM passkey_credentials
         WHERE user_id = $1 AND enabled = TRUE AND revoked_at IS NULL
         ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    rows.into_iter()
        .map(|(id, value)| {
            serde_json::from_value(value)
                .with_context(|| format!("stored passkey credential {id} is invalid"))
                .map(|credential| (id, credential))
        })
        .collect()
}

pub async fn insert_passkey(
    pool: &PgPool,
    user_id: &str,
    credential_id: &str,
    credential: &Passkey,
    name: &str,
) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 120 {
        anyhow::bail!("passkey_name_invalid");
    }
    let credential_json = serde_json::to_value(credential)?;
    let mut transaction = user_transaction(pool, user_id).await?;
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO passkey_credentials (id, user_id, credential_id, credential, name)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(credential_id)
    .bind(credential_json)
    .bind(name)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(id)
}

/// Update the verified credential counter and bind the successful assertion to
/// the current access token as a recent factor proof.
pub async fn record_passkey_authentication(
    pool: &PgPool,
    user_id: &str,
    credential_id: &str,
    credential: &Passkey,
    token_jti: &str,
    expires_at: i64,
) -> Result<bool> {
    let credential_json = serde_json::to_value(credential)?;
    let mut transaction = user_transaction(pool, user_id).await?;
    let updated = sqlx::query(
        "UPDATE passkey_credentials
         SET credential = $3, last_used_at = NOW(), updated_at = NOW()
         WHERE user_id = $1 AND credential_id = $2
           AND enabled = TRUE AND revoked_at IS NULL",
    )
    .bind(user_id)
    .bind(credential_id)
    .bind(credential_json)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        > 0;
    if !updated {
        transaction.rollback().await?;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
         VALUES ($1, $2, to_timestamp($3))
         ON CONFLICT (user_id, token_jti) DO UPDATE
         SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(user_id)
    .bind(token_jti)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(true)
}

pub async fn has_enabled_passkey(pool: &PgPool, user_id: &str) -> Result<bool> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM passkey_credentials
             WHERE user_id = $1 AND enabled = TRUE AND revoked_at IS NULL
         )",
    )
    .bind(user_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(exists)
}

pub async fn revoke_passkey(pool: &PgPool, user_id: &str, passkey_id: &str) -> Result<bool> {
    let mut transaction = user_transaction(pool, user_id).await?;
    let updated = sqlx::query(
        "UPDATE passkey_credentials
         SET enabled = FALSE, revoked_at = NOW(), updated_at = NOW()
         WHERE id = $1 AND user_id = $2 AND enabled = TRUE AND revoked_at IS NULL",
    )
    .bind(passkey_id)
    .bind(user_id)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        > 0;
    transaction.commit().await?;
    Ok(updated)
}
