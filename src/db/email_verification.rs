use crate::db::token_hash;
use anyhow::Result;
use chrono::Utc;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedEmailVerificationToken {
    pub id: String,
    pub email: String,
    /// 仅供即时投递。数据库只保存摘要。
    pub token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeEmailVerificationTokenResult {
    Verified {
        user_id: String,
    },
    AddressChanged {
        user_id: String,
        previous_email: String,
        email: String,
    },
    Invalid,
}

pub(crate) async fn revoke_email_tokens(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE email_verification_tokens SET revoked_at = NOW()
                 WHERE user_id = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// 调用方先锁账号并撤销旧链接。版本为空的历史链接不能授予恢复资格。
pub(crate) async fn insert_email_token(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    email: &str,
    email_version: i64,
    request: Option<(&str, i64, i64)>,
    lifetime_seconds: i64,
) -> Result<IssuedEmailVerificationToken> {
    let token = Uuid::new_v4().simple().to_string();
    let id = Uuid::new_v4().to_string();
    let expires_at = (Utc::now().timestamp() + lifetime_seconds.clamp(1, 86400))
        .min(request.map_or(i64::MAX, |r| r.2));
    sqlx::query("INSERT INTO email_verification_tokens
                 (id, user_id, email_snapshot, token_hash, expires_at, email_version, request_id, request_version)
                 VALUES ($1, $2, $3, $4, to_timestamp($5), $6, $7, $8)")
        .bind(&id).bind(user_id).bind(email).bind(token_hash(&token)).bind(expires_at)
        .bind(email_version).bind(request.map(|r| r.0)).bind(request.map(|r| r.1))
        .execute(&mut **tx).await?;
    Ok(IssuedEmailVerificationToken {
        id,
        email: email.to_owned(),
        token,
        expires_at,
    })
}

/// 原生入口仅验证现有地址。旧客户端仍可请求未验证地址。
pub async fn issue_email_verification_token(
    pool: &PgPool,
    user_id: &str,
    lifetime_seconds: i64,
) -> Result<Option<IssuedEmailVerificationToken>> {
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let account: Option<(String, bool, bool, i64)> = sqlx::query_as(
        "SELECT email, email_verified, active, email_version FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((email, verified, active, version)) = account else {
        return Ok(None);
    };
    if !active || verified || !super::account_email::recoverable_address(&email) {
        return Ok(None);
    }
    revoke_email_tokens(&mut tx, user_id).await?;
    let issued =
        insert_email_token(&mut tx, user_id, &email, version, None, lifetime_seconds).await?;
    tx.commit().await?;
    Ok(Some(issued))
}

/// 无会话入口只能消费既有地址链接，不能完成需要复验的换绑请求。
pub async fn consume_email_verification_token(
    pool: &PgPool,
    token: &str,
) -> Result<ConsumeEmailVerificationTokenResult> {
    consume_email_verification_token_with_session(pool, token, None).await
}

/// 先锁账号，再锁令牌和请求。地址、版本、会话及期限均在锁内重新核对。
pub async fn consume_email_verification_token_with_session(
    pool: &PgPool,
    token: &str,
    session_id: Option<&str>,
) -> Result<ConsumeEmailVerificationTokenResult> {
    use ConsumeEmailVerificationTokenResult as Outcome;
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let digest = token_hash(token);
    let user_id: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM email_verification_tokens WHERE token_hash = $1")
            .bind(&digest)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(user_id) = user_id else {
        return Ok(Outcome::Invalid);
    };
    let account: Option<(String, i64, i64, bool)> = sqlx::query_as(
        "SELECT email, email_version, credential_version, active FROM users WHERE id = $1 FOR UPDATE",
    ).bind(&user_id).fetch_optional(&mut *tx).await?;
    let Some((current_email, email_version, credential_version, active)) = account else {
        return Ok(Outcome::Invalid);
    };
    let record = sqlx::query(
        "SELECT id, email_snapshot, email_version, request_id, request_version,
                consumed_at IS NULL AND revoked_at IS NULL AND expires_at > (clock_timestamp() AT TIME ZONE 'UTC') AS valid
         FROM email_verification_tokens WHERE token_hash = $1 FOR UPDATE",
    ).bind(&digest).fetch_optional(&mut *tx).await?;
    let Some(record) = record else {
        return Ok(Outcome::Invalid);
    };
    let token_id: String = record.get("id");
    let snapshot: String = record.get("email_snapshot");
    let bound_version: Option<i64> = record.get("email_version");
    if !active
        || !record.get::<bool, _>("valid")
        || !super::account_email::recoverable_address(&snapshot)
        || bound_version.is_some_and(|v| v != email_version)
    {
        return Ok(Outcome::Invalid);
    }
    let request_id: Option<String> = record.get("request_id");
    if let Some(request_id) = request_id.as_deref() {
        let request_version: Option<i64> = record.get("request_version");
        let (Some(request_version), Some(session_id)) = (request_version, session_id) else {
            return Ok(Outcome::Invalid);
        };
        if !super::account_email::valid_email_request(
            &mut tx,
            super::account_email::EmailRequestBinding {
                user_id: &user_id,
                request_id,
                email: &snapshot,
                email_version,
                credential_version,
                request_version,
                session_id,
            },
        )
        .await?
        {
            return Ok(Outcome::Invalid);
        }
    } else if current_email != snapshot {
        return Ok(Outcome::Invalid);
    }
    sqlx::query("UPDATE email_verification_tokens SET consumed_at = NOW() WHERE id = $1")
        .bind(&token_id)
        .execute(&mut *tx)
        .await?;
    if let Some(request_id) = request_id.as_deref() {
        sqlx::query("UPDATE account_email_requests SET status = 'completed', completed_at = NOW() WHERE id = $1")
            .bind(request_id).execute(&mut *tx).await?;
    }
    let changed = current_email != snapshot;
    if changed {
        let update = sqlx::query("UPDATE users SET email = $2, updated_at = NOW() WHERE id = $1")
            .bind(&user_id)
            .bind(&snapshot)
            .execute(&mut *tx)
            .await;
        if let Err(error) = update {
            if error
                .as_database_error()
                .is_some_and(|e| e.is_unique_violation())
            {
                tx.rollback().await?;
                return Ok(Outcome::Invalid);
            }
            return Err(error.into());
        }
    }
    // 历史令牌可以保持旧验证行为，但不能为当前版本授予恢复资格。
    sqlx::query("UPDATE users SET email_verified = TRUE, updated_at = NOW(),
                 recovery_email_verified_version = CASE WHEN $2 THEN email_version ELSE recovery_email_verified_version END,
                 recovery_email_verified_at = CASE WHEN $2 THEN NOW() ELSE recovery_email_verified_at END,
                 recovery_email_verification_method = CASE WHEN $2 THEN 'email_link' ELSE recovery_email_verification_method END
                 WHERE id = $1")
        .bind(&user_id).bind(bound_version.is_some()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, 'user.email_verified', NULL, $2)")
        .bind(Uuid::new_v4().to_string()).bind(format!("user_id={user_id};method=email_token"))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    if changed {
        Ok(Outcome::AddressChanged {
            user_id,
            previous_email: current_email,
            email: snapshot,
        })
    } else {
        Ok(Outcome::Verified { user_id })
    }
}

/// 投递失败仅撤销尚未消费的该次链接。
pub async fn revoke_email_verification_token(pool: &PgPool, token_id: &str) -> Result<bool> {
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let result = sqlx::query(
        "UPDATE email_verification_tokens SET revoked_at = NOW()
                             WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(token_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}
