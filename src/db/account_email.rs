//! 本人邮箱请求。待验证地址不参与登录或密码恢复。
use super::email_verification::{
    insert_email_token, revoke_email_tokens, IssuedEmailVerificationToken,
};
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct AccountEmailState {
    pub email: String,
    pub email_verified: bool,
    pub recovery_verified: bool,
    pub pending: Option<PendingAccountEmail>,
}

#[derive(Debug, Serialize)]
pub struct PendingAccountEmail {
    pub id: String,
    pub email: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct AccountEmailIssued {
    pub request_id: String,
    pub verification: IssuedEmailVerificationToken,
}

#[derive(Debug)]
pub enum AccountEmailRequestResult {
    Issued(AccountEmailIssued),
    Conflict,
}

/// 邮箱按全局账号唯一规则去除首尾空格并转换 ASCII 大小写。
pub fn normalize_account_email(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    let value = value.trim_matches(' ');
    if value.is_empty()
        || value.len() > 254
        || !value.is_ascii()
        || value.chars().any(char::is_control)
    {
        return None;
    }
    let value = value.to_ascii_lowercase();
    let (local, domain) = value.split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&c))
        || !domain.contains('.')
        || domain.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        || domain == "keylo.invalid"
        || domain.ends_with(".keylo.invalid")
    {
        return None;
    }
    Some(value)
}

pub(crate) fn recoverable_address(value: &str) -> bool {
    normalize_account_email(value).is_some()
}

pub async fn get_account_email(pool: &PgPool, user_id: &str) -> Result<AccountEmailState> {
    let mut tx = pool.begin().await?;
    crate::db::set_user_scope(&mut tx, user_id).await?;
    let (email, email_verified, recovery_verified): (String, bool, bool) = sqlx::query_as(
        "SELECT email, email_verified, COALESCE(recovery_email_verification_method = 'email_link'
         AND recovery_email_verified_at IS NOT NULL AND recovery_email_verified_version = email_version, FALSE)
         FROM users WHERE id = $1 AND active",
    ).bind(user_id).fetch_optional(&mut *tx).await?.ok_or_else(|| anyhow!("account_email_user_missing"))?;
    let pending = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT id, email, floor(extract(epoch FROM least(expires_at, reauth_expires_at)))::bigint FROM account_email_requests
         WHERE user_id = $1 AND status = 'pending' AND expires_at > clock_timestamp()",
    ).bind(user_id).fetch_optional(&mut *tx).await?
        .map(|(id, email, expires_at)| PendingAccountEmail { id, email, expires_at });
    tx.commit().await?;
    Ok(AccountEmailState {
        email,
        email_verified,
        recovery_verified,
        pending,
    })
}

/// 在账号行锁内重新检查已复验的凭据版本和实际浏览器会话。
async fn live_session(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    session_id: &str,
) -> Result<bool> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT s.id FROM console_browser_sessions s JOIN users u ON u.id = s.user_id
         JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user' AND p.active
         LEFT JOIN organizations o ON o.id = s.organization_id AND o.tenant_id = s.tenant_id
         LEFT JOIN tenants t ON t.id = s.tenant_id
         LEFT JOIN organization_memberships m ON m.organization_id = o.id AND m.principal_id = p.id
         WHERE s.id = $1 AND s.user_id = $2 AND u.active AND NOT u.password_change_required
           AND s.browser_auth_version = u.browser_auth_version
           AND s.expires_at > clock_timestamp() AND s.idle_expires_at > clock_timestamp()
           AND (s.organization_id IS NULL OR (o.status = 'active' AND t.status = 'active'
                AND m.status = 'active' AND (u.user_class = 'internal_employee'
                     OR (u.user_class = 'external_customer' AND o.kind = 'customer'))))
         FOR SHARE OF s",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(found.is_some())
}

async fn lock_account(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Option<(String, i64, i64)>> {
    Ok(sqlx::query_as("SELECT email, email_version, credential_version FROM users WHERE id = $1 AND active FOR UPDATE")
        .bind(user_id).fetch_optional(&mut **tx).await?)
}

async fn authorized_request(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    session_id: &str,
    current_version: i64,
    supplied_version: i64,
    reauth_expires_at: i64,
) -> Result<bool> {
    let now = Utc::now().timestamp();
    Ok(current_version == supplied_version
        && reauth_expires_at > now
        && reauth_expires_at <= now + 300
        && live_session(tx, user_id, session_id).await?)
}

/// 新请求替换旧请求。调用方须先核验密码及已启用的当前 TOTP。
pub async fn issue_account_email_request(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    session_id: &str,
    credential_version: i64,
    reauth_expires_at: i64,
    lifetime_seconds: i64,
) -> Result<AccountEmailRequestResult> {
    use AccountEmailRequestResult as Outcome;
    let Some(email) = normalize_account_email(email) else {
        return Ok(Outcome::Conflict);
    };
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some((current_email, email_version, current_credential)) =
        lock_account(&mut tx, user_id).await?
    else {
        return Ok(Outcome::Conflict);
    };
    if !authorized_request(
        &mut tx,
        user_id,
        session_id,
        current_credential,
        credential_version,
        reauth_expires_at,
    )
    .await?
    {
        return Ok(Outcome::Conflict);
    }
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE lower(btrim(email)) = $1 AND id <> $2)",
    )
    .bind(&email)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    if occupied {
        return Ok(Outcome::Conflict);
    }
    let email = if normalize_account_email(&current_email).as_deref() == Some(&email) {
        current_email
    } else {
        email
    };
    sqlx::query(
        "UPDATE account_email_requests SET status = 'replaced', completed_at = NOW()
                 WHERE user_id = $1 AND status = 'pending'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    revoke_email_tokens(&mut tx, user_id).await?;
    let request_id = Uuid::new_v4().to_string();
    let expires_at = Utc::now().timestamp() + lifetime_seconds.clamp(1, 86400);
    sqlx::query("INSERT INTO account_email_requests
                 (id, user_id, email, email_version, credential_version, session_id, reauth_expires_at, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7), to_timestamp($8))")
        .bind(&request_id).bind(user_id).bind(&email).bind(email_version).bind(credential_version)
        .bind(session_id).bind(reauth_expires_at).bind(expires_at).execute(&mut *tx).await?;
    let verification = insert_email_token(
        &mut tx,
        user_id,
        &email,
        email_version,
        Some((&request_id, 1, reauth_expires_at)),
        lifetime_seconds,
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Issued(AccountEmailIssued {
        request_id,
        verification,
    }))
}

/// 重发须重新复验。请求版本递增，旧链接即使未撤销也无法通过版本检查。
pub async fn resend_account_email_request(
    pool: &PgPool,
    user_id: &str,
    request_id: &str,
    session_id: &str,
    credential_version: i64,
    reauth_expires_at: i64,
    lifetime_seconds: i64,
) -> Result<AccountEmailRequestResult> {
    use AccountEmailRequestResult as Outcome;
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some((_, email_version, current_credential)) = lock_account(&mut tx, user_id).await? else {
        return Ok(Outcome::Conflict);
    };
    if !authorized_request(
        &mut tx,
        user_id,
        session_id,
        current_credential,
        credential_version,
        reauth_expires_at,
    )
    .await?
    {
        return Ok(Outcome::Conflict);
    }
    let request: Option<(String, i64)> = sqlx::query_as(
        "UPDATE account_email_requests SET version = version + 1, session_id = $3,
             credential_version = $4, reauth_expires_at = to_timestamp($5), expires_at = to_timestamp($6)
         WHERE id = $1 AND user_id = $2 AND status = 'pending' AND email_version = $7
           AND expires_at > clock_timestamp() RETURNING email, version",
    ).bind(request_id).bind(user_id).bind(session_id).bind(credential_version).bind(reauth_expires_at)
        .bind(Utc::now().timestamp() + lifetime_seconds.clamp(1, 86400)).bind(email_version)
        .fetch_optional(&mut *tx).await?;
    let Some((email, version)) = request else {
        return Ok(Outcome::Conflict);
    };
    revoke_email_tokens(&mut tx, user_id).await?;
    let verification = insert_email_token(
        &mut tx,
        user_id,
        &email,
        email_version,
        Some((request_id, version, reauth_expires_at)),
        lifetime_seconds,
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Issued(AccountEmailIssued {
        request_id: request_id.to_owned(),
        verification,
    }))
}

/// 只取消当前账号的有效请求。取消和撤销链接在同一事务完成。
pub async fn cancel_account_email_request(
    pool: &PgPool,
    user_id: &str,
    request_id: &str,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    if lock_account(&mut tx, user_id).await?.is_none() {
        return Ok(false);
    }
    let changed = sqlx::query(
        "UPDATE account_email_requests SET status = 'cancelled', completed_at = NOW()
        WHERE id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > clock_timestamp()",
    )
    .bind(request_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if changed {
        sqlx::query(
            "UPDATE email_verification_tokens SET revoked_at = NOW()
            WHERE request_id = $1 AND user_id = $2 AND consumed_at IS NULL AND revoked_at IS NULL",
        )
        .bind(request_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// 邮件链接绑定的请求、账号和会话版本。
pub(crate) struct EmailRequestBinding<'a> {
    pub user_id: &'a str,
    pub request_id: &'a str,
    pub email: &'a str,
    pub email_version: i64,
    pub credential_version: i64,
    pub request_version: i64,
    pub session_id: &'a str,
}

/// 调用方已锁账号。会话归属、版本和复验期限必须同时匹配。
pub(crate) async fn valid_email_request(
    tx: &mut Transaction<'_, Postgres>,
    binding: EmailRequestBinding<'_>,
) -> Result<bool> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_email_requests WHERE id = $1 AND user_id = $2
         AND email = $3 AND email_version = $4 AND credential_version = $5 AND version = $6
         AND session_id = $7 AND status = 'pending' AND expires_at > clock_timestamp()
         AND reauth_expires_at > clock_timestamp())",
    )
    .bind(binding.request_id)
    .bind(binding.user_id)
    .bind(binding.email)
    .bind(binding.email_version)
    .bind(binding.credential_version)
    .bind(binding.request_version)
    .bind(binding.session_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(exists && live_session(tx, binding.user_id, binding.session_id).await?)
}
