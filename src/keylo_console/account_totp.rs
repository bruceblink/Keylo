//! 当前账号的 TOTP 登记与撤销。待绑定密钥只保存在当前浏览器会话中。

use super::{browser, sessions};
use crate::{
    db,
    models::{
        decrypt_totp_seed, encrypt_totp_seed, generate_totp_seed, totp_provisioning_uri,
        verify_totp_code,
    },
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Serialize)]
pub(super) struct Status {
    pub enabled: bool,
    pub required: bool,
    pub available: bool,
}

#[derive(Serialize)]
pub(super) struct Enrollment {
    pub enrollment_id: String,
    pub provisioning_uri: String,
    pub secret: String,
    pub expires_at: DateTime<Utc>,
}

pub(super) struct Snapshot {
    pub session_id: String,
    pub account: sessions::Account,
}

pub(super) enum Outcome<T> {
    Applied(T),
    InvalidSession,
    Forbidden,
    Conflict,
    InvalidCode,
    Locked,
}

/// 读取身份快照。密码核验后，写入前必须再次核对会话和身份版本。
pub(super) async fn snapshot(pool: &PgPool, token: &str) -> Result<Option<Snapshot>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(None);
    };
    if session.browser_auth_version != account.browser_auth_version {
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(Snapshot {
        session_id: session.id,
        account,
    }))
}

async fn live(
    tx: &mut Transaction<'_, Postgres>,
    token: &str,
    snapshot: &Snapshot,
) -> Result<Option<(sessions::LiveSession, sessions::Account)>> {
    let Some(session) = sessions::lookup_session(tx, token, true).await? else {
        return Ok(None);
    };
    let Some(account) = sessions::lock_account(tx, &session.user_id).await? else {
        return Ok(None);
    };
    if session.id != snapshot.session_id
        || account.id != snapshot.account.id
        || account.principal_id != snapshot.account.principal_id
        || account.browser_auth_version != snapshot.account.browser_auth_version
        || account.password_hash != snapshot.account.password_hash
        || account.password_change_required
    {
        return Ok(None);
    }
    Ok(Some((session, account)))
}

async fn transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

pub(super) async fn status(
    pool: &PgPool,
    token: &str,
    require_admin: bool,
    key_available: bool,
) -> Result<Outcome<Status>> {
    let mut tx = transaction(pool).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(Outcome::InvalidSession);
    };
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(Outcome::InvalidSession);
    };
    let (enabled, passkey, admin) = sessions::factor_policy(&mut tx, &account).await?;
    let result = Status {
        enabled,
        required: (require_admin && admin) || passkey,
        available: key_available
            && account.password_hash.is_some()
            && !account.password_change_required,
    };
    tx.commit().await?;
    Ok(Outcome::Applied(result))
}

/// 登记不会改动已有认证因子。新请求替换本会话的未完成登记。
pub(super) async fn enroll(
    pool: &PgPool,
    token: &str,
    snapshot: &Snapshot,
    key: &[u8],
    request_id: &str,
) -> Result<Outcome<Enrollment>> {
    let mut tx = transaction(pool).await?;
    let Some((session, account)) = live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    if sessions::factor_policy(&mut tx, &account).await?.0 {
        return Ok(Outcome::Conflict);
    }
    let secret = generate_totp_seed();
    let encrypted = encrypt_totp_seed(&secret, key).map_err(anyhow::Error::msg)?;
    let uri =
        totp_provisioning_uri(&secret, "Keylo", &account.username).map_err(anyhow::Error::msg)?;
    let id = browser::random_token();
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE console_browser_sessions SET totp_enrollment_id_hash = $2,
         totp_enrollment_seed = $3, totp_enrollment_expires_at = clock_timestamp() + INTERVAL '5 minutes',
         totp_enrollment_attempts = 0 WHERE id = $1 RETURNING totp_enrollment_expires_at",
    ).bind(&session.id).bind(browser::token_digest(&id)).bind(encrypted).fetch_one(&mut *tx).await?;
    audit(&mut tx, "account.totp.enroll", &account.id, request_id).await?;
    tx.commit().await?;
    Ok(Outcome::Applied(Enrollment {
        enrollment_id: id,
        provisioning_uri: uri,
        secret,
        expires_at,
    }))
}

#[derive(sqlx::FromRow)]
struct Pending {
    totp_enrollment_seed: String,
    totp_enrollment_attempts: i32,
}

/// 验证只消费本次会话的登记。启用、撤销旧登录和审计在同一事务完成。
pub(super) async fn verify(
    pool: &PgPool,
    token: &str,
    snapshot: &Snapshot,
    id: &str,
    code: &str,
    key: &[u8],
    request_id: &str,
) -> Result<Outcome<()>> {
    let mut tx = transaction(pool).await?;
    let Some((session, account)) = live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    if sessions::factor_policy(&mut tx, &account).await?.0 {
        return Ok(Outcome::Conflict);
    }
    let pending: Option<Pending> = sqlx::query_as(
        "SELECT totp_enrollment_seed, totp_enrollment_attempts FROM console_browser_sessions
         WHERE id = $1 AND totp_enrollment_id_hash = $2 AND totp_enrollment_expires_at > clock_timestamp()
           AND totp_enrollment_attempts < 5",
    ).bind(&session.id).bind(browser::token_digest(id)).fetch_optional(&mut *tx).await?;
    let Some(pending) = pending else {
        sqlx::query("UPDATE console_browser_sessions SET totp_enrollment_id_hash = NULL,
            totp_enrollment_seed = NULL, totp_enrollment_expires_at = NULL, totp_enrollment_attempts = 0
            WHERE id = $1 AND totp_enrollment_expires_at <= clock_timestamp()")
            .bind(&session.id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Outcome::Conflict);
    };
    let seed = decrypt_totp_seed(&pending.totp_enrollment_seed, key).map_err(anyhow::Error::msg)?;
    let step = verify_totp_code(&seed, code, Utc::now().timestamp().try_into()?)
        .map_err(anyhow::Error::msg)?;
    let Some(step) = step else {
        let attempts = pending.totp_enrollment_attempts + 1;
        if attempts >= 5 {
            sqlx::query("UPDATE console_browser_sessions SET totp_enrollment_id_hash = NULL,
                totp_enrollment_seed = NULL, totp_enrollment_expires_at = NULL, totp_enrollment_attempts = 0
                WHERE id = $1").bind(&session.id).execute(&mut *tx).await?;
        } else {
            sqlx::query(
                "UPDATE console_browser_sessions SET totp_enrollment_attempts = $2 WHERE id = $1",
            )
            .bind(&session.id)
            .bind(attempts)
            .execute(&mut *tx)
            .await?;
        }
        audit(
            &mut tx,
            "account.totp.verification_failed",
            &account.id,
            request_id,
        )
        .await?;
        tx.commit().await?;
        return Ok(if attempts >= 5 {
            Outcome::Locked
        } else {
            Outcome::InvalidCode
        });
    };
    // 已启用因子永不覆盖。原生 API 尚未启用的登记版本递增，使其旧证明失效。
    let changed = sqlx::query(
        "INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at, last_verified_step)
         VALUES ($1, $2, NOW(), $3) ON CONFLICT (user_id) DO UPDATE
         SET encrypted_seed = EXCLUDED.encrypted_seed, enabled_at = NOW(), last_verified_step = $3,
             enrollment_version = mfa_totp_credentials.enrollment_version + 1, updated_at = NOW()
         WHERE mfa_totp_credentials.enabled_at IS NULL",
    )
    .bind(&account.id)
    .bind(&pending.totp_enrollment_seed)
    .bind(step)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed != 1 {
        return Ok(Outcome::Conflict);
    }
    // 旧因子的恢复码不能继续用于新登记的因子。
    sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    revoke_sessions(&mut tx, &account, "totp_enabled").await?;
    audit(&mut tx, "account.totp.enable", &account.id, request_id).await?;
    tx.commit().await?;
    Ok(Outcome::Applied(()))
}

/// 停用须消费尚未使用的验证码。强制 MFA 和仅剩 Passkey 的账号不能停用。
pub(super) async fn disable(
    pool: &PgPool,
    token: &str,
    snapshot: &Snapshot,
    code: &str,
    key: &[u8],
    require_admin: bool,
    request_id: &str,
) -> Result<Outcome<()>> {
    let mut tx = transaction(pool).await?;
    let Some((_session, account)) = live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    let (enabled, passkey, admin) = sessions::factor_policy(&mut tx, &account).await?;
    if !enabled {
        return Ok(Outcome::Conflict);
    }
    if (require_admin && admin) || passkey {
        return Ok(Outcome::Forbidden);
    }
    let credential: (String, Option<i64>) = sqlx::query_as(
        "SELECT encrypted_seed, last_verified_step FROM mfa_totp_credentials
         WHERE user_id = $1 AND enabled_at IS NOT NULL FOR UPDATE",
    )
    .bind(&account.id)
    .fetch_one(&mut *tx)
    .await?;
    let seed = decrypt_totp_seed(&credential.0, key).map_err(anyhow::Error::msg)?;
    let step = verify_totp_code(&seed, code, Utc::now().timestamp().try_into()?)
        .map_err(anyhow::Error::msg)?;
    let Some(step) = step.filter(|step| credential.1.is_none_or(|last| *step > last)) else {
        audit(
            &mut tx,
            "account.totp.verification_failed",
            &account.id,
            request_id,
        )
        .await?;
        tx.commit().await?;
        return Ok(Outcome::InvalidCode);
    };
    // 在同一事务消费验证码并删除因子，防止并发重复使用。
    sqlx::query("UPDATE mfa_totp_credentials SET last_verified_step = $2 WHERE user_id = $1")
        .bind(&account.id)
        .bind(step)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mfa_totp_credentials WHERE user_id = $1 AND enabled_at IS NOT NULL")
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    revoke_sessions(&mut tx, &account, "totp_disabled").await?;
    audit(&mut tx, "account.totp.disable", &account.id, request_id).await?;
    tx.commit().await?;
    Ok(Outcome::Applied(()))
}

/// 因子变化后撤销可继续登录或换取令牌的旧状态。已签发的短期访问令牌按原期限失效。
async fn revoke_sessions(
    tx: &mut Transaction<'_, Postgres>,
    account: &sessions::Account,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, NOW()),
        revoke_reason = COALESCE(revoke_reason, $2) WHERE principal_id = $1 AND revoked_at IS NULL",
    )
    .bind(&account.principal_id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE oidc_browser_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(&account.id).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM oidc_authorization_codes WHERE user_id = $1 AND consumed_at IS NULL")
        .bind(&account.id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM mfa_recent_verifications WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM console_browser_sessions WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// 全局审计的 actor 触发器不支持跨租户成员；在详情中记录用户和请求标识。
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    action: &str,
    user: &str,
    request: &str,
) -> Result<()> {
    let detail = serde_json::json!({"user_id": user, "request_id": request}).to_string();
    sqlx::query("INSERT INTO audit_logs (id, event_type, detail) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4().to_string())
        .bind(action)
        .bind(detail)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn password_failure(
    pool: &PgPool,
    snapshot: &Snapshot,
    request: &str,
) -> Result<()> {
    let mut tx = transaction(pool).await?;
    audit(
        &mut tx,
        "account.totp.verification_failed",
        &snapshot.account.id,
        request,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) fn valid_code(value: &str) -> bool {
    value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub(super) fn valid_enrollment_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub(super) fn valid_password(value: &str) -> bool {
    (1..=72).contains(&value.len())
}

#[cfg(test)]
#[path = "account_totp_tests.rs"]
mod tests;
