//! 账号恢复码和受限 TOTP 换绑。待验证密钥不能用于登录。

use super::{account_totp as totp, browser, sessions};
use crate::{
    db,
    models::{
        decrypt_totp_seed, encrypt_totp_seed, generate_totp_seed, normalize_recovery_code,
        totp_provisioning_uri, verify_totp_code,
    },
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use totp::Outcome;

#[derive(Serialize)]
pub(super) struct Remaining {
    pub remaining: i64,
}

#[derive(Serialize)]
pub(super) struct Codes {
    pub recovery_codes: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct Verified {
    pub enabled: bool,
    pub recovery_codes: Vec<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct SecurityEvent {
    #[serde(rename = "type")]
    event_type: String,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub(super) struct Notifications {
    events: Vec<SecurityEvent>,
}

pub(super) async fn notifications(
    pool: &PgPool,
    token: &str,
    snapshot: &totp::Snapshot,
) -> Result<Outcome<Notifications>> {
    let mut tx = totp::transaction(pool).await?;
    let Some((_, account)) = totp::live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    db::set_user_scope(&mut tx, &account.id).await?;
    let events = sqlx::query_as(
        "SELECT event_type, created_at FROM console_account_security_notifications
         WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT 20",
    )
    .bind(&account.id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(Notifications { events }))
}

pub(super) fn valid_proof(code: Option<&str>, recovery: Option<&str>) -> bool {
    match (code, recovery) {
        (Some(code), None) => totp::valid_code(code),
        (None, Some(code)) => code.len() <= 40 && normalize_recovery_code(code).is_some(),
        _ => false,
    }
}

pub(super) async fn remaining(
    pool: &PgPool,
    token: &str,
    snapshot: &totp::Snapshot,
) -> Result<Outcome<Remaining>> {
    let mut tx = totp::transaction(pool).await?;
    let Some((_, account)) = totp::live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    let remaining = sqlx::query_scalar(
        "SELECT count(*) FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(&account.id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(Remaining { remaining }))
}

/// 密码由调用方复验。事务内重新核对会话和未使用的当前验证码。
pub(super) async fn regenerate(
    pool: &PgPool,
    token: &str,
    snapshot: &totp::Snapshot,
    code: &str,
    key: &[u8],
    request: &str,
) -> Result<Outcome<Codes>> {
    let mut tx = totp::transaction(pool).await?;
    let Some((_, account)) = totp::live(&mut tx, token, snapshot).await? else {
        return Ok(Outcome::InvalidSession);
    };
    if !consume_totp(&mut tx, &account.id, code, key).await? {
        failure(&mut tx, &account.id, request).await?;
        tx.commit().await?;
        return Ok(Outcome::InvalidCode);
    }
    let set = db::mfa::prepare_recovery_set().await?;
    db::mfa::replace_recovery_set(&mut tx, &account.id, &set).await?;
    sqlx::query("DELETE FROM mfa_recent_verifications WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM console_totp_rebindings WHERE user_id = $1")
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    totp::audit(
        &mut tx,
        "account.totp.recovery_codes.replaced",
        &account.id,
        request,
    )
    .await?;
    db::mfa::record_security_notice(&mut tx, &account.id, "recovery_codes_replaced").await?;
    tx.commit().await?;
    Ok(Outcome::Applied(Codes {
        recovery_codes: set.codes,
    }))
}

pub(super) async fn consume_totp(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    code: &str,
    key: &[u8],
) -> Result<bool> {
    let credential: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT encrypted_seed, last_verified_step FROM mfa_totp_credentials
         WHERE user_id = $1 AND enabled_at IS NOT NULL FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((seed, last)) = credential else {
        return Ok(false);
    };
    let seed = decrypt_totp_seed(&seed, key).map_err(anyhow::Error::msg)?;
    let step =
        verify_totp_code(&seed, code, Utc::now().timestamp() as u64).map_err(anyhow::Error::msg)?;
    let Some(step) = step.filter(|step| last.is_none_or(|last| *step > last)) else {
        return Ok(false);
    };
    sqlx::query("UPDATE mfa_totp_credentials SET last_verified_step = $2, updated_at = NOW() WHERE user_id = $1")
        .bind(user).bind(step).execute(&mut **tx).await?;
    Ok(true)
}

/// 恢复码验证在阻塞线程执行，消费仍在账号锁和同一事务内完成。
async fn consume_recovery(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    code: &str,
) -> Result<bool> {
    let Some(code) = normalize_recovery_code(code) else {
        return Ok(false);
    };
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, code_hash FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL FOR UPDATE"
    ).bind(user).fetch_all(&mut **tx).await?;
    let matching = tokio::task::spawn_blocking(move || {
        rows.into_iter().find_map(|(id, hash)| {
            bcrypt::verify(&code, &hash)
                .ok()
                .filter(|valid| *valid)
                .map(|_| id)
        })
    })
    .await?;
    let Some(id) = matching else { return Ok(false) };
    Ok(sqlx::query(
        "UPDATE mfa_recovery_codes SET used_at = NOW() WHERE id = $1 AND used_at IS NULL",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

async fn failure(tx: &mut Transaction<'_, Postgres>, user: &str, request: &str) -> Result<()> {
    totp::audit(tx, "account.totp.verification_failed", user, request).await
}

pub(super) struct StartProof<'a> {
    pub code: Option<&'a str>,
    pub recovery: Option<&'a str>,
    pub browser_hash: &'a str,
    pub request: &'a str,
    pub session: Option<(&'a str, &'a totp::Snapshot)>,
}

/// 已验证密码的账号快照必须在锁内复核。恢复码消费后即使换绑取消也不恢复。
pub(super) async fn start(
    pool: &PgPool,
    snapshot: &sessions::Account,
    proof: StartProof<'_>,
    key: &[u8],
) -> Result<Outcome<totp::Enrollment>> {
    let mut tx = totp::transaction(pool).await?;
    let account = if let Some((token, session_snapshot)) = proof.session {
        let Some((_, account)) = totp::live(&mut tx, token, session_snapshot).await? else {
            return Ok(Outcome::InvalidSession);
        };
        if account.id != snapshot.id || proof.recovery.is_some() {
            return Ok(Outcome::Forbidden);
        }
        account
    } else {
        let Some(account) = sessions::lock_account(&mut tx, &snapshot.id).await? else {
            return Ok(Outcome::InvalidCode);
        };
        account
    };
    if account.password_hash != snapshot.password_hash
        || account.browser_auth_version != snapshot.browser_auth_version
        || account.password_change_required
        || !sessions::factor_policy(&mut tx, &account).await?.0
    {
        return Ok(Outcome::InvalidCode);
    }
    let accepted = match (proof.code, proof.recovery) {
        (Some(code), None) => consume_totp(&mut tx, &account.id, code, key).await?,
        (None, Some(code)) => consume_recovery(&mut tx, &account.id, code).await?,
        _ => false,
    };
    if !accepted {
        failure(&mut tx, &account.id, proof.request).await?;
        tx.commit().await?;
        return Ok(Outcome::InvalidCode);
    }
    let version: i64 = sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1")
        .bind(&account.id)
        .fetch_one(&mut *tx)
        .await?;
    let secret = generate_totp_seed();
    let encrypted = encrypt_totp_seed(&secret, key).map_err(anyhow::Error::msg)?;
    let uri =
        totp_provisioning_uri(&secret, "Keylo", &account.username).map_err(anyhow::Error::msg)?;
    let id = browser::random_token();
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO console_totp_rebindings
         (user_id, enrollment_hash, browser_hash, credential_version, encrypted_seed, expires_at, attempts)
         VALUES ($1, $2, $3, $4, $5, clock_timestamp() + INTERVAL '5 minutes', 0)
         ON CONFLICT (user_id) DO UPDATE SET enrollment_hash = EXCLUDED.enrollment_hash,
           browser_hash = EXCLUDED.browser_hash, credential_version = EXCLUDED.credential_version,
           encrypted_seed = EXCLUDED.encrypted_seed, expires_at = EXCLUDED.expires_at, attempts = 0
         RETURNING expires_at"
    ).bind(&account.id).bind(browser::token_digest(&id)).bind(proof.browser_hash)
        .bind(version).bind(encrypted).fetch_one(&mut *tx).await?;
    totp::audit(
        &mut tx,
        "account.totp.rebind.started",
        &account.id,
        proof.request,
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(totp::Enrollment {
        enrollment_id: id,
        provisioning_uri: uri,
        secret,
        expires_at,
    }))
}

#[derive(sqlx::FromRow)]
struct Pending {
    encrypted_seed: String,
    credential_version: i64,
    attempts: i32,
    expired: bool,
}

/// 新密钥验证前保留旧因子。账号锁串行化并发确认和其他因子变更。
pub(super) async fn confirm(
    pool: &PgPool,
    id: &str,
    code: &str,
    browser_hash: &str,
    key: &[u8],
    request: &str,
    session_token: Option<&str>,
) -> Result<Outcome<Verified>> {
    let mut tx = totp::transaction(pool).await?;
    let hash = browser::token_digest(id);
    let user: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM console_totp_rebindings WHERE enrollment_hash = $1 AND browser_hash = $2"
    ).bind(&hash).bind(browser_hash).fetch_optional(&mut *tx).await?;
    let Some(user) = user else {
        return Ok(Outcome::Conflict);
    };
    let session = if let Some(token) = session_token {
        let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
            return Ok(Outcome::InvalidSession);
        };
        if session.user_id != user {
            return Ok(Outcome::Forbidden);
        }
        Some(session)
    } else {
        None
    };
    let Some(account) = sessions::lock_account(&mut tx, &user).await? else {
        return Ok(Outcome::Conflict);
    };
    if session.is_some_and(|session| session.browser_auth_version != account.browser_auth_version) {
        return Ok(Outcome::InvalidSession);
    }
    let pending: Option<Pending> = sqlx::query_as(
        "SELECT encrypted_seed, credential_version, attempts, expires_at <= clock_timestamp() AS expired
         FROM console_totp_rebindings WHERE user_id = $1 AND enrollment_hash = $2 AND browser_hash = $3 FOR UPDATE"
    ).bind(&user).bind(&hash).bind(browser_hash).fetch_optional(&mut *tx).await?;
    let Some(pending) = pending else {
        return Ok(Outcome::Conflict);
    };
    let version: i64 = sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1")
        .bind(&user)
        .fetch_one(&mut *tx)
        .await?;
    if pending.expired || pending.attempts >= 5 {
        sqlx::query("DELETE FROM console_totp_rebindings WHERE user_id = $1")
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Outcome::Expired);
    }
    if version != pending.credential_version || !sessions::factor_policy(&mut tx, &account).await?.0
    {
        return Ok(Outcome::Conflict);
    }
    let seed = decrypt_totp_seed(&pending.encrypted_seed, key).map_err(anyhow::Error::msg)?;
    let step =
        verify_totp_code(&seed, code, Utc::now().timestamp() as u64).map_err(anyhow::Error::msg)?;
    let Some(step) = step else {
        if pending.attempts == 4 {
            sqlx::query("DELETE FROM console_totp_rebindings WHERE user_id = $1")
                .bind(&user)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(
                "UPDATE console_totp_rebindings SET attempts = attempts + 1 WHERE user_id = $1",
            )
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        }
        failure(&mut tx, &user, request).await?;
        tx.commit().await?;
        return Ok(if pending.attempts == 4 {
            Outcome::Locked
        } else {
            Outcome::InvalidCode
        });
    };
    let changed = sqlx::query(
        "UPDATE mfa_totp_credentials SET encrypted_seed = $2, last_verified_step = $3,
          enrollment_version = enrollment_version + 1, enabled_at = NOW(), updated_at = NOW()
         WHERE user_id = $1 AND enabled_at IS NOT NULL",
    )
    .bind(&user)
    .bind(&pending.encrypted_seed)
    .bind(step)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed != 1 {
        return Ok(Outcome::Conflict);
    }
    let set = db::mfa::prepare_recovery_set().await?;
    db::mfa::replace_recovery_set(&mut tx, &user, &set).await?;
    totp::clear_console_factor_state(&mut tx, &user).await?;
    totp::audit(&mut tx, "account.totp.rebound", &user, request).await?;
    db::mfa::record_security_notice(&mut tx, &user, "totp_rebound").await?;
    tx.commit().await?;
    Ok(Outcome::Applied(Verified {
        enabled: true,
        recovery_codes: set.codes,
    }))
}

#[cfg(test)]
#[path = "account_totp_recovery_tests.rs"]
mod tests;
