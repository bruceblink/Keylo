use crate::models::{normalize_recovery_code, MfaTotpCredential, RECOVERY_CODE_COUNT};
use anyhow::{bail, Result};
use bcrypt::{hash, verify, DEFAULT_COST};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// 一次性明文只交给调用方。数据库仅保存独立的 bcrypt 摘要。
pub struct RecoverySet {
    pub codes: Vec<String>,
    hashes: Vec<String>,
}

pub async fn prepare_recovery_set() -> Result<RecoverySet> {
    tokio::task::spawn_blocking(|| {
        let codes = crate::models::generate_recovery_codes();
        let hashes = codes
            .iter()
            .map(|code| {
                let normalized = normalize_recovery_code(code)
                    .ok_or_else(|| anyhow::anyhow!("invalid generated recovery code"))?;
                Ok(hash(normalized, DEFAULT_COST)?)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(RecoverySet { codes, hashes })
    })
    .await?
}

/// 调用方持有账号行锁，码组替换与因子变更在同一事务提交。
pub async fn replace_recovery_set(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    set: &RecoverySet,
) -> Result<()> {
    sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    for hash in &set.hashes {
        sqlx::query("INSERT INTO mfa_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4().to_string())
            .bind(user_id)
            .bind(hash)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// 安全通知仅记录事件类型，调用方在变更事务内写入本人通知。
pub async fn record_security_notice(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    event: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO console_account_security_notifications (id, user_id, event_type)
        VALUES ($1, $2, $3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user)
    .bind(event)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// 用户凭据版本用于拒绝已签发的原生访问令牌。
pub async fn credential_version(pool: &PgPool, user_id: &str) -> Result<i64> {
    let mut tx = pool.begin().await?;
    super::set_global_scope(&mut tx).await?;
    let version =
        sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1 AND active")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(version)
}

pub async fn user_credential_is_current(
    pool: &PgPool,
    claims: &crate::models::Claims,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    super::set_global_scope(&mut tx).await?;
    let versions: Vec<i64> = if let Some(user_id) = claims.uid.as_deref() {
        sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1 AND active")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?
    } else if claims.principal_type.as_deref() == Some("user") || claims.sub.starts_with("user:") {
        // 旧令牌可能只有用户主体名称。名称对应多个账号时拒绝使用。
        let Some(subject) = claims.sub.strip_prefix("user:") else {
            return Ok(false);
        };
        sqlx::query_scalar(
            "SELECT credential_version FROM users WHERE active AND (id = $1 OR username = $1)",
        )
        .bind(subject)
        .fetch_all(&mut *tx)
        .await?
    } else {
        return Ok(true);
    };
    tx.commit().await?;
    Ok(versions.as_slice() == [claims.credential_version.unwrap_or(0)])
}

/// Create or replace an unverified enrollment seed for a user.
pub async fn save_pending_totp_credential(
    pool: &PgPool,
    user_id: &str,
    encrypted_seed: &str,
) -> Result<()> {
    save_pending_totp_credential_with_version(pool, user_id, encrypted_seed)
        .await?
        .ok_or_else(|| anyhow::anyhow!("TOTP is already enabled"))?;
    Ok(())
}

/// Save a pending seed and return its generation. An enabled factor cannot be replaced.
pub async fn save_pending_totp_credential_with_version(
    pool: &PgPool,
    user_id: &str,
    encrypted_seed: &str,
) -> Result<Option<i64>> {
    let row = sqlx::query_as::<_, (i64,)>(
        "INSERT INTO mfa_totp_credentials (user_id, encrypted_seed)
         VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE
         SET encrypted_seed = EXCLUDED.encrypted_seed,
             enabled_at = NULL,
             last_verified_step = NULL,
             enrollment_version = mfa_totp_credentials.enrollment_version + 1,
             updated_at = NOW()
         WHERE mfa_totp_credentials.enabled_at IS NULL
         RETURNING enrollment_version",
    )
    .bind(user_id)
    .bind(encrypted_seed)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(version,)| version))
}

/// Load a user's MFA enrollment state for verification or administration.
pub async fn get_totp_credential(
    pool: &PgPool,
    user_id: &str,
) -> Result<Option<MfaTotpCredential>> {
    Ok(sqlx::query_as(
        "SELECT user_id, encrypted_seed, enrollment_version, enabled_at, last_verified_step, created_at, updated_at
         FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?)
}

/// Mark a credential enabled only after a successful TOTP verification.
pub async fn enable_totp_credential(pool: &PgPool, user_id: &str, step: i64) -> Result<bool> {
    let Some(credential) = get_totp_credential(pool, user_id).await? else {
        return Ok(false);
    };
    let mut tx = pool.begin().await?;
    super::set_global_scope(&mut tx).await?;
    let result = sqlx::query(
        "UPDATE mfa_totp_credentials
         SET enabled_at = NOW(), last_verified_step = $2, updated_at = NOW()
         WHERE user_id = $1 AND enabled_at IS NULL AND enrollment_version = $3
           AND encrypted_seed = $4",
    )
    .bind(user_id)
    .bind(step)
    .bind(credential.enrollment_version)
    .bind(&credential.encrypted_seed)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Enable a verified TOTP seed and replace recovery codes in one database transaction.
/// Match both the observed version and encrypted seed, because deleting and
/// recreating a pending enrollment can reuse the initial version number.
pub async fn enable_totp_credential_with_recovery_codes(
    pool: &PgPool,
    user_id: &str,
    step: i64,
    enrollment_version: i64,
    expected_encrypted_seed: &str,
    recovery_codes: &[String],
) -> Result<bool> {
    if recovery_codes.len() != RECOVERY_CODE_COUNT {
        bail!("expected exactly {RECOVERY_CODE_COUNT} recovery codes");
    }
    let codes = recovery_codes.to_vec();
    let hashes = tokio::task::spawn_blocking(move || {
        codes
            .iter()
            .map(|code| {
                let normalized = normalize_recovery_code(code)
                    .ok_or_else(|| anyhow::anyhow!("recovery code has an invalid format"))?;
                Ok(hash(normalized, DEFAULT_COST)?)
            })
            .collect::<Result<Vec<_>>>()
    })
    .await??;

    let mut transaction = pool.begin().await?;
    super::set_global_scope(&mut transaction).await?;
    let enabled = sqlx::query(
        "UPDATE mfa_totp_credentials
         SET enabled_at = NOW(), last_verified_step = $2, updated_at = NOW()
         WHERE user_id = $1 AND enabled_at IS NULL AND enrollment_version = $3
           AND encrypted_seed = $4",
    )
    .bind(user_id)
    .bind(step)
    .bind(enrollment_version)
    .bind(expected_encrypted_seed)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        > 0;
    if !enabled {
        transaction.rollback().await?;
        return Ok(false);
    }

    sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    for code_hash in hashes {
        sqlx::query(
            "INSERT INTO mfa_recovery_codes (id, user_id, code_hash)
             VALUES ($1, $2, $3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(user_id)
        .bind(code_hash)
        .execute(&mut *transaction)
        .await?;
    }
    record_security_notice(&mut transaction, user_id, "totp_enabled").await?;
    transaction.commit().await?;

    Ok(true)
}

/// Atomically mark a matching recovery code used; a concurrent second use always fails.
pub async fn consume_recovery_code(pool: &PgPool, user_id: &str, code: &str) -> Result<bool> {
    let normalized = match normalize_recovery_code(code) {
        Some(code) => code,
        None => return Ok(false),
    };
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT id, code_hash FROM mfa_recovery_codes
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    for (id, code_hash) in rows {
        if verify(&normalized, &code_hash)? {
            return Ok(sqlx::query(
                "UPDATE mfa_recovery_codes SET used_at = NOW()
                 WHERE id = $1 AND used_at IS NULL",
            )
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected()
                > 0);
        }
    }

    Ok(false)
}

/// Consume a valid TOTP time step and persist a short-lived proof for the current access token.
pub async fn consume_login_totp(
    pool: &PgPool,
    user_id: &str,
    encrypted_seed: &str,
    step: i64,
    token_jti: &str,
    expires_at: i64,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    super::set_global_scope(&mut tx).await?;
    let consumed = sqlx::query(
        "UPDATE mfa_totp_credentials SET last_verified_step = $3, updated_at = NOW()
         WHERE user_id = $1 AND encrypted_seed = $2 AND enabled_at IS NOT NULL
           AND (last_verified_step IS NULL OR last_verified_step < $3)",
    )
    .bind(user_id)
    .bind(encrypted_seed)
    .bind(step)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if consumed {
        save_recent_verification(&mut tx, user_id, token_jti, expires_at).await?;
    }
    tx.commit().await?;
    Ok(consumed)
}

/// Consume a valid TOTP time step and persist a short-lived proof for the current access token.
pub async fn consume_totp_step_and_record_recent_verification(
    pool: &PgPool,
    user_id: &str,
    step: i64,
    token_jti: &str,
    expires_at: i64,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    let consumed = sqlx::query(
        "UPDATE mfa_totp_credentials
         SET last_verified_step = $2, updated_at = NOW()
         WHERE user_id = $1
           AND enabled_at IS NOT NULL
           AND (last_verified_step IS NULL OR last_verified_step < $2)",
    )
    .bind(user_id)
    .bind(step)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        > 0;
    if !consumed {
        transaction.rollback().await?;
        return Ok(false);
    }

    save_recent_verification(&mut transaction, user_id, token_jti, expires_at).await?;
    transaction.commit().await?;
    Ok(true)
}

/// Check whether this exact user access token has a still-valid MFA confirmation.
pub async fn has_recent_mfa_verification(
    pool: &PgPool,
    user_id: &str,
    token_jti: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM mfa_recent_verifications
             WHERE user_id = $1 AND token_jti = $2 AND expires_at > NOW()
         )",
    )
    .bind(user_id)
    .bind(token_jti)
    .fetch_one(pool)
    .await?)
}

/// Insert or extend the proof within an existing transaction so factor consumption remains atomic.
async fn save_recent_verification(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    token_jti: &str,
    expires_at: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
         VALUES ($1, $2, to_timestamp($3))
         ON CONFLICT (user_id, token_jti) DO UPDATE
         SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(user_id)
    .bind(token_jti)
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Remove all TOTP state; callers must enforce recent MFA before using it on enabled accounts.
pub async fn delete_totp_credential(pool: &PgPool, user_id: &str) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    super::set_global_scope(&mut transaction).await?;
    let deleted = sqlx::query("DELETE FROM mfa_totp_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
        > 0;
    if deleted {
        // Resetting an MFA method invalidates proofs created by that method immediately.
        sqlx::query("DELETE FROM mfa_recent_verifications WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;

    Ok(deleted)
}

/// 登录成功审计按已验证的组织范围保存。无组织时按账号范围保存。
pub async fn create_auth_user_audit_log(
    pool: &PgPool,
    user: &str,
    principal: &str,
    organization: Option<&str>,
    detail: &str,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    super::set_global_scope(&mut tx).await?;
    if let Some(organization) = organization {
        super::set_tenant_context_for_organization(&mut tx, principal, organization).await?;
    } else {
        super::set_auth_audit_scope_for_user(&mut tx, user).await?;
    }
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
        VALUES ($1, 'auth.token.success', $2, $3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user)
    .bind(detail)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
