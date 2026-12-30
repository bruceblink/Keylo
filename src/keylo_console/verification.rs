//! Persist and redeem browser verification requests with bounded attempts.

use super::{
    browser::{constant_time_equal, random_token, token_digest},
    login_attempts::{self, Attempt},
    sessions,
};
use crate::{
    db,
    models::{decrypt_totp_seed, verify_totp_code},
};
use anyhow::Result;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

pub(super) enum FlowError {
    InvalidCredentials,
    Unauthorized,
    Forbidden,
    Locked,
    Unavailable,
}

pub(super) enum LoginResult {
    Pending(String),
    Session(sessions::IssuedSession),
}

/// The bcrypt result applies only to the exact snapshot read before hashing.
pub(super) async fn start_login(
    pool: &PgPool,
    snapshot: &sessions::Account,
    browser_hash: String,
    login: sessions::LoginPolicy,
    policy: &str,
    organization_management: bool,
    attempt: &Attempt,
) -> Result<Result<LoginResult, FlowError>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(account) = sessions::lock_account(&mut tx, &snapshot.id).await? else {
        return Ok(Err(FlowError::InvalidCredentials));
    };
    if account.password_hash != snapshot.password_hash
        || account.username != snapshot.username
        || account.principal_id != snapshot.principal_id
        || account.browser_auth_version != snapshot.browser_auth_version
    {
        return Ok(Err(FlowError::InvalidCredentials));
    }
    if account.password_change_required {
        return Ok(Err(FlowError::Forbidden));
    }
    let (totp, passkey, admin) = sessions::factor_policy(&mut tx, &account).await?;
    if !login.allows(totp, passkey, admin) {
        return Ok(Err(FlowError::Unavailable));
    }
    let result = if totp {
        sessions::cleanup(&mut tx, &account.id).await?;
        login_attempts::begin_mfa(&mut tx, attempt, &account.id).await?;
        LoginResult::Pending(
            create_bound(&mut tx, &account, browser_hash, None, Some(attempt.id)).await?,
        )
    } else {
        LoginResult::Session(
            sessions::create_session(&mut tx, &account, policy, organization_management, false)
                .await?,
        )
    };
    tx.commit().await?;
    Ok(Ok(result))
}

/// Store only an ID digest. Login requests bind to the anonymous browser;
/// step-up requests additionally bind to the live session and operation digest.
pub(super) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    account: &sessions::Account,
    browser_hash: String,
    step: Option<(&str, Option<&str>, &str)>,
) -> Result<String> {
    create_bound(tx, account, browser_hash, step, None).await
}

async fn create_bound(
    tx: &mut Transaction<'_, Postgres>,
    account: &sessions::Account,
    browser_hash: String,
    step: Option<(&str, Option<&str>, &str)>,
    attempt_id: Option<Uuid>,
) -> Result<String> {
    let id = random_token();
    let (purpose, session_id, tenant_id, binding_hash) = match step {
        Some((session, tenant, binding)) => ("step_up", Some(session), tenant, Some(binding)),
        None => ("login", None, None, None),
    };
    sqlx::query("INSERT INTO console_browser_verifications
        (id_hash, purpose, user_id, browser_auth_version, browser_hash, session_id, tenant_id, binding_hash, expires_at, login_attempt_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + INTERVAL '5 minutes', ($9::text)::uuid)")
        .bind(token_digest(&id)).bind(purpose).bind(&account.id).bind(account.browser_auth_version)
        .bind(browser_hash).bind(session_id).bind(tenant_id).bind(binding_hash)
        .bind(attempt_id.map(|id| id.to_string()))
        .execute(&mut **tx).await?;
    Ok(id)
}

#[derive(FromRow)]
struct Request {
    user_id: String,
    browser_auth_version: i64,
    browser_hash: String,
    session_id: Option<String>,
    tenant_id: Option<String>,
    binding_hash: Option<String>,
    attempts: i32,
    login_attempt_id: Option<String>,
}

pub(super) enum Redemption {
    Session {
        session: sessions::IssuedSession,
        attempt_id: Option<Uuid>,
    },
    Proof(String),
}

/// Resolve the account only for the browser that owns this request. This is
/// used to apply the shared account failure lock before checking a code.
pub(super) async fn subject(
    pool: &PgPool,
    id: &str,
    browser_hash: &str,
    step_up: bool,
) -> Result<Option<String>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let user_id = sqlx::query_scalar("SELECT user_id FROM console_browser_verifications
        WHERE id_hash = $1 AND browser_hash = $2 AND purpose = $3 AND expires_at > NOW() AND attempts < 5")
        .bind(token_digest(id)).bind(browser_hash).bind(if step_up { "step_up" } else { "login" })
        .fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(user_id)
}

/// Browser-bound input to a verification request.
pub(super) struct RedemptionInput<'a> {
    pub id: &'a str,
    pub code: &'a str,
    pub browser_hash: &'a str,
    pub session_token: Option<&'a str>,
}

/// Redeem the request and TOTP step in the same transaction as credential issuance.
pub(super) async fn redeem(
    pool: &PgPool,
    input: RedemptionInput<'_>,
    key: &[u8],
    policy: &str,
    organization_management: bool,
) -> Result<Result<Redemption, FlowError>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let purpose = if input.session_token.is_some() {
        "step_up"
    } else {
        "login"
    };
    let id_hash = token_digest(input.id);
    let request: Option<Request> = sqlx::query_as(
        "SELECT user_id, browser_auth_version, browser_hash,
        session_id, tenant_id, binding_hash, attempts, login_attempt_id::text AS login_attempt_id
        FROM console_browser_verifications
        WHERE id_hash = $1 AND purpose = $2 AND expires_at > NOW() AND attempts < 5 FOR UPDATE",
    )
    .bind(&id_hash)
    .bind(purpose)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(request) = request else {
        return Ok(Err(FlowError::Unauthorized));
    };
    if !constant_time_equal(input.browser_hash, &request.browser_hash) {
        return Ok(Err(FlowError::Unauthorized));
    }
    let attempt_id = request
        .login_attempt_id
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()?;
    let Some(account) = sessions::lock_account(&mut tx, &request.user_id).await? else {
        return Ok(Err(FlowError::Unauthorized));
    };
    if account.browser_auth_version != request.browser_auth_version
        || account.password_change_required
    {
        return Ok(Err(FlowError::Unauthorized));
    }
    if let Some(token) = input.session_token {
        let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
            return Ok(Err(FlowError::Unauthorized));
        };
        if request.session_id.as_deref() != Some(&session.id)
            || request.tenant_id != session.tenant_id
            || request.user_id != session.user_id
        {
            return Ok(Err(FlowError::Unauthorized));
        }
    }
    let seed: Option<String> = sqlx::query_scalar(
        "SELECT encrypted_seed FROM mfa_totp_credentials
        WHERE user_id = $1 AND enabled_at IS NOT NULL FOR UPDATE",
    )
    .bind(&account.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(seed) = seed else {
        return Ok(Err(FlowError::Unauthorized));
    };
    let key = key.to_vec();
    let code = input.code.to_owned();
    let step = tokio::task::spawn_blocking(move || {
        let seed = decrypt_totp_seed(&seed, &key).map_err(|_| ())?;
        verify_totp_code(&seed, &code, chrono::Utc::now().timestamp() as u64).map_err(|_| ())
    })
    .await
    .map_err(|_| anyhow::anyhow!("verification task failed"))?;
    let Ok(step) = step else {
        return Ok(Err(FlowError::Unavailable));
    };
    let consumed = if let Some(step) = step {
        sqlx::query("UPDATE mfa_totp_credentials SET last_verified_step = $2, updated_at = NOW()
            WHERE user_id = $1 AND enabled_at IS NOT NULL AND (last_verified_step IS NULL OR last_verified_step < $2)")
            .bind(&account.id).bind(step).execute(&mut *tx).await?.rows_affected() == 1
    } else {
        false
    };
    if !consumed {
        sqlx::query(
            "UPDATE console_browser_verifications SET attempts = attempts + 1 WHERE id_hash = $1",
        )
        .bind(&id_hash)
        .execute(&mut *tx)
        .await?;
        if let Some(id) = attempt_id {
            login_attempts::mfa_failure(&mut tx, id, request.attempts == 4).await?;
        }
        tx.commit().await?;
        return Ok(Err(if request.attempts == 4 {
            FlowError::Locked
        } else {
            FlowError::InvalidCredentials
        }));
    }
    sqlx::query("DELETE FROM console_browser_verifications WHERE id_hash = $1")
        .bind(&id_hash)
        .execute(&mut *tx)
        .await?;
    let result = if let (Some(session), Some(binding)) = (request.session_id, request.binding_hash)
    {
        let proof = random_token();
        sqlx::query("INSERT INTO console_step_up_proofs (proof_hash, session_id, tenant_id, user_id, binding_hash, expires_at)
            VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '5 minutes')")
            .bind(token_digest(&proof)).bind(session).bind(request.tenant_id).bind(&account.id).bind(binding)
            .execute(&mut *tx).await?;
        Redemption::Proof(proof)
    } else {
        if let Some(id) = attempt_id {
            login_attempts::mfa_finalizing(&mut tx, id).await?;
        }
        Redemption::Session {
            session: sessions::create_session(
                &mut tx,
                &account,
                policy,
                organization_management,
                true,
            )
            .await?,
            attempt_id,
        }
    };
    tx.commit().await?;
    Ok(Ok(result))
}
