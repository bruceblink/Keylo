//! Persist minimal browser login outcomes without storing credentials or raw
//! request headers. Step-up verification never creates a login attempt.

use super::sessions::{self, IssuedSession};
use crate::db;
use anyhow::{anyhow, ensure, Result};
use axum::http::{header, HeaderMap};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// One password submission and any subsequent login verification.
pub(super) struct Attempt {
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    channel: &'static str,
    device: &'static str,
}

impl Attempt {
    pub fn new(headers: &HeaderMap) -> Self {
        let agent = headers
            .get(header::USER_AGENT)
            .map(|value| {
                let bytes = value.as_bytes();
                String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).to_ascii_lowercase()
            })
            .unwrap_or_default();
        let device = if agent.contains("ipad")
            || agent.contains("tablet")
            || (agent.contains("android") && !agent.contains("mobile"))
        {
            "tablet"
        } else if agent.contains("mobile") || agent.contains("iphone") {
            "mobile"
        } else if agent.contains("windows")
            || agent.contains("macintosh")
            || agent.contains("x11")
            || agent.contains("linux")
        {
            "desktop"
        } else {
            "unknown"
        };
        Self {
            id: Uuid::new_v4(),
            started_at: Utc::now(),
            channel: "web",
            device,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Terminal {
    Failed,
    Locked,
    Unavailable,
}

impl Terminal {
    fn status(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Locked => "locked",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Issuance<'a> {
    Password(&'a Attempt),
    Mfa(Uuid),
}

// Keep database diagnostics free of row contents and credential material.
fn checked<T>(result: std::result::Result<T, sqlx::Error>) -> Result<T> {
    result.map_err(|_| anyhow!("console login attempt storage failed"))
}

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = checked(pool.begin().await)?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("console login attempt scope unavailable"))?;
    Ok(tx)
}

/// Record a password outcome without associating an unverified organization.
/// The sole issuance caller may compensate an unreturned success after an
/// ambiguous commit. Only the same known user and attempt can be changed.
pub(super) async fn password_outcome(
    pool: &PgPool,
    attempt: &Attempt,
    user: Option<&str>,
    outcome: Terminal,
) -> Result<()> {
    let mut tx = global_transaction(pool).await?;
    let result = checked(
        sqlx::query(
            "INSERT INTO console_login_attempts
             (id, user_id, started_at, finished_at, channel, device, status)
             VALUES (($1::text)::uuid, $2, $3, GREATEST(clock_timestamp(), $3::timestamptz), $4, $5, $6)
             ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status,
               organization_id = NULL, tenant_id = NULL,
               finished_at = GREATEST(clock_timestamp(), console_login_attempts.started_at)
             WHERE console_login_attempts.status = 'success'
               AND EXCLUDED.status = 'unavailable'
               AND console_login_attempts.user_id IS NOT NULL
               AND console_login_attempts.user_id = EXCLUDED.user_id",
        )
        .bind(attempt.id.to_string())
        .bind(user)
        .bind(attempt.started_at)
        .bind(attempt.channel)
        .bind(attempt.device)
        .bind(outcome.status())
        .execute(&mut *tx)
        .await,
    )?;
    ensure!(
        result.rows_affected() == 1,
        "login outcome was not recorded"
    );
    checked(tx.commit().await)
}

/// Create the pending attempt in the same transaction as its login request.
pub(super) async fn begin_mfa(
    tx: &mut Transaction<'_, Postgres>,
    attempt: &Attempt,
    user: &str,
) -> Result<()> {
    checked(
        sqlx::query(
            "INSERT INTO console_login_attempts
             (id, user_id, started_at, channel, device, status, mfa_expires_at)
             VALUES (($1::text)::uuid, $2, $3, $4, $5, 'pending', NOW() + INTERVAL '5 minutes')",
        )
        .bind(attempt.id.to_string())
        .bind(user)
        .bind(attempt.started_at)
        .bind(attempt.channel)
        .bind(attempt.device)
        .execute(&mut **tx)
        .await,
    )?;
    Ok(())
}

/// Called while the verification row is locked. The fifth failed code ends
/// the attempt; a finalized attempt cannot change.
pub(super) async fn mfa_failure(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    request_locked: bool,
) -> Result<()> {
    let result = checked(
        sqlx::query(
            "UPDATE console_login_attempts SET
               mfa_failures = mfa_failures + 1,
               status = CASE WHEN $2 OR mfa_failures + 1 >= 5 THEN 'locked' ELSE status END,
               finished_at = CASE WHEN $2 OR mfa_failures + 1 >= 5
                                  THEN GREATEST(clock_timestamp(), started_at) ELSE finished_at END
             WHERE id = ($1::text)::uuid AND status = 'pending' AND mfa_expires_at > NOW()
               AND mfa_failures < 5",
        )
        .bind(id.to_string())
        .bind(request_locked)
        .execute(&mut **tx)
        .await,
    )?;
    ensure!(
        result.rows_affected() == 1,
        "login attempt is no longer pending"
    );
    Ok(())
}

/// Reserve the single successful verification before issuing its session.
pub(super) async fn mfa_finalizing(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<()> {
    let result = checked(
        sqlx::query(
            "UPDATE console_login_attempts SET status = 'finalizing'
             WHERE id = ($1::text)::uuid AND status = 'pending' AND mfa_expires_at > NOW()",
        )
        .bind(id.to_string())
        .execute(&mut **tx)
        .await,
    )?;
    ensure!(
        result.rows_affected() == 1,
        "login attempt cannot be finalized"
    );
    Ok(())
}

/// Only the unique issuance caller may compensate a success whose commit
/// reply was lost before credentials were returned to the browser.
pub(super) async fn mfa_issuance_failed(pool: &PgPool, id: Uuid, outcome: Terminal) -> Result<()> {
    let mut tx = global_transaction(pool).await?;
    checked(
        sqlx::query(
            "UPDATE console_login_attempts SET status = $2, organization_id = NULL, tenant_id = NULL,
             finished_at = GREATEST(clock_timestamp(), started_at)
             WHERE id = ($1::text)::uuid AND status IN ('finalizing', 'success')",
        )
        .bind(id.to_string())
        .bind(outcome.status())
        .execute(&mut *tx)
        .await,
    )?;
    checked(tx.commit().await)
}

/// Record success only after checking the committed, still-live session.
/// The credential is used for the lookup and is never stored in this table.
pub(super) async fn success(
    pool: &PgPool,
    issued: &IssuedSession,
    issuance: Issuance<'_>,
) -> Result<()> {
    let mut tx = global_transaction(pool).await?;
    let live = sessions::lookup_session(&mut tx, &issued.token, true)
        .await
        .map_err(|_| anyhow!("cannot verify issued console session"))?
        .ok_or_else(|| anyhow!("issued console session is no longer active"))?;
    let result = match issuance {
        Issuance::Password(attempt) => checked(
            sqlx::query(
                "INSERT INTO console_login_attempts
                 (id, user_id, organization_id, tenant_id, started_at, finished_at,
                  channel, device, status)
                 VALUES (($1::text)::uuid, $2, $3, $4, $5,
                         GREATEST(clock_timestamp(), $5::timestamptz), $6, $7, 'success')",
            )
            .bind(attempt.id.to_string())
            .bind(&live.user_id)
            .bind(&live.organization_id)
            .bind(&live.tenant_id)
            .bind(attempt.started_at)
            .bind(attempt.channel)
            .bind(attempt.device)
            .execute(&mut *tx)
            .await,
        )?,
        Issuance::Mfa(id) => checked(
            sqlx::query(
                "UPDATE console_login_attempts SET status = 'success',
                 organization_id = $3, tenant_id = $4,
                 finished_at = GREATEST(clock_timestamp(), started_at)
                 WHERE id = ($1::text)::uuid AND user_id = $2 AND status = 'finalizing'",
            )
            .bind(id.to_string())
            .bind(&live.user_id)
            .bind(&live.organization_id)
            .bind(&live.tenant_id)
            .execute(&mut *tx)
            .await,
        )?,
    };
    ensure!(
        result.rows_affected() == 1,
        "login success was not recorded"
    );
    checked(tx.commit().await)
}
