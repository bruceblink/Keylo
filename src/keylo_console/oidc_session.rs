//! Share the Console's live browser session and factor policy with OIDC.

use super::{browser, sessions};
use crate::{config::Config, db, state::AppState};
use anyhow::Result;
use axum::http::{HeaderMap, HeaderValue};
use sqlx::PgPool;

fn policy(config: &Config) -> sessions::LoginPolicy {
    sessions::LoginPolicy {
        require_admin_mfa: config.mfa_require_for_admins,
        totp_available: config.mfa_secret_key_bytes().is_ok(),
    }
}

/// Resolve a live session and check its recorded assurance against current policy.
async fn live_session(
    pool: &PgPool,
    config: &Config,
    token: &str,
) -> Result<Option<(sessions::LiveSession, bool)>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let factors =
        sessions::factor_policies(&mut tx, std::slice::from_ref(&session.user_id)).await?;
    let allowed = factors.first().is_some_and(|factor| {
        policy(config).allows(factor.totp, factor.passkey, factor.admin)
            && (!factor.totp || session.mfa_verified)
    });
    tx.commit().await?;
    Ok(Some((session, allowed)))
}

pub(crate) enum ConsoleSession {
    Ready { user_id: String, csrf: String },
    Reauthenticate,
    Anonymous,
}

/// Resolve the browser identity. Consent additionally requires its bound CSRF value.
pub(crate) async fn console_session(
    state: &AppState,
    headers: &HeaderMap,
    csrf: Option<&str>,
) -> Result<ConsoleSession> {
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Ok(ConsoleSession::Anonymous);
    }
    let cookies = browser::BrowserCookies::new(state.config.jwt_private_key_pem.as_bytes());
    let Some(browser) = browser::cookie(headers, browser::SESSION_COOKIE)
        .ok()
        .flatten()
        .and_then(|value| cookies.open(value, chrono::Utc::now().timestamp()))
    else {
        return Ok(ConsoleSession::Anonymous);
    };
    if let Some(csrf) = csrf {
        let mut validation = headers.clone();
        if validation.contains_key("x-csrf-token") {
            return Ok(ConsoleSession::Anonymous);
        }
        let Ok(value) = HeaderValue::from_str(csrf) else {
            return Ok(ConsoleSession::Anonymous);
        };
        validation.insert("x-csrf-token", value);
        if !browser::valid_write(&validation, &state.config.cors_allowed_origins, &browser) {
            return Ok(ConsoleSession::Anonymous);
        }
    }
    let Some(token) = browser.session_token() else {
        return Ok(ConsoleSession::Anonymous);
    };
    let Some(pool) = state.db.as_deref() else {
        anyhow::bail!("database unavailable");
    };
    Ok(match live_session(pool, &state.config, token).await? {
        Some((session, true)) => ConsoleSession::Ready {
            user_id: session.user_id,
            csrf: browser.csrf,
        },
        Some((_, false)) => ConsoleSession::Reauthenticate,
        None => ConsoleSession::Anonymous,
    })
}

/// Password-only OIDC sessions are valid only for accounts permitted to use a password alone.
pub(crate) async fn password_only_allowed(
    pool: &PgPool,
    config: &Config,
    user_id: &str,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let factors = sessions::factor_policies(&mut tx, &[user_id.to_owned()]).await?;
    let allowed = factors.first().is_some_and(|factor| {
        !factor.totp && !factor.passkey && policy(config).allows(false, false, factor.admin)
    });
    tx.commit().await?;
    Ok(allowed)
}
