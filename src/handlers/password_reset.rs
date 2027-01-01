use crate::account_email_mail;
use crate::db::{
    consume_password_reset_token, issue_password_reset_token, revoke_password_reset_token,
    ConsumePasswordResetTokenResult,
};
use crate::handlers::{extract_client_ip, PeerAddr};
use crate::mail::MailMessage;
use crate::models::{PasswordResetConfirmRequest, PasswordResetRequest};
use crate::state::AppState;
use crate::utils::{require_db, validate_password_complexity, ApiResponse};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PASSWORD_RESET_SUBJECT: &str = "Reset your Keylo password";
const PASSWORD_RESET_ACCEPTED_MESSAGE: &str =
    "If the account can be recovered, a password reset message will be sent";

/// Build a same-origin recovery URL without putting the one-time proof in a
/// request-visible query string; the frontend removes the fragment on load.
fn password_reset_link(state: &AppState, token: &str) -> String {
    account_email_mail::link(state, "/account/password-reset", token)
}

fn error_response(
    status: StatusCode,
    error: &'static str,
    message: &'static str,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "success": false,
            "error": error,
            "message": message,
        })),
    )
}

async fn audit_event(state: &AppState, event_type: &str, detail: &str) {
    if let Some(db) = &state.db {
        if let Err(error) = crate::db::create_audit_log(db, event_type, None, Some(detail)).await {
            tracing::warn!(event_type, %error, "Failed to write password reset audit log");
        }
    }
}

fn identifier_rate_key(identifier: &str) -> String {
    format!(
        "password-reset:identifier:{}",
        hex::encode(Sha256::digest(identifier.as_bytes()))
    )
}

fn accepted_response() -> Json<Value> {
    Json(json!({
        "success": true,
        "data": {
            "status": "accepted",
            "message": PASSWORD_RESET_ACCEPTED_MESSAGE,
        },
    }))
}

/// Accept a recovery request without revealing whether the identifier exists.
///
/// The identifier bucket is hashed before entering the security-state
/// rate limiter. Eligible accounts receive a short-lived one-time message;
/// unknown, inactive, unverified, external-only, and delivery-failed cases all
/// return the same public result. A delivery failure revokes its newly-created
/// proof and is written to audit without exposing recipient or token values.
pub async fn request_password_reset(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(request): Json<PasswordResetRequest>,
) -> ApiResponse {
    let db = require_db(&state)?.clone();
    let identifier = request.identifier.trim();
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    let identifier_key = identifier_rate_key(identifier);
    let ip_rate_key = format!("password-reset:ip:{client_ip}");
    if !state
        .allow_auth_request_pair(
            &identifier_key,
            state.config.auth_rate_limit_max_requests,
            &ip_rate_key,
            state.config.auth_global_rate_limit_max_requests,
            state.config.auth_rate_limit_window_seconds,
        )
        .await
    {
        state.runtime_metrics.rate_limit_rejection_observed();
        audit_event(
            &state,
            "user.password_reset.rate_limited",
            "Password reset request rate limit exceeded",
        )
        .await;
        return Err(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "Too many requests",
        ));
    }

    if identifier.is_empty() || identifier.len() > 320 || !state.config.account_email_available() {
        return Ok(accepted_response());
    }

    // Eligibility checks and delivery run after the identical public response.
    // A saturated queue drops the request without exposing account state.
    let Ok(permit) = state.account_mail_slots.clone().try_acquire_owned() else {
        tracing::warn!("Password reset delivery capacity exhausted");
        return Ok(accepted_response());
    };
    let task_state = state.clone();
    let identifier = identifier.to_owned();
    tokio::spawn(async move {
        let _permit = permit;
        deliver_reset(&task_state, &db, &identifier).await;
    });
    Ok(accepted_response())
}

async fn deliver_reset(state: &AppState, db: &sqlx::PgPool, identifier: &str) {
    let issued =
        match issue_password_reset_token(db, identifier, state.config.token_expiry_seconds).await {
            Ok(issued) => issued,
            Err(_) => {
                tracing::warn!("Failed to issue password reset token");
                return;
            }
        };
    let Some(issued) = issued else {
        return;
    };

    let message = MailMessage::new(
        issued.email,
        PASSWORD_RESET_SUBJECT,
        format!(
            "Open this one-time Keylo password reset link to choose a new password:\n{}\n\nThe link expires soon and can only be used once.",
            password_reset_link(state, &issued.token)
        ),
    );
    if let Err(error) = account_email_mail::deliver(state, message).await {
        let error_code = error.code();
        if revoke_password_reset_token(db, &issued.id).await.is_err() {
            tracing::warn!("Failed to revoke undelivered password reset token");
        }
        audit_event(
            state,
            "user.password_reset.delivery_failed",
            &format!("reason={error_code}"),
        )
        .await;
        return;
    }

    audit_event(
        state,
        "user.password_reset.requested",
        &format!("expires_at={}", issued.expires_at),
    )
    .await;
}

/// Replace a local password using one atomically consumed recovery proof.
///
/// Password complexity is checked before persistence. The database operation
/// then locks the token and account, changes the password, marks the account as
/// requiring a first-login password change, revokes old long-lived sessions,
/// and records a redacted audit event in one transaction. Invalid or replayed
/// proofs share one public error response.
pub async fn confirm_password_reset(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(request): Json<PasswordResetConfirmRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    let rate_key = format!("password-reset:confirm:{client_ip}");
    if !state
        .allow_auth_request(
            &rate_key,
            state.config.auth_rate_limit_window_seconds,
            state.config.auth_global_rate_limit_max_requests,
        )
        .await
    {
        state.runtime_metrics.rate_limit_rejection_observed();
        audit_event(
            &state,
            "user.password_reset.confirm_rate_limited",
            "Password reset confirmation rate limit exceeded",
        )
        .await;
        return Err(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "Too many requests",
        ));
    }

    if !state.config.account_email_available() {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "password_reset_unavailable",
            "Password reset is unavailable",
        ));
    }
    if request.token.trim().is_empty() || request.token.len() > 256 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_password_reset_token",
            "Invalid or expired password reset token",
        ));
    }
    if let Err(message) = validate_password_complexity(&request.new_password) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_password",
            message,
        ));
    }

    match consume_password_reset_token(db, request.token.trim(), &request.new_password)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "Failed to consume password reset token");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                "Database error",
            )
        })? {
        ConsumePasswordResetTokenResult::Reset { email, .. } => {
            account_email_mail::notify(&state, vec![email], "Your Keylo password changed");
            Ok(Json(json!({
                "success": true,
                "data": {
                    "password_reset": true,
                    "password_change_required": false,
                },
            })))
        }
        ConsumePasswordResetTokenResult::Invalid => Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_password_reset_token",
            "Invalid or expired password reset token",
        )),
    }
}
