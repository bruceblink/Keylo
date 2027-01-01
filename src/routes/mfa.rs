use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Json,
    routing::post,
    Router,
};
use chrono::Utc;
use serde_json::json;
use std::net::SocketAddr;

use crate::{
    db::{
        consume_recovery_code_and_record_recent_verification,
        consume_totp_step_and_record_recent_verification, create_audit_log, delete_totp_credential,
        enable_totp_credential_with_recovery_codes, get_totp_credential,
        has_recent_mfa_verification, save_pending_totp_credential_with_version,
    },
    handlers::{extract_client_ip, PeerAddr},
    models::{
        decrypt_totp_seed, encrypt_totp_seed, generate_recovery_codes, generate_totp_seed,
        totp_provisioning_uri, verify_totp_code, Claims, MfaVerificationRequest,
        MfaVerificationResponse, TotpEnrollmentResponse, TotpVerificationResponse,
        VerifyTotpEnrollmentRequest, MFA_RECENT_VERIFICATION_SECONDS,
    },
    state::AppState,
    utils::{require_db, ApiResponse},
};

/// Routes that let an authenticated user enroll their own TOTP authenticator.
pub fn mfa_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/user/mfa/totp/enroll", post(start_totp_enrollment))
        .route("/v1/user/mfa/totp/verify", post(verify_totp_enrollment))
        .route("/v1/user/mfa/totp/reset", post(reset_totp_enrollment))
        .route("/v1/user/mfa/verify", post(verify_recent_mfa))
}

/// Apply one shared account and source quota to all expensive MFA proof checks.
/// The account key is based on the stable user id, so issuing another access token
/// cannot reset the guessing budget or switch between TOTP, recovery, and enrollment.
async fn enforce_mfa_verification_rate_limit(
    state: &AppState,
    user_id: &str,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let client_ip = extract_client_ip(headers, peer_addr, state.config.trust_proxy_headers);
    let account_bucket = format!("mfa:account:{user_id}");
    let source_bucket = format!("mfa:source:{client_ip}");
    if state
        .allow_auth_request_pair(
            &account_bucket,
            state.config.auth_rate_limit_max_requests,
            &source_bucket,
            state.config.auth_global_rate_limit_max_requests,
            state.config.auth_rate_limit_window_seconds,
        )
        .await
    {
        return Ok(());
    }

    state.runtime_metrics.rate_limit_rejection_observed();
    Err((
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "success": false,
            "error": "too_many_requests",
            "message": "Too many requests",
        })),
    ))
}

/// Require a fresh, token-bound MFA proof when this user has enabled TOTP.
pub async fn require_recent_mfa_for_enabled_user(
    state: &AppState,
    user_id: &str,
    token_jti: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(state)?;
    let credential = match get_totp_credential(db, user_id).await {
        Ok(credential) => credential,
        Err(error) => return Err(internal_error_response("Failed to load MFA state", &error)),
    };
    let passkey_enabled = match crate::db::has_enabled_passkey(db, user_id).await {
        Ok(enabled) => enabled,
        Err(error) => {
            return Err(internal_error_response(
                "Failed to load Passkey state",
                &error,
            ))
        }
    };
    if credential.is_none_or(|credential| credential.enabled_at.is_none()) && !passkey_enabled {
        return Ok(());
    }
    match has_recent_mfa_verification(db, user_id, token_jti).await {
        Ok(true) => Ok(()),
        Ok(false) => Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "error": "Recent MFA verification is required",
                "mfa_required": true,
            })),
        )),
        Err(error) => Err(internal_error_response(
            "Failed to validate recent MFA verification",
            &error,
        )),
    }
}

/// Require recent MFA for a human caller while keeping machine client credentials usable for automation.
pub async fn require_recent_mfa_for_user_claims(
    state: &AppState,
    claims: &Claims,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !mfa_required_for_claims(claims) {
        return Ok(());
    }
    let user_id = claims.uid.as_deref().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "success": false,
                "error": "User principal is missing uid",
            })),
        )
    })?;
    require_recent_mfa_for_enabled_user(state, user_id, &claims.jti).await
}

/// Classify human user tokens, including legacy user tokens that carry a uid but no principal type.
fn mfa_required_for_claims(claims: &Claims) -> bool {
    matches!(claims.principal_type.as_deref(), Some("user")) || claims.uid.is_some()
}

/// Verify an enabled factor and bind the resulting short-lived proof to this access token.
async fn verify_recent_mfa(
    claims: Claims,
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(request): Json<MfaVerificationRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;
    let user_id = require_user_id(&claims)?;
    let has_totp = request.totp_code.is_some();
    let has_recovery = request.recovery_code.is_some();
    if has_totp == has_recovery {
        return Err(bad_request_response("Provide exactly one MFA factor"));
    }
    enforce_mfa_verification_rate_limit(&state, &user_id, &headers, peer_addr).await?;
    let credential = match get_totp_credential(db, &user_id).await {
        Ok(Some(credential)) if credential.enabled_at.is_some() => credential,
        Ok(_) => return Err(bad_request_response("TOTP is not enabled")),
        Err(error) => return Err(internal_error_response("Failed to load MFA state", &error)),
    };
    let now = Utc::now().timestamp();
    let verified_until = now + MFA_RECENT_VERIFICATION_SECONDS;
    let (method, accepted) = if let Some(code) = request.totp_code {
        let key = match state.config.mfa_secret_key_bytes() {
            Ok(key) => key,
            Err(_) => return Err(mfa_unavailable_response()),
        };
        let seed = match decrypt_totp_seed(&credential.encrypted_seed, &key) {
            Ok(seed) => seed,
            Err(_) => return Err(mfa_unavailable_response()),
        };
        let step = match u64::try_from(now)
            .ok()
            .and_then(|timestamp| verify_totp_code(&seed, &code, timestamp).ok().flatten())
        {
            Some(step) => step,
            None => return Err(bad_request_response("Invalid MFA code")),
        };
        (
            "totp",
            consume_totp_step_and_record_recent_verification(
                db,
                &user_id,
                step,
                &claims.jti,
                verified_until,
            )
            .await,
        )
    } else {
        (
            "recovery_code",
            consume_recovery_code_and_record_recent_verification(
                db,
                &user_id,
                request.recovery_code.as_deref().unwrap_or_default(),
                &claims.jti,
                verified_until,
            )
            .await,
        )
    };
    match accepted {
        Ok(true) => {}
        Ok(false) => return Err(bad_request_response("Invalid or already used MFA code")),
        Err(error) => return Err(internal_error_response("Failed to verify MFA", &error)),
    }
    if let Err(error) = create_audit_log(
        db,
        "mfa.verified",
        Some(&claims.sub),
        Some(&format!("user_id={user_id}, method={method}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write MFA verification audit log");
    }

    Ok(Json(json!({
        "success": true,
        "data": MfaVerificationResponse { method: method.to_string(), verified_until }
    })))
}

/// Reset enabled TOTP only after a proof from the same access token was recently verified.
async fn reset_totp_enrollment(claims: Claims, State(state): State<AppState>) -> ApiResponse {
    let db = require_db(&state)?;
    let user_id = require_user_id(&claims)?;
    require_recent_mfa_for_enabled_user(&state, &user_id, &claims.jti).await?;
    match delete_totp_credential(db, &user_id).await {
        Ok(true) => {}
        Ok(false) => return Err(not_found_response("TOTP is not enabled")),
        Err(error) => return Err(internal_error_response("Failed to reset TOTP", &error)),
    }
    if let Err(error) = create_audit_log(
        db,
        "mfa.totp.reset",
        Some(&claims.sub),
        Some(&format!("user_id={user_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write TOTP reset audit log");
    }

    Ok(Json(
        json!({ "success": true, "data": { "enabled": false } }),
    ))
}

/// Start a replacement-safe TOTP enrollment and return the secret only to its owner.
async fn start_totp_enrollment(claims: Claims, State(state): State<AppState>) -> ApiResponse {
    let db = require_db(&state)?;
    let user_id = require_user_id(&claims)?;
    let key = match state.config.mfa_secret_key_bytes() {
        Ok(key) => key,
        Err(_) => return Err(mfa_unavailable_response()),
    };

    let user = match crate::db::user::get_user_by_id(db, &user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => return Err(not_found_response("User not found")),
        Err(error) => return Err(internal_error_response("Failed to load user", &error)),
    };
    match get_totp_credential(db, &user_id).await {
        Ok(Some(credential)) if credential.enabled_at.is_some() => {
            return Err(conflict_response("TOTP is already enabled"));
        }
        Ok(_) => {}
        Err(error) => return Err(internal_error_response("Failed to load MFA state", &error)),
    }

    let seed = generate_totp_seed();
    let encrypted_seed = match encrypt_totp_seed(&seed, &key) {
        Ok(encrypted_seed) => encrypted_seed,
        Err(_) => return Err(mfa_unavailable_response()),
    };
    let provisioning_uri = match totp_provisioning_uri(&seed, "Keylo", &user.email) {
        Ok(uri) => uri,
        Err(_) => return Err(bad_request_response("Unable to create TOTP enrollment")),
    };
    match save_pending_totp_credential_with_version(db, &user_id, &encrypted_seed).await {
        Ok(Some(_version)) => {}
        Ok(None) => return Err(conflict_response("TOTP is already enabled")),
        Err(error) => {
            return Err(internal_error_response(
                "Failed to save MFA enrollment",
                &error,
            ))
        }
    };
    if let Err(error) = create_audit_log(
        db,
        "mfa.totp.enrollment_started",
        Some(&claims.sub),
        Some(&format!("user_id={user_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write TOTP enrollment audit log");
    }

    Ok(Json(json!({
        "success": true,
        "data": TotpEnrollmentResponse {
            manual_entry_key: seed,
            provisioning_uri,
        }
    })))
}

/// Verify the pending seed once before enabling it and recording a security audit event.
async fn verify_totp_enrollment(
    claims: Claims,
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(request): Json<VerifyTotpEnrollmentRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;
    let user_id = require_user_id(&claims)?;
    enforce_mfa_verification_rate_limit(&state, &user_id, &headers, peer_addr).await?;
    let key = match state.config.mfa_secret_key_bytes() {
        Ok(key) => key,
        Err(_) => return Err(mfa_unavailable_response()),
    };

    let credential = match get_totp_credential(db, &user_id).await {
        Ok(Some(credential)) if credential.enabled_at.is_none() => credential,
        Ok(Some(_)) => return Err(conflict_response("TOTP is already enabled")),
        Ok(None) => return Err(not_found_response("No pending TOTP enrollment")),
        Err(error) => return Err(internal_error_response("Failed to load MFA state", &error)),
    };
    let seed = match decrypt_totp_seed(&credential.encrypted_seed, &key) {
        Ok(seed) => seed,
        Err(_) => return Err(mfa_unavailable_response()),
    };
    let now = Utc::now().timestamp();
    let step = match u64::try_from(now).ok().and_then(|timestamp| {
        verify_totp_code(&seed, &request.code, timestamp)
            .ok()
            .flatten()
    }) {
        Some(step) => step,
        None => return Err(bad_request_response("Invalid TOTP code")),
    };
    let recovery_codes = generate_recovery_codes();
    match enable_totp_credential_with_recovery_codes(
        db,
        &user_id,
        step,
        credential.enrollment_version,
        &credential.encrypted_seed,
        &recovery_codes,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return Err(conflict_response("TOTP enrollment is no longer pending")),
        Err(error) => return Err(internal_error_response("Failed to enable TOTP", &error)),
    }
    if let Err(error) = create_audit_log(
        db,
        "mfa.totp.enabled",
        Some(&claims.sub),
        Some(&format!("user_id={user_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write TOTP enabled audit log");
    }

    Ok(Json(json!({
        "success": true,
        "data": TotpVerificationResponse { enabled: true, recovery_codes }
    })))
}

/// Accept only user principals with a stable user identifier for self-service MFA changes.
fn require_user_id(claims: &Claims) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    if matches!(claims.principal_type.as_deref(), Some(kind) if kind != "user") {
        return Err(unauthorized_response());
    }
    claims.uid.clone().ok_or_else(unauthorized_response)
}

fn unauthorized_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "success": false, "error": "A user access token is required" })),
    )
}

fn mfa_unavailable_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "success": false, "error": "MFA is not configured" })),
    )
}

fn bad_request_response(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "success": false, "error": message })),
    )
}

fn conflict_response(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::CONFLICT,
        Json(json!({ "success": false, "error": message })),
    )
}

fn not_found_response(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "success": false, "error": message })),
    )
}

fn internal_error_response(
    message: &str,
    error: &dyn std::fmt::Display,
) -> (StatusCode, Json<serde_json::Value>) {
    tracing::error!(error = %error, "{message}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "success": false, "error": message })),
    )
}

#[cfg(test)]
mod tests {
    use super::{enforce_mfa_verification_rate_limit, mfa_required_for_claims, require_user_id};
    use crate::models::Claims;
    use crate::{config::Config, state::AppState};
    use axum::http::HeaderMap;
    use std::net::SocketAddr;

    fn claims(uid: Option<&str>, principal_type: Option<&str>) -> Claims {
        Claims {
            sub: "user:alice".to_string(),
            uid: uid.map(str::to_string),
            principal_id: Some("principal-1".to_string()),
            principal_type: principal_type.map(str::to_string),
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            password_change_required: false,
            iss: "keylo".to_string(),
            aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
            scope: vec![],
            role: vec![],
            token_type: "access".to_string(),
            exp: 1,
            iat: 1,
            jti: "jti-1".to_string(),
        }
    }

    #[test]
    fn mfa_requires_a_user_principal_with_uid() {
        assert_eq!(
            require_user_id(&claims(Some("user-1"), Some("user"))).unwrap(),
            "user-1"
        );
        assert!(require_user_id(&claims(None, Some("user"))).is_err());
        assert!(require_user_id(&claims(Some("user-1"), Some("client"))).is_err());
    }

    #[test]
    fn sensitive_actions_require_mfa_for_user_claims_only() {
        let user = Claims {
            sub: "user:alice".to_string(),
            uid: Some("user-1".to_string()),
            principal_id: Some("principal-1".to_string()),
            principal_type: Some("user".to_string()),
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            password_change_required: false,
            iss: "keylo".to_string(),
            aud: "keylo".to_string(),
            exp: 0,
            iat: 0,
            jti: "token-1".to_string(),
            role: vec![],
            scope: vec![],
            token_type: "access".to_string(),
        };
        let client = Claims {
            sub: "client:automation".to_string(),
            uid: None,
            principal_id: Some("principal-2".to_string()),
            principal_type: Some("client".to_string()),
            ..user.clone()
        };
        assert!(mfa_required_for_claims(&user));
        assert!(!mfa_required_for_claims(&client));
    }

    #[tokio::test]
    async fn mfa_verification_quota_covers_account_source_and_window() {
        let config = Config {
            environment: "test".to_string(),
            allow_in_memory_fallback: true,
            auth_rate_limit_window_seconds: 60,
            auth_rate_limit_max_requests: 1,
            auth_global_rate_limit_max_requests: 2,
            ..Config::default()
        };
        let state = AppState::new(config, None).expect("Test AppState must initialize");
        let headers = HeaderMap::new();
        let ip_one = Some(SocketAddr::from(([198, 51, 100, 41], 3001)));
        let ip_two = Some(SocketAddr::from(([198, 51, 100, 42], 3001)));

        assert!(
            enforce_mfa_verification_rate_limit(&state, "user-a", &headers, ip_one)
                .await
                .is_ok()
        );
        assert!(
            enforce_mfa_verification_rate_limit(&state, "user-a", &headers, ip_two)
                .await
                .is_err()
        );
        assert!(
            enforce_mfa_verification_rate_limit(&state, "user-b", &headers, ip_one)
                .await
                .is_ok()
        );
        assert!(
            enforce_mfa_verification_rate_limit(&state, "user-c", &headers, ip_one)
                .await
                .is_err()
        );

        let expired_at =
            chrono::Utc::now().timestamp() - state.config.auth_rate_limit_window_seconds - 1;
        for timestamps in state.auth_rate_limits.write().await.values_mut() {
            timestamps.fill(expired_at);
        }
        assert!(
            enforce_mfa_verification_rate_limit(&state, "user-c", &headers, ip_one)
                .await
                .is_ok()
        );
    }
}
