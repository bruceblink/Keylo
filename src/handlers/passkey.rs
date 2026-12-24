use axum::{
    extract::{Path, State},
    response::Json,
    Json as AxumJson,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;
use webauthn_rs::{prelude::*, WebauthnBuilder};

use crate::{
    db,
    errors::AuthError,
    models::{
        Claims, CompletePasskeyAuthenticationRequest, CompletePasskeyRegistrationRequest,
        PASSKEY_CHALLENGE_TTL_SECONDS,
    },
    state::AppState,
};

fn user_id(claims: &Claims) -> Result<String, AuthError> {
    if claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Unauthorized);
    }
    claims.uid.clone().ok_or(AuthError::InvalidToken)
}

fn webauthn(state: &AppState) -> Result<Webauthn, AuthError> {
    let (domain, origin) = validated_passkey_origin(
        &state.config.oidc_issuer(),
        state.config.allow_insecure_internal_http,
    )?;
    WebauthnBuilder::new(&domain, &origin)
        .map_err(|_| AuthError::InvalidRequest("passkey_origin_invalid".to_string()))?
        .build()
        .map_err(|_| AuthError::InvalidRequest("passkey_configuration_invalid".to_string()))
}

fn validated_passkey_origin(
    issuer: &str,
    allow_insecure_internal_http: bool,
) -> Result<(String, Url), AuthError> {
    let mut origin = Url::parse(issuer)
        .map_err(|_| AuthError::InvalidRequest("passkey_origin_invalid".to_string()))?;
    if origin.scheme() != "https" && !(allow_insecure_internal_http && origin.scheme() == "http") {
        return Err(AuthError::InvalidRequest(
            "passkey_origin_requires_https".to_string(),
        ));
    }
    let domain = origin
        .domain()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AuthError::InvalidRequest("passkey_origin_domain_missing".to_string()))?
        .to_string();
    origin.set_path("");
    origin.set_query(None);
    origin.set_fragment(None);
    Ok((domain, origin))
}

fn map_db_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    if message == "passkey_name_invalid" {
        AuthError::InvalidRequest(message)
    } else if message.contains("duplicate key") || message.contains("23505") {
        AuthError::Conflict("passkey_already_registered".to_string())
    } else {
        AuthError::DatabaseError(message)
    }
}

fn challenge_state(value: &Value) -> Result<PasskeyRegistration, AuthError> {
    serde_json::from_value(value.clone())
        .map_err(|_| AuthError::InvalidRequest("passkey_challenge_invalid".to_string()))
}

fn authentication_state(value: &Value) -> Result<PasskeyAuthentication, AuthError> {
    serde_json::from_value(value.clone())
        .map_err(|_| AuthError::InvalidRequest("passkey_challenge_invalid".to_string()))
}

pub async fn list_passkeys(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    let rows = db::list_passkeys(state.db.as_deref().ok_or(AuthError::Unauthorized)?, &id)
        .await
        .map_err(map_db_error)?;
    Ok(Json(json!({"success": true, "data": rows})))
}

pub async fn start_passkey_registration(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    crate::routes::mfa::require_recent_mfa_for_enabled_user(&state, &id, &claims.jti)
        .await
        .map_err(|_| AuthError::Forbidden)?;
    let uuid = Uuid::parse_str(&id)
        .map_err(|_| AuthError::InvalidRequest("passkey_user_id_invalid".to_string()))?;
    let db_pool = state.db.as_deref().ok_or(AuthError::Unauthorized)?;
    let user = db::get_user_by_id(db_pool, &id)
        .await
        .map_err(map_db_error)?
        .ok_or(AuthError::NotFound)?;
    let credentials = db::load_passkeys(db_pool, &id)
        .await
        .map_err(map_db_error)?;
    let exclude = credentials
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect::<Vec<_>>();
    let webauthn = webauthn(&state)?;
    let (options, ceremony) = webauthn
        .start_passkey_registration(uuid, &user.username, &user.username, Some(exclude))
        .map_err(|_| AuthError::InvalidRequest("passkey_registration_start_failed".to_string()))?;
    let state = serde_json::to_value(ceremony).map_err(|_| {
        AuthError::InternalServerError("passkey_state_serialize_failed".to_string())
    })?;
    let challenge_id = db::create_passkey_challenge(
        db_pool,
        &id,
        "registration",
        &state,
        (Utc::now() + Duration::seconds(PASSKEY_CHALLENGE_TTL_SECONDS)).naive_utc(),
    )
    .await
    .map_err(map_db_error)?;
    Ok(Json(json!({
        "success": true,
        "data": {"challenge_id": challenge_id, "options": options}
    })))
}

pub async fn complete_passkey_registration(
    claims: Claims,
    State(state): State<AppState>,
    AxumJson(request): AxumJson<CompletePasskeyRegistrationRequest>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    crate::routes::mfa::require_recent_mfa_for_enabled_user(&state, &id, &claims.jti)
        .await
        .map_err(|_| AuthError::Forbidden)?;
    let db_pool = state.db.as_deref().ok_or(AuthError::Unauthorized)?;
    let state_value =
        db::consume_passkey_challenge(db_pool, &id, &request.challenge_id, "registration")
            .await
            .map_err(map_db_error)?
            .ok_or(AuthError::InvalidRequest(
                "passkey_challenge_expired_or_replayed".to_string(),
            ))?;
    let ceremony = challenge_state(&state_value)?;
    let passkey = webauthn(&state)?
        .finish_passkey_registration(&request.credential, &ceremony)
        .map_err(|_| AuthError::InvalidRequest("passkey_registration_invalid".to_string()))?;
    let credential_id = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice());
    let name = request.name.as_deref().unwrap_or("Passkey");
    let passkey_id = db::insert_passkey(db_pool, &id, &credential_id, &passkey, name)
        .await
        .map_err(map_db_error)?;
    if let Err(error) = db::create_audit_log(
        db_pool,
        "passkey.registered",
        Some(&claims.sub),
        Some(&format!("user_id={id};passkey_id={passkey_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write Passkey registration audit");
    }
    Ok(Json(
        json!({"success": true, "data": {"id": passkey_id, "name": name}}),
    ))
}

pub async fn start_passkey_authentication(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    let db_pool = state.db.as_deref().ok_or(AuthError::Unauthorized)?;
    let stored = db::load_passkeys(db_pool, &id)
        .await
        .map_err(map_db_error)?;
    let credentials = stored
        .iter()
        .map(|(_, passkey)| passkey.clone())
        .collect::<Vec<_>>();
    if credentials.is_empty() {
        return Err(AuthError::NotFound);
    }
    let (options, ceremony) = webauthn(&state)?
        .start_passkey_authentication(&credentials)
        .map_err(|_| {
            AuthError::InvalidRequest("passkey_authentication_start_failed".to_string())
        })?;
    let state = serde_json::to_value(ceremony).map_err(|_| {
        AuthError::InternalServerError("passkey_state_serialize_failed".to_string())
    })?;
    let challenge_id = db::create_passkey_challenge(
        db_pool,
        &id,
        "authentication",
        &state,
        (Utc::now() + Duration::seconds(PASSKEY_CHALLENGE_TTL_SECONDS)).naive_utc(),
    )
    .await
    .map_err(map_db_error)?;
    Ok(Json(json!({
        "success": true,
        "data": {"challenge_id": challenge_id, "options": options}
    })))
}

pub async fn complete_passkey_authentication(
    claims: Claims,
    State(state): State<AppState>,
    AxumJson(request): AxumJson<CompletePasskeyAuthenticationRequest>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    let db_pool = state.db.as_deref().ok_or(AuthError::Unauthorized)?;
    let state_value =
        db::consume_passkey_challenge(db_pool, &id, &request.challenge_id, "authentication")
            .await
            .map_err(map_db_error)?
            .ok_or(AuthError::InvalidRequest(
                "passkey_challenge_expired_or_replayed".to_string(),
            ))?;
    let ceremony = authentication_state(&state_value)?;
    let result = webauthn(&state)?
        .finish_passkey_authentication(&request.credential, &ceremony)
        .map_err(|_| AuthError::InvalidRequest("passkey_authentication_invalid".to_string()))?;
    let credential_id = URL_SAFE_NO_PAD.encode(result.cred_id().as_slice());
    let stored = db::load_passkeys(db_pool, &id)
        .await
        .map_err(map_db_error)?;
    let (_, mut credential) = stored
        .into_iter()
        .find(|(_, passkey)| URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice()) == credential_id)
        .ok_or(AuthError::Forbidden)?;
    credential.update_credential(&result);
    let verified_until = Utc::now().timestamp() + crate::models::MFA_RECENT_VERIFICATION_SECONDS;
    if !db::record_passkey_authentication(
        db_pool,
        &id,
        &credential_id,
        &credential,
        &claims.jti,
        verified_until,
    )
    .await
    .map_err(map_db_error)?
    {
        return Err(AuthError::Forbidden);
    }
    if let Err(error) = db::create_audit_log(
        db_pool,
        "passkey.verified",
        Some(&claims.sub),
        Some(&format!("user_id={id};credential_id={credential_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write Passkey verification audit");
    }
    Ok(Json(
        json!({"success": true, "data": {"verified_until": verified_until}}),
    ))
}

pub async fn revoke_passkey(
    claims: Claims,
    State(state): State<AppState>,
    Path(passkey_id): Path<String>,
) -> Result<Json<Value>, AuthError> {
    let id = user_id(&claims)?;
    crate::routes::mfa::require_recent_mfa_for_enabled_user(&state, &id, &claims.jti)
        .await
        .map_err(|_| AuthError::Forbidden)?;
    let db_pool = state.db.as_deref().ok_or(AuthError::Unauthorized)?;
    if !db::revoke_passkey(db_pool, &id, &passkey_id)
        .await
        .map_err(map_db_error)?
    {
        return Err(AuthError::NotFound);
    }
    if let Err(error) = db::create_audit_log(
        db_pool,
        "passkey.revoked",
        Some(&claims.sub),
        Some(&format!("user_id={id};passkey_id={passkey_id}")),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write Passkey revocation audit");
    }
    Ok(Json(json!({"success": true, "data": {"revoked": true}})))
}

#[cfg(test)]
mod tests {
    use super::validated_passkey_origin;

    #[test]
    fn passkey_origin_uses_https_and_strips_paths() {
        let (domain, origin) =
            validated_passkey_origin("https://id.example.test/login", false).unwrap();
        assert_eq!(domain, "id.example.test");
        assert_eq!(origin.as_str(), "https://id.example.test/");
    }

    #[test]
    fn passkey_origin_rejects_http_without_explicit_internal_opt_in() {
        assert!(validated_passkey_origin("http://id.example.test", false).is_err());
        assert!(validated_passkey_origin("http://id.example.test", true).is_ok());
    }
}
