//! OIDC browser protocol. The same-origin console owns the sign-in and consent UI.

use super::database;
use crate::keylo_console::oidc_session::ConsoleSession;
use crate::{
    errors::AuthError,
    handlers::auth::{
        enforce_password_login_limits, extract_client_ip, recheck_password_login,
        record_password_login_failure, PeerAddr,
    },
    models::{
        validate_authorization_request, OidcAuthorizationCode, OidcAuthorizeRequest,
        OidcBrowserSession, OidcClient, OidcConsentRequest, OidcLoginRequest,
    },
    state::AppState,
};
use axum::{
    extract::{
        rejection::{FormRejection, QueryRejection},
        Form, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use bcrypt::verify;
use chrono::Utc;
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
struct BrowserStep<'a> {
    step: &'static str,
    client_name: &'a str,
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_csrf_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_reauthentication_required: Option<bool>,
}

fn step_response(
    step: &'static str,
    client: &OidcClient,
    request: &OidcAuthorizeRequest,
    console_csrf_token: Option<&str>,
    console_reauthentication_required: Option<bool>,
) -> Response {
    Json(BrowserStep {
        step,
        client_name: &client.name,
        scope: &request.scope,
        console_csrf_token,
        console_reauthentication_required,
    })
    .into_response()
}

/// Prevent authorization parameters and session state from being cached or sent as referrers.
fn private_response(result: Result<Response, AuthError>) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    response
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept.split(',').any(|entry| {
                let mut parts = entry.split(';').map(str::trim);
                parts
                    .next()
                    .is_some_and(|media| media.eq_ignore_ascii_case("application/json"))
                    && parts.all(|parameter| match parameter.split_once('=') {
                        Some((name, value)) if name.trim().eq_ignore_ascii_case("q") => value
                            .trim()
                            .parse::<f32>()
                            .is_ok_and(|q| q > 0.0 && q <= 1.0),
                        _ => true,
                    })
            })
        })
}

/// Encode each validated field exactly once into a fragment for the fixed console route.
fn console_location(request: &OidcAuthorizeRequest) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("response_type", &request.response_type)
        .append_pair("client_id", &request.client_id)
        .append_pair("redirect_uri", &request.redirect_uri)
        .append_pair("scope", &request.scope)
        .append_pair("code_challenge", &request.code_challenge)
        .append_pair("code_challenge_method", &request.code_challenge_method);
    if let Some(state) = &request.state {
        query.append_pair("state", state);
    }
    if let Some(nonce) = &request.nonce {
        query.append_pair("nonce", nonce);
    }
    format!("/oidc/authorize#{}", query.finish())
}

fn browser_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| part.trim().strip_prefix("keylo_oidc_session="))
}

fn redirect_with_code(request: &OidcAuthorizeRequest, code: &str, issuer: &str) -> Redirect {
    let separator = if request.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut location = format!(
        "{}{}code={}",
        request.redirect_uri,
        separator,
        urlencoding::encode(code)
    );
    if let Some(state) = &request.state {
        location.push_str("&state=");
        location.push_str(&urlencoding::encode(state));
    }
    location.push_str("&iss=");
    location.push_str(&urlencoding::encode(issuer));
    Redirect::to(&location)
}

fn redirect_with_access_denied(request: &OidcAuthorizeRequest, issuer: &str) -> Redirect {
    let separator = if request.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut location = format!("{}{}error=access_denied", request.redirect_uri, separator);
    if let Some(state) = &request.state {
        location.push_str("&state=");
        location.push_str(&urlencoding::encode(state));
    }
    location.push_str("&iss=");
    location.push_str(&urlencoding::encode(issuer));
    Redirect::to(&location)
}

/// Apply the same callback rules used when registering product clients.
fn validate_callback(request: &OidcAuthorizeRequest) -> Result<(), AuthError> {
    if !crate::models::valid_oidc_callback_uri(&request.redirect_uri) {
        return Err(AuthError::InvalidRequest(
            "registered redirect_uri cannot be used for consent".into(),
        ));
    }
    Ok(())
}

async fn validated_client(
    state: &AppState,
    request: &OidcAuthorizeRequest,
) -> Result<OidcClient, AuthError> {
    let db = database(state)?;
    let client = crate::db::get_oidc_client(db, &request.client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::NotFound)?;
    validate_authorization_request(&client, request).map_err(AuthError::InvalidRequest)?;
    validate_callback(request)?;
    if !crate::db::oidc_client_context_is_active(db, &client.client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::NotFound);
    }
    Ok(client)
}

pub async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Result<Query<OidcAuthorizeRequest>, QueryRejection>,
) -> Response {
    let Ok(Query(request)) = request else {
        return invalid_request();
    };
    private_response(authorize_inner(&state, &headers, &request).await)
}

async fn authorize_inner(
    state: &AppState,
    headers: &HeaderMap,
    request: &OidcAuthorizeRequest,
) -> Result<Response, AuthError> {
    let client = validated_client(state, request).await?;
    if !wants_json(headers) {
        // A supplied legacy cookie must still resolve to an active account.
        // The Console performs the current factor checks after the redirect.
        if let Some(cookie) = browser_cookie(headers) {
            crate::db::resolve_browser_session(database(state)?, cookie)
                .await
                .map_err(|error| AuthError::DatabaseError(error.to_string()))?
                .ok_or(AuthError::Unauthorized)?;
        }
        return Ok(Redirect::to(&console_location(request)).into_response());
    }
    if headers
        .get("x-keylo-oidc-console")
        .is_some_and(|value| value == "1")
    {
        let session = crate::keylo_console::oidc_session::console_session(state, headers, None)
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        return Ok(match session {
            ConsoleSession::Ready { csrf, .. } => {
                step_response("consent", &client, request, Some(&csrf), None)
            }
            ConsoleSession::Reauthenticate => {
                step_response("login", &client, request, None, Some(true))
            }
            ConsoleSession::Anonymous => step_response("login", &client, request, None, None),
        });
    }
    let has_session = legacy_session(state, headers).await?.is_some();
    Ok(step_response(
        if has_session { "consent" } else { "login" },
        &client,
        request,
        None,
        None,
    ))
}

/// Legacy OIDC sessions prove password authentication only. Recheck current policy on use.
async fn legacy_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<String>, AuthError> {
    let Some(cookie) = browser_cookie(headers) else {
        return Ok(None);
    };
    let db = database(state)?;
    let session = crate::db::resolve_browser_session(db, cookie)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    let Some(session) = session else {
        return Ok(None);
    };
    let allowed = crate::keylo_console::oidc_session::password_only_allowed(
        db,
        &state.config,
        &session.user_id,
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    Ok(allowed.then_some(session.user_id))
}

pub async fn login(
    State(state): State<AppState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    request: Result<Form<OidcLoginRequest>, FormRejection>,
) -> Response {
    let Ok(Form(request)) = request else {
        return invalid_request();
    };
    private_response(login_inner(&state, peer, &headers, request).await)
}

async fn login_inner(
    state: &AppState,
    peer: Option<std::net::SocketAddr>,
    headers: &HeaderMap,
    request: OidcLoginRequest,
) -> Result<Response, AuthError> {
    let db = database(state)?;
    let client = validated_client(state, &request.authorization).await?;
    let ip = extract_client_ip(headers, peer, state.config.trust_proxy_headers);
    enforce_password_login_limits(state, &request.username, &ip, "oidc.login").await?;
    let user = crate::db::user::get_user_by_username(db, &request.username)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    let user = user.filter(|user| user.active);
    let valid = user
        .as_ref()
        .and_then(|user| user.password_hash.as_deref())
        .is_some_and(|hash| verify(&request.password, hash).unwrap_or(false));
    if !valid {
        record_password_login_failure(state, &request.username, "oidc.login").await?;
        return Err(AuthError::WrongCredentials);
    }
    let user = user.expect("validated user");
    if user.password_change_required {
        return Err(AuthError::PasswordChangeRequired);
    }
    if !crate::keylo_console::oidc_session::password_only_allowed(db, &state.config, &user.id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Forbidden);
    }
    if !crate::db::oidc_client_user_context_is_active(
        db,
        &client.client_id,
        &user.id,
        client.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::WrongCredentials);
    }
    let raw_session = Uuid::new_v4().simple().to_string();
    crate::db::create_browser_session(
        db,
        &raw_session,
        &OidcBrowserSession {
            user_id: user.id.clone(),
            expires_at: Utc::now().timestamp() + 28_800,
        },
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    if let Err(error) = recheck_password_login(state, &user, &request.username).await {
        if crate::db::revoke_browser_session(db, &raw_session)
            .await
            .is_err()
        {
            tracing::warn!("Could not revoke an unissued OIDC browser session");
        }
        return Err(error);
    }
    let mut response = step_response("consent", &client, &request.authorization, None, None);
    let cookie = oidc_session_cookie(
        &raw_session,
        28_800,
        state.config.oidc_session_cookie_secure(),
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| {
            AuthError::InternalServerError("Failed to construct session cookie".into())
        })?,
    );
    Ok(response)
}

pub async fn consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Result<Form<OidcConsentRequest>, FormRejection>,
) -> Response {
    let Ok(Form(request)) = request else {
        return invalid_request();
    };
    private_response(consent_inner(&state, &headers, request).await)
}

fn invalid_request() -> Response {
    private_response(Err(AuthError::InvalidRequest(
        "Invalid OIDC browser request".into(),
    )))
}

async fn consent_inner(
    state: &AppState,
    headers: &HeaderMap,
    request: OidcConsentRequest,
) -> Result<Response, AuthError> {
    let db = database(state)?;
    let user_id = if let Some(csrf) = request.console_csrf_token.as_deref() {
        match crate::keylo_console::oidc_session::console_session(state, headers, Some(csrf))
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        {
            ConsoleSession::Ready { user_id, .. } => Some(user_id),
            ConsoleSession::Reauthenticate | ConsoleSession::Anonymous => None,
        }
    } else {
        legacy_session(state, headers).await?
    }
    .ok_or(AuthError::Unauthorized)?;
    let client = validated_client(state, &request.authorization).await?;
    if !crate::db::oidc_client_user_context_is_active(
        db,
        &client.client_id,
        &user_id,
        client.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Forbidden);
    }
    let event = match request.decision.as_str() {
        "approve" => "oidc.authorization.approved",
        "deny" => "oidc.authorization.denied",
        _ => {
            return Err(AuthError::InvalidRequest(
                "decision must be approve or deny".into(),
            ))
        }
    };
    let detail = format!(
        "client_id={}, scopes={}",
        request.authorization.client_id, request.authorization.scope
    );
    if let Err(error) = crate::db::create_audit_log(db, event, Some(&user_id), Some(&detail)).await
    {
        tracing::warn!("Failed to record OIDC consent audit event: {error}");
    }
    if request.decision == "deny" {
        return Ok(redirect_with_access_denied(
            &request.authorization,
            &state.config.oidc_issuer(),
        )
        .into_response());
    }
    Ok(authorize_for_user(state, &request.authorization, user_id)
        .await?
        .into_response())
}

async fn authorize_for_user(
    state: &AppState,
    request: &OidcAuthorizeRequest,
    user_id: String,
) -> Result<Redirect, AuthError> {
    let db = database(state)?;
    let client = crate::db::get_oidc_client(db, &request.client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::NotFound)?;
    let scopes =
        validate_authorization_request(&client, request).map_err(AuthError::InvalidRequest)?;
    validate_callback(request)?;
    if !crate::db::oidc_client_user_context_is_active(
        db,
        &client.client_id,
        &user_id,
        client.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Forbidden);
    }
    let code = Uuid::new_v4().simple().to_string();
    crate::db::create_authorization_code(
        db,
        &code,
        &OidcAuthorizationCode {
            client_id: request.client_id.clone(),
            organization_id: client.organization_id.clone(),
            user_id,
            redirect_uri: request.redirect_uri.clone(),
            scopes,
            nonce: request.nonce.clone(),
            code_challenge: request.code_challenge.clone(),
            expires_at: Utc::now().timestamp() + 300,
        },
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    Ok(redirect_with_code(
        request,
        &code,
        &state.config.oidc_issuer(),
    ))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_response(logout_inner(&state, &headers).await)
}

async fn logout_inner(state: &AppState, headers: &HeaderMap) -> Result<Response, AuthError> {
    if let Some(cookie) = browser_cookie(headers) {
        crate::db::revoke_browser_session(database(state)?, cookie)
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&oidc_session_cookie(
            "",
            0,
            state.config.oidc_session_cookie_secure(),
        ))
        .map_err(|_| AuthError::DatabaseError("Failed to clear OIDC session cookie".into()))?,
    );
    Ok(response)
}

fn oidc_session_cookie(value: &str, max_age_seconds: i64, secure: bool) -> String {
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!("keylo_oidc_session={value}; Path=/v1/oidc; Max-Age={max_age_seconds}; HttpOnly{secure_attribute}; SameSite=Lax")
}

#[cfg(test)]
#[path = "browser_tests.rs"]
mod tests;
