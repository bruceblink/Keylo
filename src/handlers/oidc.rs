use axum::{
    extract::{Form, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bcrypt::verify;
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use super::auth::{
    enforce_password_login_limits, extract_client_ip, recheck_password_login,
    record_password_login_failure, PeerAddr,
};

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{
        validate_authorization_request, validate_grant_types, validate_oidc_client_registration,
        validate_oidc_scopes, validate_redirect_uris, verify_pkce_s256, Claims,
        CreateOidcClientRequest, OidcAccessTokenClaims, OidcAuthorizationCode,
        OidcAuthorizeRequest, OidcBrowserSession, OidcClient, OidcClientListQuery,
        OidcConsentRequest, OidcIdTokenClaims, OidcLoginRequest, OidcTokenRequest,
        OidcTokenResponse, RotateClientSecretRequest, UpdateOidcClientRequest,
        OIDC_CLIENT_SCOPE_ORGANIZATION,
    },
    state::AppState,
};

#[derive(serde::Serialize)]
struct OidcErrorBody {
    error: &'static str,
    error_description: String,
}

/// OAuth 2.0-compliant error format for the public token endpoint.
#[derive(Debug)]
pub struct OidcProtocolError {
    status: StatusCode,
    error: &'static str,
    description: String,
}

impl OidcProtocolError {
    fn invalid_grant(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_grant",
            description: description.into(),
        }
    }
}

impl From<AuthError> for OidcProtocolError {
    fn from(error: AuthError) -> Self {
        let (status, code, description) = match error {
            AuthError::Unauthorized
            | AuthError::WrongCredentials
            | AuthError::MissingCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed".to_string(),
            ),
            AuthError::InvalidRequest(message) => {
                (StatusCode::BAD_REQUEST, "invalid_request", message)
            }
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "the authorization server could not complete the request".to_string(),
            ),
        };
        Self {
            status,
            error: code,
            description,
        }
    }
}

impl IntoResponse for OidcProtocolError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(OidcErrorBody {
                error: self.error,
                error_description: self.description,
            }),
        )
            .into_response();
        if self.error == "invalid_client" {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"oidc-token\""),
            );
        }
        response
    }
}

/// Extract one token-endpoint client authentication method without allowing ambiguous credentials.
fn token_client_credentials(
    headers: &HeaderMap,
    request: &OidcTokenRequest,
) -> Result<(String, Option<String>), OidcProtocolError> {
    let form_client_id = request
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(basic) = basic {
        if form_client_id.is_some() || request.client_secret.is_some() {
            return Err(AuthError::InvalidRequest(
                "OIDC token request must use exactly one client authentication method".to_string(),
            )
            .into());
        }
        let (scheme, encoded) = basic
            .split_once(char::is_whitespace)
            .ok_or(AuthError::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("Basic") || encoded.trim().is_empty() {
            return Err(AuthError::Unauthorized.into());
        }
        let encoded = encoded.trim();
        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| AuthError::Unauthorized)?;
        let decoded = std::str::from_utf8(&decoded).map_err(|_| AuthError::Unauthorized)?;
        let (encoded_client_id, encoded_client_secret) =
            decoded.split_once(':').ok_or(AuthError::Unauthorized)?;
        let decode_form_component = |value: &str| {
            urlencoding::decode(&value.replace('+', " "))
                .map(|value| value.into_owned())
                .map_err(|_| AuthError::Unauthorized)
        };
        let client_id = decode_form_component(encoded_client_id)?;
        let client_secret = decode_form_component(encoded_client_secret)?;
        if client_id.trim().is_empty() || client_secret.is_empty() {
            return Err(AuthError::Unauthorized.into());
        }
        return Ok((client_id, Some(client_secret)));
    }
    let client_id = form_client_id.ok_or_else(|| {
        OidcProtocolError::from(AuthError::InvalidRequest(
            "OIDC token request is missing client_id".to_string(),
        ))
    })?;
    Ok((client_id.to_string(), request.client_secret.clone()))
}

fn database(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

/// Register an OIDC relying party after applying redirect URI and client-type security rules.
pub async fn create_client(
    State(state): State<AppState>,
    Json(request): Json<CreateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    validate_oidc_client_registration(&request).map_err(AuthError::InvalidRequest)?;
    match crate::db::create_oidc_client(database(&state)?, &request).await {
        Ok(client) => Ok(Json(json!({"success": true, "data": client}))),
        Err(error) if is_unique_violation(error.as_ref()) => Err(AuthError::Conflict(
            "OIDC client_id already exists".to_string(),
        )),
        Err(error) => Err(AuthError::DatabaseError(error.to_string())),
    }
}

pub async fn list_clients(
    State(state): State<AppState>,
    Query(params): Query<OidcClientListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = database(&state)?;
    let has_explicit_pagination = params.limit.is_some() || params.offset.is_some();
    let requested_limit = params.limit.unwrap_or(50).clamp(1, 200);
    let requested_offset = params.offset.unwrap_or(0).max(0);
    let (clients, has_more, limit, offset) = if has_explicit_pagination {
        let (clients, has_more) =
            crate::db::list_oidc_clients_page(db, requested_limit, requested_offset)
                .await
                .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        (clients, has_more, requested_limit, requested_offset)
    } else {
        let clients = crate::db::list_oidc_clients(db)
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        let count = clients.len() as i64;
        (clients, false, count, 0)
    };
    Ok(Json(json!({
        "success": true,
        "data": clients,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Return only a platform-scoped client from the platform administration surface.
pub async fn get_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let client = crate::db::get_platform_oidc_client(database(&state)?, &client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Update metadata only; client type and secrets remain immutable until explicit rotation is added.
pub async fn update_client(
    claims: Claims,
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Json(request): Json<UpdateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if let Some(redirect_uris) = &request.redirect_uris {
        validate_redirect_uris(redirect_uris).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(grant_types) = &request.grant_types {
        validate_grant_types(grant_types).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(scopes) = &request.scopes {
        validate_oidc_scopes(scopes).map_err(AuthError::InvalidRequest)?;
    }
    let client =
        crate::db::update_oidc_client(database(&state)?, &client_id, &request, Some(&claims.sub))
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    client
        .map(|value| Json(json!({"success": true, "data": value})))
        .ok_or(AuthError::NotFound)
}

/// Rotate a confidential OIDC client secret without exposing any stored credential material.
pub async fn rotate_client_secret(
    claims: Claims,
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Json(request): Json<RotateClientSecretRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let new_secret = request
        .new_secret
        .as_deref()
        .filter(|secret| secret.trim().len() >= 16)
        .ok_or_else(|| {
            AuthError::InvalidRequest("new_secret must contain at least 16 characters".to_string())
        })?;
    let rotated = crate::db::rotate_oidc_client_secret(database(&state)?, &client_id, new_secret)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    if !rotated {
        return Err(AuthError::NotFound);
    }
    if let Err(error) = crate::db::create_audit_log(
        database(&state)?,
        "admin.oidc.client.secret_rotated",
        Some(&claims.sub),
        Some(&format!("client_id={client_id}")),
    )
    .await
    {
        tracing::warn!(%error, "Failed to audit platform OIDC client secret rotation");
    }
    Ok(Json(
        json!({"success": true, "message": "OIDC client secret rotated"}),
    ))
}

fn map_delegated_oidc_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "organization_oidc_client_context_inactive"
        | "organization_not_found"
        | "organization_not_active"
        | "organization_manager_principal_not_found"
        | "organization_manager_membership_not_found"
        | "organization_manager_membership_not_active"
        | "organization_manager_principal_inactive"
        | "organization_manager_requires_user_principal"
        | "organization_manager_user_not_found"
        | "organization_manager_user_class_invalid"
        | "organization_manager_role_required" => AuthError::Forbidden,
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("OIDC client_id already exists".to_string())
        }
        _ => AuthError::DatabaseError(message),
    }
}

/// Record tenant client administration without allowing audit availability to change an idempotent result.
async fn audit_organization_oidc_event(
    db: &sqlx::PgPool,
    event_type: &str,
    actor: &str,
    organization_id: &str,
    client_id: &str,
) {
    if let Err(error) = crate::db::create_audit_log(
        db,
        event_type,
        Some(actor),
        Some(&format!(
            "organization_id={organization_id}, client_id={client_id}"
        )),
    )
    .await
    {
        tracing::warn!(event_type, error = %error, "Failed to audit organization OIDC client operation");
    }
}

/// List clients after matching the signed tenant context and live owner/admin membership.
pub async fn list_organization_clients(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(params): Query<OidcClientListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = database(&state)?;
    let has_explicit_pagination = params.limit.is_some() || params.offset.is_some();
    let requested_limit = params.limit.unwrap_or(50).clamp(1, 200);
    let requested_offset = params.offset.unwrap_or(0).max(0);
    let (clients, has_more, limit, offset) = if has_explicit_pagination {
        let (clients, has_more) = crate::db::list_oidc_clients_in_organization_page_as_manager(
            db,
            &organization_id,
            &actor.id,
            requested_limit,
            requested_offset,
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        (clients, has_more, requested_limit, requested_offset)
    } else {
        let clients = crate::db::list_oidc_clients_in_organization_as_manager(
            db,
            &organization_id,
            &actor.id,
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        let count = clients.len() as i64;
        (clients, false, count, 0)
    };
    Ok(Json(json!({
        "success": true,
        "data": clients,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Register a client in the path organization; the request body cannot select another scope.
pub async fn create_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(request): Json<CreateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    validate_oidc_client_registration(&request).map_err(AuthError::InvalidRequest)?;
    let db = database(&state)?;
    let client = crate::db::create_oidc_client_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &request,
    )
    .await
    .map_err(map_delegated_oidc_error)?;
    if client.scope_kind != OIDC_CLIENT_SCOPE_ORGANIZATION
        || client.organization_id.as_deref() != Some(organization_id.as_str())
    {
        return Err(AuthError::DatabaseError(
            "OIDC client was persisted outside the requested organization".to_string(),
        ));
    }
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.created",
        &claims.sub,
        &organization_id,
        &client.client_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Read only a client stored in the caller's active organization.
pub async fn get_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let client = crate::db::get_oidc_client_in_organization_as_manager(
        database(&state)?,
        &organization_id,
        &actor.id,
        &client_id,
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Update mutable tenant client metadata while preserving its persisted organization scope.
pub async fn update_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
    Json(request): Json<UpdateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if let Some(redirect_uris) = &request.redirect_uris {
        validate_redirect_uris(redirect_uris).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(grant_types) = &request.grant_types {
        validate_grant_types(grant_types).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(scopes) = &request.scopes {
        validate_oidc_scopes(scopes).map_err(AuthError::InvalidRequest)?;
    }
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = database(&state)?;
    let client = crate::db::update_oidc_client_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &client_id,
        &request,
        Some(&claims.sub),
    )
    .await
    .map_err(map_delegated_oidc_error)?
    .ok_or(AuthError::NotFound)?;
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.updated",
        &claims.sub,
        &organization_id,
        &client_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Rotate an organization client secret after live manager and MFA checks.
pub async fn rotate_organization_client_secret(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
    Json(request): Json<RotateClientSecretRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let new_secret = request
        .new_secret
        .as_deref()
        .filter(|secret| secret.trim().len() >= 16)
        .ok_or_else(|| {
            AuthError::InvalidRequest("new_secret must contain at least 16 characters".to_string())
        })?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = database(&state)?;
    let rotated = crate::db::rotate_oidc_client_secret_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &client_id,
        new_secret,
    )
    .await
    .map_err(map_delegated_oidc_error)?;
    if !rotated {
        return Err(AuthError::NotFound);
    }
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.secret_rotated",
        &claims.sub,
        &organization_id,
        &client_id,
    )
    .await;
    Ok(Json(
        json!({"success": true, "message": "OIDC client secret rotated"}),
    ))
}

/// Publish only OIDC capabilities that relying parties can use today.
pub async fn discovery(State(state): State<AppState>) -> Json<serde_json::Value> {
    let base_url = state.config.oidc_issuer();
    Json(json!({
        "issuer": base_url,
        "authorization_endpoint": format!("{base_url}/v1/oidc/authorize"),
        "token_endpoint": format!("{base_url}/v1/oidc/token"),
        "userinfo_endpoint": format!("{base_url}/v1/oidc/userinfo"),
        "jwks_uri": format!("{base_url}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "authorization_response_iss_parameter_supported": true,
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["sub", "name", "email", "email_verified", "organization_id"]
    }))
}

/// Return only profile claims allowed by the OIDC scopes embedded in a signed access token.
pub async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, AuthError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(AuthError::MissingCredentials)?;
    let claims = state
        .jwt_keys
        .decode_oidc_access_token(token, &state.config.oidc_issuer())?;
    if claims.token_type != "Bearer"
        || !claims
            .scope
            .split_ascii_whitespace()
            .any(|scope| scope == "openid")
    {
        return Err(AuthError::InvalidToken);
    }
    let db = database(&state)?;
    if !crate::db::oidc_client_user_context_is_active(
        db,
        &claims.aud,
        &claims.sub,
        claims.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::InvalidToken);
    }
    let user = crate::db::user::get_user_by_id(db, &claims.sub)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .filter(|user| user.active)
        .ok_or(AuthError::InvalidToken)?;
    let has_scope = |scope: &str| {
        claims
            .scope
            .split_ascii_whitespace()
            .any(|value| value == scope)
    };
    let mut response = json!({"sub": user.id});
    if let Some(organization_id) = claims.organization_id {
        response["organization_id"] = json!(organization_id);
    }
    if has_scope("profile") {
        response["name"] = json!(user.username);
    }
    if has_scope("email") {
        response["email"] = json!(user.email);
        response["email_verified"] = json!(user.email_verified);
    }
    Ok(Json(response))
}

fn browser_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| part.trim().strip_prefix("keylo_oidc_session="))
}

/// Redirect with an authorization code and issuer so relying parties can bind the response to Keylo.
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

/// Return a validated authorization denial to the relying party without exposing Keylo-only error handling to the browser flow.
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

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Preserve the validated OAuth parameters across Keylo's same-site browser forms.
fn authorization_hidden_fields(request: &OidcAuthorizeRequest) -> String {
    let optional = |name: &str, value: Option<&String>| {
        value
            .map(|value| {
                format!(
                    "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                    html_escape(value)
                )
            })
            .unwrap_or_default()
    };
    format!(
        "<input type=\"hidden\" name=\"response_type\" value=\"{}\"><input type=\"hidden\" name=\"client_id\" value=\"{}\"><input type=\"hidden\" name=\"redirect_uri\" value=\"{}\"><input type=\"hidden\" name=\"scope\" value=\"{}\"><input type=\"hidden\" name=\"code_challenge\" value=\"{}\"><input type=\"hidden\" name=\"code_challenge_method\" value=\"{}\">{}{}",
        html_escape(&request.response_type),
        html_escape(&request.client_id),
        html_escape(&request.redirect_uri),
        html_escape(&request.scope),
        html_escape(&request.code_challenge),
        html_escape(&request.code_challenge_method),
        optional("state", request.state.as_ref()),
        optional("nonce", request.nonce.as_ref())
    )
}

const LOGIN_RETRY_MESSAGE: &str = "Incorrect username or password. Please try again.";

/// Render the browser login form with only the non-secret retry state retained.
fn login_page_for_user(
    request: &OidcAuthorizeRequest,
    client_name: &str,
    username: Option<&str>,
) -> Response {
    let (retry_message, username_value, username_description) = match username {
        Some(username) => {
            let username_value = if username.len() <= 255 {
                format!(" value=\"{}\"", html_escape(username))
            } else {
                String::new()
            };
            (
                format!("<p id=\"login-error\" role=\"alert\">{LOGIN_RETRY_MESSAGE}</p>"),
                username_value,
                " aria-describedby=\"login-error\"",
            )
        }
        None => (String::new(), String::new(), ""),
    };
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Sign in - Keylo</title></head><body><main><h1>Sign in to authorize {}</h1><p>Requested scopes: {}</p>{}<form method=\"post\" action=\"/v1/oidc/login\">{}<label>Username <input name=\"username\" autocomplete=\"username\" required{}{}></label><label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label><button type=\"submit\">Sign in</button></form><p><a href=\"/account/password-reset\" target=\"_blank\" rel=\"noopener noreferrer\">Forgot your password?</a></p></main></body></html>",
        html_escape(client_name),
        html_escape(&request.scope),
        retry_message,
        authorization_hidden_fields(request),
        username_value,
        username_description
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

/// Render the first browser login page without an error or retained username.
fn login_page(request: &OidcAuthorizeRequest, client_name: &str) -> Response {
    login_page_for_user(request, client_name, None)
}

/// Render one generic credential failure while retaining only the username.
fn login_retry_page(request: &OidcAuthorizeRequest, client_name: &str, username: &str) -> Response {
    login_page_for_user(request, client_name, Some(username))
}

/// Accept only normalized domain characters that CSP can parse as one host source.
fn is_csp_domain_host_source(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Derive one canonical callback origin after the request matched a registered redirect URI.
fn consent_form_action_origin(request: &OidcAuthorizeRequest) -> Result<String, AuthError> {
    let redirect_uri = url::Url::parse(&request.redirect_uri).map_err(|_| {
        AuthError::InvalidRequest("registered redirect_uri is not a valid absolute URL".to_string())
    })?;
    let host_is_csp_safe = match redirect_uri.host() {
        Some(url::Host::Domain(host)) => is_csp_domain_host_source(host),
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => true,
        None => false,
    };
    if !matches!(redirect_uri.scheme(), "http" | "https")
        || !host_is_csp_safe
        || !redirect_uri
            .port_or_known_default()
            .is_some_and(|port| port > 0)
        || !redirect_uri.username().is_empty()
        || redirect_uri.password().is_some()
        || redirect_uri.fragment().is_some()
    {
        return Err(AuthError::InvalidRequest(
            "registered redirect_uri cannot be used for consent".to_string(),
        ));
    }
    Ok(redirect_uri.origin().ascii_serialization())
}

/// Render consent with a form policy limited to Keylo and this validated callback origin.
fn consent_page(request: &OidcAuthorizeRequest, client_name: &str) -> Result<Response, AuthError> {
    let callback_origin = consent_form_action_origin(request)?;
    let body = format!("<!doctype html><html><body><main><h1>Authorize {}</h1><p>Requested scopes: {}</p><form method=\"post\" action=\"/v1/oidc/consent\">{}<button name=\"decision\" value=\"approve\" type=\"submit\">Approve</button><button name=\"decision\" value=\"deny\" type=\"submit\">Deny</button></form></main></body></html>", html_escape(client_name), html_escape(&request.scope), authorization_hidden_fields(request));
    let content_security_policy = HeaderValue::from_str(&format!(
        "default-src 'none'; base-uri 'none'; form-action 'self' {callback_origin}; frame-ancestors 'none'"
    ))
    .map_err(|_| {
        AuthError::InternalServerError("Failed to construct consent security policy".to_string())
    })?;
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::CONTENT_SECURITY_POLICY, content_security_policy),
        ],
        body,
    )
        .into_response())
}

/// Load an active relying party and reject malformed authorization data before credentials or a browser session are accepted.
async fn validated_authorization_client(
    state: &AppState,
    request: &OidcAuthorizeRequest,
) -> Result<OidcClient, AuthError> {
    let client = crate::db::get_oidc_client(database(state)?, &request.client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::NotFound)?;
    validate_authorization_request(&client, request).map_err(AuthError::InvalidRequest)?;
    if !crate::db::oidc_client_context_is_active(database(state)?, &client.client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::NotFound);
    }
    Ok(client)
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

/// Start an authorization-code flow. Existing browser sessions can immediately continue to the client redirect URI.
pub async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(request): Query<OidcAuthorizeRequest>,
) -> Result<Response, AuthError> {
    let client = validated_authorization_client(&state, &request).await?;
    let Some(cookie) = browser_cookie(&headers) else {
        return Ok(login_page(&request, &client.name));
    };
    let _session = crate::db::resolve_browser_session(database(&state)?, cookie)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    consent_page(&request, &client.name)
}

/// Authenticate a local user under the shared password-login policy, then establish a browser session and show consent.
pub async fn login(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(request): Form<OidcLoginRequest>,
) -> Result<Response, AuthError> {
    let db = database(&state)?;
    let client = validated_authorization_client(&state, &request.authorization).await?;
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    enforce_password_login_limits(&state, &request.username, &client_ip, "oidc.login").await?;
    let user = crate::db::user::get_user_by_username(db, &request.username)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    let Some(user) = user.filter(|user| user.active) else {
        record_password_login_failure(&state, &request.username, "oidc.login").await?;
        return Ok(login_retry_page(
            &request.authorization,
            &client.name,
            &request.username,
        ));
    };
    let Some(password_hash) = user.password_hash.as_deref() else {
        record_password_login_failure(&state, &request.username, "oidc.login").await?;
        return Ok(login_retry_page(
            &request.authorization,
            &client.name,
            &request.username,
        ));
    };
    if !verify(&request.password, password_hash).unwrap_or(false) {
        record_password_login_failure(&state, &request.username, "oidc.login").await?;
        return Ok(login_retry_page(
            &request.authorization,
            &client.name,
            &request.username,
        ));
    }
    if user.password_change_required {
        return Err(AuthError::PasswordChangeRequired);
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
        return Ok(login_retry_page(
            &request.authorization,
            &client.name,
            &request.username,
        ));
    }
    let mut response = consent_page(&request.authorization, &client.name)?;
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
    if let Err(error) = recheck_password_login(&state, &user, &request.username).await {
        // 最终凭据复核拒绝或无法确认账户快照时，不得暴露浏览器会话。
        if crate::db::revoke_browser_session(db, &raw_session)
            .await
            .is_err()
        {
            tracing::warn!("Could not revoke an unissued OIDC browser session");
        }
        return match error {
            AuthError::WrongCredentials => Ok(login_retry_page(
                &request.authorization,
                &client.name,
                &request.username,
            )),
            _ => Err(error),
        };
    }
    let cookie = oidc_session_cookie(
        &raw_session,
        28_800,
        state.config.oidc_session_cookie_secure(),
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| {
            AuthError::InternalServerError("Failed to construct session cookie".to_string())
        })?,
    );
    Ok(response)
}

/// Approve or deny a validated authorization request from Keylo's same-site consent form.
pub async fn consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(request): Form<OidcConsentRequest>,
) -> Result<Response, AuthError> {
    let cookie = browser_cookie(&headers).ok_or(AuthError::Unauthorized)?;
    let session = crate::db::resolve_browser_session(database(&state)?, cookie)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    let client = validated_authorization_client(&state, &request.authorization).await?;
    if !crate::db::oidc_client_user_context_is_active(
        database(&state)?,
        &client.client_id,
        &session.user_id,
        client.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Forbidden);
    }
    let event_type = match request.decision.as_str() {
        "approve" => "oidc.authorization.approved",
        "deny" => "oidc.authorization.denied",
        _ => {
            return Err(AuthError::InvalidRequest(
                "decision must be approve or deny".to_string(),
            ))
        }
    };
    let detail = format!(
        "client_id={}, scopes={}",
        request.authorization.client_id, request.authorization.scope
    );
    if let Err(error) = crate::db::create_audit_log(
        database(&state)?,
        event_type,
        Some(&session.user_id),
        Some(&detail),
    )
    .await
    {
        tracing::warn!("Failed to record OIDC consent audit event: {error}");
    }
    if request.decision == "approve" {
        return Ok(
            authorize_for_user(&state, &request.authorization, session.user_id)
                .await?
                .into_response(),
        );
    }
    if request.decision == "deny" {
        return Ok(redirect_with_access_denied(
            &request.authorization,
            &state.config.oidc_issuer(),
        )
        .into_response());
    }
    unreachable!("validated OIDC consent decision")
}

/// End the browser-only OIDC session and expire its cookie without affecting API refresh sessions.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    if let Some(cookie) = browser_cookie(&headers) {
        crate::db::revoke_browser_session(database(&state)?, cookie)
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
        .map_err(|_| AuthError::DatabaseError("Failed to clear OIDC session cookie".to_string()))?,
    );
    Ok(response)
}

/// Build the short-lived browser session cookie while preserving Secure by default.
fn oidc_session_cookie(value: &str, max_age_seconds: i64, secure: bool) -> String {
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!(
        "keylo_oidc_session={value}; Path=/v1/oidc; Max-Age={max_age_seconds}; HttpOnly{secure_attribute}; SameSite=Lax"
    )
}

/// Exchange one authorization code exactly once after validating its client, redirect URI, and PKCE verifier.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(request): Form<OidcTokenRequest>,
) -> Result<Json<OidcTokenResponse>, OidcProtocolError> {
    if request.grant_type != "authorization_code" {
        return Err(AuthError::InvalidRequest(
            "only grant_type=authorization_code is supported".to_string(),
        )
        .into());
    }
    let (client_id, client_secret) = token_client_credentials(&headers, &request)?;
    let db = database(&state)?;
    let Some(client_context) = crate::db::get_oidc_client_secret_hash(db, &client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    else {
        return Err(AuthError::Unauthorized.into());
    };
    if !client_context.active
        || (client_context.client_type == "confidential"
            && !client_secret.as_deref().is_some_and(|secret| {
                client_context
                    .client_secret_hash
                    .as_deref()
                    .is_some_and(|hash| verify(secret, hash).unwrap_or(false))
            }))
        || (client_context.client_type == "public" && client_secret.is_some())
    {
        return Err(AuthError::Unauthorized.into());
    }
    let authorization = crate::db::get_active_authorization_code(db, &request.code)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or_else(|| {
            OidcProtocolError::invalid_grant("authorization code is invalid or expired")
        })?;
    if authorization.client_id != client_id
        || authorization.organization_id != client_context.organization_id
        || authorization.redirect_uri != request.redirect_uri
        || !verify_pkce_s256(&request.code_verifier, &authorization.code_challenge)
    {
        return Err(OidcProtocolError::invalid_grant(
            "authorization code binding or PKCE verification failed",
        ));
    }
    let authorization = crate::db::consume_authorization_code_for_client(
        db,
        &request.code,
        &client_id,
        client_context.organization_id.as_deref(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    .ok_or_else(|| OidcProtocolError::invalid_grant("authorization code is no longer active"))?;
    let user = crate::db::user::get_user_by_id(db, &authorization.user_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .filter(|user| user.active)
        .ok_or(AuthError::InvalidToken)?;
    let now = Utc::now().timestamp();
    let expires_at = now + state.config.token_expiry_seconds;
    let scope = authorization.scopes.join(" ");
    let access_token = state.jwt_keys.sign_token(&OidcAccessTokenClaims {
        iss: state.config.oidc_issuer(),
        sub: user.id.clone(),
        aud: client_id.clone(),
        exp: expires_at,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        scope: scope.clone(),
        token_type: "Bearer".to_string(),
        organization_id: authorization.organization_id.clone(),
    })?;
    let id_token = state.jwt_keys.sign_token(&OidcIdTokenClaims {
        iss: state.config.oidc_issuer(),
        sub: user.id,
        aud: client_id,
        exp: expires_at,
        iat: now,
        nonce: authorization.nonce.ok_or(AuthError::InvalidToken)?,
        organization_id: authorization.organization_id,
        name: authorization
            .scopes
            .iter()
            .any(|scope| scope == "profile")
            .then_some(user.username),
        email: authorization
            .scopes
            .iter()
            .any(|scope| scope == "email")
            .then_some(user.email),
        email_verified: authorization
            .scopes
            .iter()
            .any(|scope| scope == "email")
            .then_some(user.email_verified),
    })?;
    Ok(Json(OidcTokenResponse {
        access_token,
        id_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.token_expiry_seconds,
        scope,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_request(client_id: Option<&str>, client_secret: Option<&str>) -> OidcTokenRequest {
        OidcTokenRequest {
            grant_type: "authorization_code".to_string(),
            code: "code".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            client_id: client_id.map(str::to_string),
            client_secret: client_secret.map(str::to_string),
            code_verifier: "a".repeat(43),
        }
    }

    fn authorization_request(redirect_uri: &str) -> OidcAuthorizeRequest {
        OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "client".to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: "openid profile".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        }
    }

    #[test]
    fn id_token_email_verification_claim_preserves_boolean_state() {
        let claims = OidcIdTokenClaims {
            iss: "https://identity.example".to_string(),
            sub: "user-1".to_string(),
            aud: "client-1".to_string(),
            exp: 2,
            iat: 1,
            nonce: "nonce".to_string(),
            organization_id: None,
            name: None,
            email: Some("alice@example.com".to_string()),
            email_verified: Some(false),
        };
        let value = serde_json::to_value(claims).unwrap();

        assert_eq!(value["email_verified"], false);
    }

    #[test]
    fn browser_session_cookie_keeps_secure_attribute_by_default() {
        assert!(oidc_session_cookie("session", 60, true).contains("; Secure;"));
        assert!(!oidc_session_cookie("session", 60, false).contains("; Secure;"));
    }

    #[test]
    fn token_client_credentials_accepts_standard_basic_authentication() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Y2xpZW50OnNlY3JldA=="),
        );

        let credentials = token_client_credentials(&headers, &token_request(None, None)).unwrap();

        assert_eq!(credentials.0, "client");
        assert_eq!(credentials.1.as_deref(), Some("secret"));
    }

    #[test]
    fn token_client_credentials_rejects_mixed_client_authentication_methods() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Y2xpZW50OnNlY3JldA=="),
        );

        assert!(token_client_credentials(&headers, &token_request(Some("client"), None)).is_err());
    }

    #[test]
    fn token_client_credentials_decodes_standard_basic_form_encoding() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Y2xpZW50JTJEaWQ6c2VjcmV0JTNBd2l0aCUyQnN5bWJvbHM="),
        );

        let credentials = token_client_credentials(&headers, &token_request(None, None)).unwrap();

        assert_eq!(credentials.0, "client-id");
        assert_eq!(credentials.1.as_deref(), Some("secret:with+symbols"));
    }

    #[test]
    fn token_client_credentials_accepts_case_insensitive_basic_scheme() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("basic Y2xpZW50OnNlY3JldA=="),
        );

        let credentials = token_client_credentials(&headers, &token_request(None, None)).unwrap();

        assert_eq!(credentials.0, "client");
        assert_eq!(credentials.1.as_deref(), Some("secret"));
    }

    #[test]
    fn authorization_redirect_includes_the_issuer_response_parameter() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "client".to_string(),
            redirect_uri: "https://client.example/callback?from=keylo".to_string(),
            scope: "openid".to_string(),
            state: Some("request state".to_string()),
            nonce: Some("nonce".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };

        let response =
            redirect_with_code(&request, "code value", "https://identity.example").into_response();
        let location = response.headers()[header::LOCATION].to_str().unwrap();

        assert!(location.contains("code=code%20value"));
        assert!(location.contains("state=request%20state"));
        assert!(location.contains("iss=https%3A%2F%2Fidentity.example"));
    }

    #[test]
    fn authorization_denial_redirect_preserves_state_and_issuer() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "client".to_string(),
            redirect_uri: "https://client.example/callback?from=keylo".to_string(),
            scope: "openid".to_string(),
            state: Some("request state".to_string()),
            nonce: Some("nonce".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };

        let response =
            redirect_with_access_denied(&request, "https://identity.example").into_response();
        let location = response.headers()[header::LOCATION].to_str().unwrap();

        assert!(location.contains("error=access_denied"));
        assert!(location.contains("state=request%20state"));
        assert!(location.contains("iss=https%3A%2F%2Fidentity.example"));
    }

    #[tokio::test]
    async fn login_page_preserves_authorization_parameters_and_escapes_client_metadata() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "portal-web".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };

        let response = login_page(&request, "Portal <Admin>");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap(),
            "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = std::str::from_utf8(&body).unwrap();
        assert!(page.contains("name=\"client_id\" value=\"portal-web\""));
        assert!(page.contains("name=\"state\" value=\"state-value\""));
        assert!(page.contains("name=\"nonce\" value=\"nonce-value\""));
        assert!(page.contains(&format!(
            "name=\"code_challenge\" value=\"{}\"",
            request.code_challenge
        )));
        assert!(page.contains("name=\"code_challenge_method\" value=\"S256\""));
        assert!(page.contains("Sign in to authorize Portal &lt;Admin&gt;"));
        assert!(!page.contains("Portal <Admin>"));
        assert!(page.contains("<title>Sign in - Keylo</title>"));
        assert!(page.contains("content=\"width=device-width, initial-scale=1\""));
    }

    #[test]
    fn consent_page_policy_allows_only_the_normalized_callback_origin() {
        let request = authorization_request("HTTPS://CLIENT.EXAMPLE:8443/callback?tenant=1");

        let response = consent_page(&request, "Portal").unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; base-uri 'none'; form-action 'self' https://client.example:8443; frame-ancestors 'none'"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn consent_page_rejects_wildcard_or_unusable_callback_origins() {
        let request = authorization_request("https://*.client.example/callback");

        assert!(consent_form_action_origin(&request).is_err());
        assert!(consent_page(&request, "Portal").is_err());
        assert!(!is_csp_domain_host_source("client.example;form-action"));
        assert!(!is_csp_domain_host_source("client.example,other.example"));
        assert!(!is_csp_domain_host_source("client_example"));
        assert!(
            consent_form_action_origin(&authorization_request("http://127.0.0.1:0/callback"))
                .is_err()
        );
    }

    #[test]
    fn consent_page_policy_preserves_canonical_ipv6_loopback_origin() {
        let request = authorization_request("http://[::1]:32123/callback");

        assert_eq!(
            consent_form_action_origin(&request).unwrap(),
            "http://[::1]:32123"
        );
    }

    #[tokio::test]
    async fn login_retry_page_retains_only_escaped_username_and_validated_authorization_data() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "portal-web".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid profile".to_string(),
            state: Some("state-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };
        let response = login_retry_page(&request, "Portal", "alice\"<admin>");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = std::str::from_utf8(&body).unwrap();
        assert!(page.contains(
            "name=\"username\" autocomplete=\"username\" required value=\"alice&quot;&lt;admin&gt;\" aria-describedby=\"login-error\""
        ));
        assert!(page.contains("<p id=\"login-error\" role=\"alert\">Incorrect username or password. Please try again.</p>"));
        assert!(page.contains("name=\"state\" value=\"state-value\""));
        assert!(page.contains("name=\"nonce\" value=\"nonce-value\""));
        assert!(page.contains(&format!(
            "name=\"code_challenge\" value=\"{}\"",
            request.code_challenge
        )));
        assert!(page.contains(
            "name=\"password\" type=\"password\" autocomplete=\"current-password\" required>"
        ));
        assert!(!page.contains("value=\"alice\""));
        assert!(!page.contains("<admin>"));
    }

    #[tokio::test]
    async fn login_retry_page_does_not_echo_unbounded_usernames() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "portal-web".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "openid".to_string(),
            state: None,
            nonce: None,
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };
        let response = login_retry_page(&request, "Portal", &"x".repeat(256));
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = std::str::from_utf8(&body).unwrap();

        assert!(page.contains(
            "name=\"username\" autocomplete=\"username\" required aria-describedby=\"login-error\""
        ));
        assert!(!page.contains(&"x".repeat(256)));
    }

    #[tokio::test]
    async fn login_recovery_link_is_isolated_from_the_authorization_form() {
        let request = OidcAuthorizeRequest {
            response_type: "code".to_string(),
            client_id: "portal-web".to_string(),
            redirect_uri: "https://client.example/callback?from=login".to_string(),
            scope: "openid profile".to_string(),
            state: Some("private-state".to_string()),
            nonce: Some("private-nonce".to_string()),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".to_string(),
        };
        let response = login_page(&request, "Portal");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = std::str::from_utf8(&body).unwrap();
        let (form, after_form) = page.split_once("</form>").unwrap();
        let recovery_link = "<a href=\"/account/password-reset\" target=\"_blank\" rel=\"noopener noreferrer\">Forgot your password?</a>";

        assert!(!form.contains("<a "));
        assert!(after_form.contains(recovery_link));
        assert!(!after_form.contains("private-state"));
        assert!(!after_form.contains("private-nonce"));
        assert!(!after_form.contains("redirect_uri"));
        assert!(!after_form.contains("code_challenge"));
    }
}
