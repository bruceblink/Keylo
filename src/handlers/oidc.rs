mod browser;
mod clients;
pub use browser::{authorize, consent, login, logout};
pub use clients::{
    create_client, create_organization_client, get_client, get_organization_client, list_clients,
    list_organization_clients, rotate_client_secret, rotate_organization_client_secret,
    update_client, update_organization_client,
};

use axum::{
    extract::{Form, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bcrypt::verify;
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::{
    errors::AuthError,
    models::{
        verify_pkce_s256, OidcAccessTokenClaims, OidcIdTokenClaims, OidcTokenRequest,
        OidcTokenResponse,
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
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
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
}
