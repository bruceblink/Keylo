//! OAuth 2.0 client-credentials and metadata handlers for the isolated
//! machine mTLS listener. These endpoints never mount on the public router.

use crate::certificate_bound_token::CertificateThumbprint;
use crate::db::service as svc_db;
use crate::errors::AuthError;
use crate::handlers::service_token::{
    mint_service_token_with_binding, resolve_audience, resolve_scopes,
    service_scope_is_well_formed, ServiceTokenMintInput,
};
use crate::machine_mtls::MachineMtlsConnectionInfo;
use crate::models::service::ServiceTokenResponse;
use crate::state::AppState;
use axum::{
    extract::{Extension, Form, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

/// OAuth 2.0 client-credentials form accepted only on the machine listener.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineOAuthTokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub scope: Option<String>,
    pub audience: Option<String>,
}

/// POST /v1/machine/oauth/token
pub async fn machine_oauth_token(
    State(state): State<AppState>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
    Form(payload): Form<MachineOAuthTokenRequest>,
) -> Result<Json<ServiceTokenResponse>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    if payload.grant_type != "client_credentials" {
        return Err(AuthError::InvalidRequest(
            "grant_type must be client_credentials".to_owned(),
        ));
    }
    let service_id = payload.client_id.trim();
    if service_id.is_empty() {
        return Err(AuthError::MissingCredentials);
    }
    let database = state.db.as_deref().ok_or_else(|| {
        AuthError::DatabaseError("Database required for machine OAuth".to_owned())
    })?;
    let policy = svc_db::get_service_token_policy(database, service_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    if !policy.certificate_auth_required
        || !crate::db::machine_certificate_binding_matches_service(
            database,
            service_id,
            connection.leaf_certificate_sha256(),
            connection.candidate(),
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Unauthorized);
    }
    let scopes = resolve_scopes(&payload.scope, &policy.allowed_scopes)?;
    let audience = resolve_audience(&payload.audience, &policy.allowed_audiences)?;
    let principal = crate::db::ensure_service_principal(database, service_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    let service_scope = svc_db::get_service_client_scope(database, service_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    if !service_scope_is_well_formed(&service_scope)
        || !svc_db::service_token_context_is_active(
            database,
            service_id,
            Some(&principal.id),
            service_scope.organization_id.as_deref(),
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    {
        return Err(AuthError::Unauthorized);
    }
    let thumbprint = CertificateThumbprint::from_sha256_hex(connection.leaf_certificate_sha256())
        .map_err(|_| AuthError::Unauthorized)?;
    let expires_in = policy
        .token_ttl_seconds
        .unwrap_or(state.config.service_token_expiry_seconds);
    let token = mint_service_token_with_binding(
        &state,
        ServiceTokenMintInput {
            service_id,
            principal_id: Some(&principal.id),
            organization_id: service_scope.organization_id.as_deref(),
            scopes: &scopes,
            audience: &audience,
            expires_in,
            certificate_thumbprint: Some(thumbprint.as_str()),
        },
    )?;
    Ok(Json(ServiceTokenResponse::new(token, expires_in, &scopes)))
}

/// GET /.well-known/oauth-authorization-server
pub async fn machine_oauth_discovery(
    State(state): State<AppState>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
) -> Result<Json<Value>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    let database = state.db.as_deref().ok_or_else(|| {
        AuthError::DatabaseError("Database required for machine OAuth".to_owned())
    })?;
    let service_id = svc_db::find_certificate_bound_service_client(
        database,
        connection.leaf_certificate_sha256(),
        connection.candidate(),
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    .ok_or(AuthError::Unauthorized)?;
    let policy = svc_db::get_service_token_policy(database, &service_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Unauthorized)?;
    Ok(Json(json!({
        "issuer": state.config.jwt_issuer,
        "token_endpoint": "/v1/machine/oauth/token",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["tls_client_auth"],
        "scopes_supported": policy.allowed_scopes,
        "audiences_supported": policy.allowed_audiences
    })))
}
