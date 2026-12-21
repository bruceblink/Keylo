use crate::handlers::user::{jit_register_user, register_user};
use crate::handlers::{
    admin_token, auth_blacklist_token, auth_cleanup_audit_logs, auth_create_client,
    auth_export_audit_logs, auth_get_audit_logs, auth_get_blacklisted_tokens, auth_introspect,
    auth_jwks, auth_list_clients, auth_logout, auth_logout_refresh_token, auth_me, auth_refresh,
    auth_retire_jwt_key, auth_rollback_jwt_key, auth_rotate_client_secret, auth_rotate_jwt_key,
    auth_select_organization_context, auth_token, auth_update_client, confirm_email_verification,
    confirm_password_reset, keylo_configuration, request_password_reset,
};
use crate::state::AppState;
use axum::routing::{get, post, put};
use axum::Router;

pub fn protected_router() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/logout", post(auth_logout))
        .route("/v1/auth/me", get(auth_me))
        .route(
            "/v1/auth/organization-context",
            post(auth_select_organization_context),
        )
}

pub fn admin_router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/blacklisted-tokens",
            get(auth_get_blacklisted_tokens),
        )
        .route("/v1/admin/audit-logs", get(auth_get_audit_logs))
        .route("/v1/admin/audit-logs/export", get(auth_export_audit_logs))
        .route("/v1/admin/clients", get(auth_list_clients))
}

/// Mounts administrative writes that require a named human platform administrator.
pub fn human_admin_auth_mutation_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/blacklist", post(auth_blacklist_token))
        .route(
            "/v1/admin/audit-logs/cleanup",
            post(auth_cleanup_audit_logs),
        )
        .route("/v1/admin/clients", post(auth_create_client))
        .route("/v1/admin/clients/{client_id}", put(auth_update_client))
}

/// High-risk client-secret rotation is limited to a named human administrator.
/// Machine administrators keep the rest of the management API for automation.
pub fn human_admin_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/admin/clients/{client_id}/rotate-secret",
        post(auth_rotate_client_secret),
    )
}

/// Mounts JWT signing-key rotation for named human platform administrators.
/// Retire and rollback use the same named human administrator boundary.
pub fn human_admin_jwt_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/admin/security/jwt-keys/rotate",
        post(auth_rotate_jwt_key),
    )
}

/// Mounts JWT signing-key retirement and rollback for named human platform administrators.
pub fn human_admin_jwt_lifecycle_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/security/jwt-keys/retire",
            post(auth_retire_jwt_key),
        )
        .route(
            "/v1/admin/security/jwt-keys/rollback",
            post(auth_rollback_jwt_key),
        )
}

pub fn service_integration_routes() -> Router<AppState> {
    Router::new().route("/v1/auth/introspect", post(auth_introspect))
}

pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/keylo-configuration", get(keylo_configuration))
        .route("/.well-known/jwks.json", get(auth_jwks))
        .route("/v1/auth/register", post(register_user))
        .route(
            "/v1/auth/email-verification/confirm",
            post(confirm_email_verification),
        )
        .route(
            "/v1/auth/password-reset/request",
            post(request_password_reset),
        )
        .route(
            "/v1/auth/password-reset/confirm",
            post(confirm_password_reset),
        )
        .route("/v1/auth/migrations/jit-register", post(jit_register_user))
        .route("/v1/auth/token", post(auth_token))
        .route("/v1/admin/token", post(admin_token))
        .route("/v1/auth/refresh", post(auth_refresh))
        .route(
            "/v1/auth/logout-refresh-token",
            post(auth_logout_refresh_token),
        )
}
