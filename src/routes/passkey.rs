use axum::{
    routing::{delete, get, post},
    Router,
};

use crate::{
    handlers::passkey::{
        complete_passkey_authentication, complete_passkey_registration, list_passkeys,
        revoke_passkey, start_passkey_authentication, start_passkey_registration,
    },
    state::AppState,
};

/// Self-service WebAuthn Passkey registration and recent-authentication routes.
pub fn passkey_user_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/user/passkeys", get(list_passkeys))
        .route("/v1/user/passkeys/{passkey_id}", delete(revoke_passkey))
        .route(
            "/v1/user/passkeys/registration/options",
            post(start_passkey_registration),
        )
        .route(
            "/v1/user/passkeys/registration/complete",
            post(complete_passkey_registration),
        )
        .route(
            "/v1/user/passkeys/authentication/options",
            post(start_passkey_authentication),
        )
        .route(
            "/v1/user/passkeys/authentication/complete",
            post(complete_passkey_authentication),
        )
}
