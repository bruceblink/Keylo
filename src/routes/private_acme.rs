use crate::{handlers::private_acme, private_acme::PrivateAcmeServiceConfig, state::AppState};
use axum::{routing::get, routing::post, Extension, Router};

/// Build the explicitly configured account-only ACME route set.
///
/// Runtime startup does not mount this router unless its opt-in and HTTPS
/// checks succeed. The directory intentionally omits `newOrder`.
pub fn private_acme_routes(config: PrivateAcmeServiceConfig) -> Router<AppState> {
    Router::new()
        .route("/acme/directory", get(private_acme::directory))
        .route(
            "/acme/new-nonce",
            get(private_acme::new_nonce_get).head(private_acme::new_nonce_head),
        )
        .route("/acme/new-account", post(private_acme::new_account))
        .route(
            "/acme/account/{account_id}",
            post(private_acme::update_account),
        )
        .layer(Extension(config))
}
