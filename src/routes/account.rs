use crate::handlers::account::{
    account_center_page, admin_console_page, email_verification_page, password_reset_page,
};
use crate::handlers::setup::platform_mode;
use crate::state::AppState;
use axum::routing::get;
use axum::Router;

/// Mount the anonymous password recovery page while leaving token handling in
/// the existing API endpoints.
pub fn account_routes() -> Router<AppState> {
    Router::new()
        .route("/account/password-reset", get(password_reset_page))
        .route("/account/email-verification", get(email_verification_page))
        .route("/setup/admin", get(admin_console_page))
        .route("/setup/admin/", get(admin_console_page))
        .route("/setup/account", get(account_center_page))
        .route("/setup/account/", get(account_center_page))
        .route("/v1/platform/mode", get(platform_mode))
}
