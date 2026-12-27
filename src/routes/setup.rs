use crate::handlers::setup::{platform_mode, setup_initialize, setup_status};
use crate::state::AppState;
use axum::routing::{get, post};
use axum::Router;

pub fn setup_routes() -> Router<AppState> {
    Router::new()
        .route("/setup/status", get(setup_status))
        .route("/setup/initialize", post(setup_initialize))
}

pub fn platform_mode_routes() -> Router<AppState> {
    Router::new().route("/v1/platform/mode", get(platform_mode))
}
