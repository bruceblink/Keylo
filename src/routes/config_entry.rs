use axum::{
    routing::{get, post, put},
    Router,
};

use crate::{
    handlers::config_entry::{
        create_config_entry_handler, deactivate_config_entry_handler, delete_config_entry_handler,
        get_config_entry_handler, list_config_entries_handler, refresh_config_cache_handler,
        update_config_entry_handler,
    },
    state::AppState,
};

/// Mount platform-admin lifecycle endpoints for global configuration entries.
pub fn config_entry_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/config/entries", get(list_config_entries_handler))
        .route(
            "/v1/admin/config/entries/{key}",
            get(get_config_entry_handler),
        )
}

/// Mounts global configuration mutations for named human platform administrators.
pub fn human_admin_config_entry_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/config/entries",
            post(create_config_entry_handler),
        )
        .route(
            "/v1/admin/config/entries/{key}",
            put(update_config_entry_handler).delete(delete_config_entry_handler),
        )
        .route(
            "/v1/admin/config/entries/{key}/deactivate",
            post(deactivate_config_entry_handler),
        )
        .route(
            "/v1/admin/config/entries/cache/refresh",
            post(refresh_config_cache_handler),
        )
}
