use axum::{
    routing::{delete, get, post},
    Router,
};

use crate::{
    handlers::file::{
        create_platform_file_handler, delete_platform_file_handler, download_platform_file_handler,
        get_platform_file_handler, list_platform_files_handler,
    },
    state::AppState,
};

/// Mount platform-admin file import/export endpoints.
///
/// The JSON upload accepts bounded base64 content.  The download sub-resource
/// returns the stored bytes and both operations are protected by the platform
/// admin middleware at the application mount.
pub fn file_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/files", get(list_platform_files_handler))
        .route("/v1/admin/files/{file_id}", get(get_platform_file_handler))
        .route(
            "/v1/admin/files/{file_id}/content",
            get(download_platform_file_handler),
        )
}

/// Mounts platform file imports and deletions for named human administrators.
pub fn human_admin_file_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/files", post(create_platform_file_handler))
        .route(
            "/v1/admin/files/{file_id}",
            delete(delete_platform_file_handler),
        )
}
