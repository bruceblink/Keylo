use axum::{
    routing::{get, post},
    Router,
};

use crate::{
    handlers::tabular::{export_users_csv_handler, import_users_csv_handler},
    state::AppState,
};

/// Mount bounded Excel-compatible CSV user import/export operations for named
/// human platform administrators.
pub fn human_admin_tabular_user_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/users/tabular/import",
            post(import_users_csv_handler),
        )
        .route(
            "/v1/admin/users/tabular/export",
            get(export_users_csv_handler),
        )
}
