use axum::{
    routing::{get, post},
    Router,
};

use crate::{handlers::private_ca_renewal_operations as operations, state::AppState};

/// Mounted inside the human platform administrator boundary.
pub fn private_ca_renewal_operations_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/private-ca/renewals/alerts",
            get(operations::list_alerts),
        )
        .route(
            "/v1/admin/private-ca/renewals/{task_id}/recover",
            post(operations::recover),
        )
}
