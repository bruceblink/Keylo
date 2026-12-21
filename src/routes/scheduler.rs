use axum::{
    routing::{get, post},
    Router,
};

use crate::{
    handlers::scheduler::{
        cancel_scheduler_task_handler, enqueue_scheduler_task_handler, get_scheduler_task_handler,
        list_scheduler_catalog_handler,
    },
    state::AppState,
};

/// Mount the platform-admin task directory and durable task state API.
pub fn scheduler_admin_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/scheduler/catalog",
            get(list_scheduler_catalog_handler),
        )
        .route(
            "/v1/admin/scheduler/tasks/{task_id}",
            get(get_scheduler_task_handler),
        )
}

/// Mount scheduler mutations for named human platform administrators.
pub fn human_admin_scheduler_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/scheduler/tasks",
            post(enqueue_scheduler_task_handler),
        )
        .route(
            "/v1/admin/scheduler/tasks/{task_id}/cancel",
            post(cancel_scheduler_task_handler),
        )
}
