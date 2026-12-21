use axum::{
    routing::{get, post, put},
    Router,
};

use crate::{
    handlers::notice::{
        archive_notice_handler, create_notice_handler, delete_notice_handler, get_notice_handler,
        get_user_notification_handler, list_notices_handler, list_user_notifications_handler,
        mark_user_notification_read_handler, publish_notice_handler, update_notice_handler,
    },
    state::AppState,
};

/// Mount platform-admin announcement lifecycle endpoints.
pub fn notice_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/notices", get(list_notices_handler))
        .route("/v1/admin/notices/{notice_id}", get(get_notice_handler))
}

/// Mount announcement mutations for named human platform administrators.
pub fn human_admin_notice_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/notices", post(create_notice_handler))
        .route(
            "/v1/admin/notices/{notice_id}",
            put(update_notice_handler).delete(delete_notice_handler),
        )
        .route(
            "/v1/admin/notices/{notice_id}/publish",
            post(publish_notice_handler),
        )
        .route(
            "/v1/admin/notices/{notice_id}/archive",
            post(archive_notice_handler),
        )
}

/// Mount the current user's own notification inbox.
pub fn notification_user_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/user/notifications",
            get(list_user_notifications_handler),
        )
        .route(
            "/v1/user/notifications/{notice_id}",
            get(get_user_notification_handler),
        )
        .route(
            "/v1/user/notifications/{notice_id}/read",
            post(mark_user_notification_read_handler),
        )
}
