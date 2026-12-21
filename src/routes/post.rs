use axum::{
    routing::{get, post, put},
    Router,
};

use crate::{
    handlers::post::{
        create_organization_post_handler, create_platform_post_handler,
        deactivate_organization_post_handler, deactivate_platform_post_handler,
        list_organization_posts_handler, list_platform_posts_handler,
        update_organization_post_handler, update_platform_post_handler,
    },
    state::AppState,
};

/// Mounts platform-admin post lifecycle endpoints.
pub fn post_admin_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/admin/organizations/{organization_id}/posts",
        get(list_platform_posts_handler),
    )
}

/// Mounts post lifecycle writes for named human platform administrators.
pub fn human_admin_post_mutation_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/organizations/{organization_id}/posts",
            post(create_platform_post_handler),
        )
        .route(
            "/v1/admin/organizations/{organization_id}/posts/{post_id}",
            put(update_platform_post_handler),
        )
        .route(
            "/v1/admin/organizations/{organization_id}/posts/{post_id}/deactivate",
            post(deactivate_platform_post_handler),
        )
}

/// Mounts organization owner/admin post lifecycle endpoints.
pub fn post_member_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/posts",
            get(list_organization_posts_handler).post(create_organization_post_handler),
        )
        .route(
            "/v1/organizations/{organization_id}/posts/{post_id}",
            put(update_organization_post_handler),
        )
        .route(
            "/v1/organizations/{organization_id}/posts/{post_id}/deactivate",
            post(deactivate_organization_post_handler),
        )
}
