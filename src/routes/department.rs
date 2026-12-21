use axum::{
    routing::{get, post, put},
    Router,
};

use crate::{
    handlers::department::{
        create_organization_department_handler, create_platform_department_handler,
        deactivate_organization_department_handler, deactivate_platform_department_handler,
        list_organization_departments_handler, list_platform_departments_handler,
        update_organization_department_handler, update_platform_department_handler,
    },
    state::AppState,
};

/// Mounts platform-admin department lifecycle endpoints.
pub fn department_admin_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/admin/organizations/{organization_id}/departments",
        get(list_platform_departments_handler),
    )
}

/// Mounts department lifecycle writes for named human platform administrators.
pub fn human_admin_department_mutation_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/organizations/{organization_id}/departments",
            post(create_platform_department_handler),
        )
        .route(
            "/v1/admin/organizations/{organization_id}/departments/{department_id}",
            put(update_platform_department_handler),
        )
        .route(
            "/v1/admin/organizations/{organization_id}/departments/{department_id}/deactivate",
            post(deactivate_platform_department_handler),
        )
}

/// Mounts organization owner/admin department lifecycle endpoints.
pub fn department_member_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/departments",
            get(list_organization_departments_handler).post(create_organization_department_handler),
        )
        .route(
            "/v1/organizations/{organization_id}/departments/{department_id}",
            put(update_organization_department_handler),
        )
        .route(
            "/v1/organizations/{organization_id}/departments/{department_id}/deactivate",
            post(deactivate_organization_department_handler),
        )
}
