use axum::{
    routing::{get, post},
    Router,
};

use crate::{
    handlers::dictionary::{
        create_dictionary_data_handler, create_dictionary_type_handler,
        deactivate_dictionary_data_handler, deactivate_dictionary_type_handler,
        delete_dictionary_data_handler, delete_dictionary_type_handler,
        get_dictionary_data_handler, get_dictionary_type_handler, list_dictionary_data_handler,
        list_dictionary_types_handler, refresh_dictionary_cache_handler,
        update_dictionary_data_handler, update_dictionary_type_handler,
    },
    state::AppState,
};

/// Mounts platform-admin lifecycle endpoints for global dictionary metadata and values.
pub fn dictionary_admin_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/dictionaries/types",
            get(list_dictionary_types_handler).post(create_dictionary_type_handler),
        )
        .route(
            "/v1/admin/dictionaries/types/{type_id}",
            get(get_dictionary_type_handler)
                .put(update_dictionary_type_handler)
                .delete(delete_dictionary_type_handler),
        )
        .route(
            "/v1/admin/dictionaries/types/{type_id}/deactivate",
            post(deactivate_dictionary_type_handler),
        )
        .route(
            "/v1/admin/dictionaries/data",
            get(list_dictionary_data_handler).post(create_dictionary_data_handler),
        )
        .route(
            "/v1/admin/dictionaries/data/{data_id}",
            get(get_dictionary_data_handler)
                .put(update_dictionary_data_handler)
                .delete(delete_dictionary_data_handler),
        )
        .route(
            "/v1/admin/dictionaries/data/{data_id}/deactivate",
            post(deactivate_dictionary_data_handler),
        )
        .route(
            "/v1/admin/dictionaries/cache/refresh",
            post(refresh_dictionary_cache_handler),
        )
}
