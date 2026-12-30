//! Browser access to the read-only organization application catalog.

use super::{
    application_query::{ApplicationQuery, READ},
    application_store,
    business_write::{self, BusinessScope},
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&organization),
        Some(READ),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match ApplicationQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match application_store::list(&mut access.tx, &organization, &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Organization application directory unavailable");
            routes::unavailable(&id)
        }
    }
}
