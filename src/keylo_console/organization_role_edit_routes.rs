//! Browser endpoints for reviewing and replacing an owned organization role.

use super::{
    business_request,
    organization_role_create_input::CreateRole,
    organization_role_edit::{self, EditInput},
    organization_role_edit_context::{self as edit_context, EditAccess},
    organization_routes, organization_write,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};

fn valid_path(organization: &str, role: &str) -> bool {
    [organization, role]
        .iter()
        .all(|value| !value.is_empty() && !value.chars().any(char::is_control))
}

pub(super) async fn context(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, role))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_path(&organization, &role) {
        return routes::invalid(&id, Some("path"));
    }
    let mut access = match organization_routes::access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some(edit_context::PERMISSION),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match edit_context::load(&mut access.tx, &organization, &role, &access.policy).await {
        Ok(EditAccess::Ready(snapshot)) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&snapshot.etag).expect("generated ETag"),
            )],
            Json(snapshot.body),
        )
            .into_response(),
        Ok(EditAccess::Missing) => organization_routes::not_found(&id),
        Ok(EditAccess::Forbidden) => routes::forbidden(&id),
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<CreateRole>, JsonRejection>,
) -> Response {
    let token =
        match organization_write::browser_token(&state, &id, &headers, edit_context::PERMISSION)
            .await
        {
            Ok(token) => token,
            Err(response) => return *response,
        };
    let Ok(Path((organization, role_id))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_path(&organization, &role_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(role) = payload.normalize() else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = EditInput {
        organization: &organization,
        role_id: &role_id,
        role: &role,
        version: write_headers.version.as_deref().expect("required version"),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    match organization_role_edit::replace(pool, &token, &input).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &input.binding())
                .await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console organization role replacement unavailable");
            routes::unavailable(&id)
        }
    }
}
