//! Browser endpoints for organization members and role assignments.

use super::{
    browser,
    directory_query::{DirectoryQuery, MEMBER_STATUSES, ROLE_STATUSES},
    organization_store::{self, AccessError, OrganizationAccess},
    routes::{self, RequestId},
    session_routes,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

pub(super) fn not_found(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::NOT_FOUND,
        "not_found",
        "资源不存在或不可见。",
    )
}

pub(super) fn database_failure(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console organization read unavailable");
    routes::unavailable(id)
}

/// Check browser origin, live session, selected organization and current permission.
pub(super) async fn access<'a>(
    state: &'a AppState,
    id: &RequestId,
    headers: &HeaderMap,
    organization: Option<&str>,
    permission: Option<&str>,
) -> Result<OrganizationAccess<'a>, Box<Response>> {
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Err(Box::new(routes::forbidden(id)));
    }
    if let Some(response) = routes::rate_failure(
        state,
        id,
        permission.unwrap_or("console.operation.read"),
        true,
    )
    .await
    {
        return Err(Box::new(response));
    }
    let Some(browser) = session_routes::browser_state(state, headers) else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let Some(token) = browser.session_token() else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    if !session_routes::organization_management(state) {
        return Err(Box::new(not_found(id)));
    }
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(routes::unavailable(id)));
    };
    match organization_store::authorize(pool, token, organization, permission).await {
        Ok(Ok(access)) => Ok(access),
        Ok(Err(AccessError::Unauthenticated)) => Err(Box::new(session_routes::unauthenticated(id))),
        Ok(Err(AccessError::NotFound)) => Err(Box::new(not_found(id))),
        Ok(Err(AccessError::Forbidden)) => Err(Box::new(routes::forbidden(id))),
        Err(_) => Err(Box::new(database_failure(id))),
    }
}

pub(super) async fn members(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.members.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match DirectoryQuery::parse(query.as_deref(), MEMBER_STATUSES) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match super::organization_store::member_list(&mut access.tx, &access.organization, None, &query)
        .await
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => database_failure(&id),
    }
}

/// Read a single visible organization member, using the list permission and safe projection.
pub(super) async fn member(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, member))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.members.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match access.member(&member).await {
        Ok(Some(member)) => Json(member).into_response(),
        Ok(None) => not_found(&id),
        Err(_) => database_failure(&id),
    }
}

pub(super) async fn roles(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.roles.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match DirectoryQuery::parse(query.as_deref(), ROLE_STATUSES) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match access.roles(&query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => database_failure(&id),
    }
}

pub(super) async fn member_roles(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, member))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.members.roles.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match access.member_roles(&member).await {
        Ok(Some(view)) => {
            let mut response = Json(view.body).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&view.etag).expect("SHA-256 is a valid ETag"),
            );
            response
        }
        Ok(None) => not_found(&id),
        Err(_) => database_failure(&id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn malformed_path_returns_a_product_error() {
        let state = AppState::new(crate::startup::tests::test_config(), None).unwrap();
        let response = routes::routes()
            .with_state(state)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/organizations/%FF/members")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "validation_failed");
        assert!(!json.to_string().contains("%FF"));
    }
}
