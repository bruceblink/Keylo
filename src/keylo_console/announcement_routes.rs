//! Browser management and published announcement endpoints.

use super::{
    announcement_input::{AnnouncementStatusUpdate, AnnouncementWrite},
    announcement_store,
    announcement_write::{self, AnnouncementChange, AnnouncementMutation},
    business_request,
    business_write::{self, BusinessScope},
    organization_pagination::Page,
    routes::{self, RequestId},
    sessions,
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

fn read_permission(scope: BusinessScope<'_>) -> &'static str {
    match scope {
        BusinessScope::Platform => "platform.announcements.read",
        BusinessScope::Organization(_) => "organization.announcements.read",
    }
}

fn no_query(query: &Option<String>) -> bool {
    query.as_deref().is_none_or(str::is_empty)
}

async fn list(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    query: Option<String>,
) -> Response {
    let mut access =
        match business_write::read_access(state, id, headers, scope, Some(read_permission(scope)))
            .await
        {
            Ok(a) => a,
            Err(r) => return *r,
        };
    let page = match Page::parse(query.as_deref()) {
        Ok(p) => p,
        Err(e) => return routes::invalid(id, Some(e)),
    };
    match announcement_store::management_list(&mut access.tx, scope, page).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => routes::unavailable(id),
    }
}

async fn get(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    target: &str,
    query: Option<String>,
) -> Response {
    let mut access =
        match business_write::read_access(state, id, headers, scope, Some(read_permission(scope)))
            .await
        {
            Ok(a) => a,
            Err(r) => return *r,
        };
    if !no_query(&query) {
        return routes::invalid(id, Some("query"));
    }
    match announcement_store::load(&mut access.tx, scope, target, false).await {
        Ok(Some(row)) => {
            let mut response = Json(row.view(scope)).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&row.etag(scope)).expect("SHA-256 ETag"),
            );
            response
        }
        Ok(None) => super::organization_routes::not_found(id),
        Err(_) => routes::unavailable(id),
    }
}

enum Payload {
    Create(AnnouncementWrite),
    Replace(AnnouncementWrite),
    Status(AnnouncementStatusUpdate),
}

async fn write(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    target: Option<&str>,
    query: Option<String>,
    payload: Result<Payload, JsonRejection>,
) -> Response {
    let permission = match (scope, &payload) {
        (BusinessScope::Platform, Ok(Payload::Status(_))) => "platform.announcements.publish",
        (BusinessScope::Organization(_), Ok(Payload::Status(_))) => {
            "organization.announcements.publish"
        }
        (BusinessScope::Platform, _) => "platform.announcements.write",
        (BusinessScope::Organization(_), _) => "organization.announcements.write",
    };
    let token = match business_write::browser_token(state, id, headers, permission).await {
        Ok(t) => t,
        Err(r) => return *r,
    };
    if !no_query(&query) {
        return routes::invalid(id, Some("query"));
    }
    let h = match business_request::write_headers(headers, id, target.is_some()) {
        Ok(h) => h,
        Err(r) => return *r,
    };
    if target.is_none() && h.version.is_some() {
        return routes::invalid(id, Some("If-Match"));
    }
    let Ok(payload) = payload else {
        return routes::invalid(id, None);
    };
    let version = h.version.as_deref().unwrap_or_default();
    let mutation = match &payload {
        Payload::Create(data) if data.valid() => AnnouncementMutation::Create(data),
        Payload::Replace(data) if data.valid() => {
            AnnouncementMutation::Replace(target.expect("replace target"), version, data)
        }
        Payload::Status(data) => {
            AnnouncementMutation::Status(target.expect("status target"), version, data.status)
        }
        _ => return routes::invalid(id, Some("announcement")),
    };
    let input = AnnouncementChange {
        scope,
        mutation,
        operation: &h.operation,
        request_id: &id.0,
        proof: h.proof.as_deref(),
    };
    let binding = input.binding();
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    match announcement_write::change(pool, &token, &input, &binding).await {
        Ok(d) => business_request::decision_response(d, state, id, &token, &binding).await,
        Err(_) => routes::unavailable(id),
    }
}

async fn published(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    query: Option<String>,
) -> Response {
    let mut access = match business_write::read_access(state, id, headers, scope, None).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let page = match Page::parse(query.as_deref()) {
        Ok(p) => p,
        Err(e) => return routes::invalid(id, Some(e)),
    };
    let platform_manager =
        match sessions::platform_permissions(&mut access.tx, &access.session.user_id).await {
            Ok(p) => p.iter().any(|p| p == "platform.announcements.publish"),
            Err(_) => return routes::unavailable(id),
        };
    let organization_manager = if let BusinessScope::Organization(org) = scope {
        match sessions::organization_permissions(&mut access.tx, &access.session.principal_id, org)
            .await
        {
            Ok(p) => p.iter().any(|p| p == "organization.announcements.publish"),
            Err(_) => return routes::unavailable(id),
        }
    } else {
        false
    };
    match announcement_store::published_list(
        &mut access.tx,
        scope.organization_id(),
        platform_manager,
        organization_manager,
        page,
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => routes::unavailable(id),
    }
}

pub(super) async fn platform_list(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    list(&s, &id, &h, BusinessScope::Platform, q).await
}
pub(super) async fn platform_get(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Ok(Path(target)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    get(&s, &id, &h, BusinessScope::Platform, &target, q).await
}
pub(super) async fn platform_create(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    p: Result<Json<AnnouncementWrite>, JsonRejection>,
) -> Response {
    write(
        &s,
        &id,
        &h,
        BusinessScope::Platform,
        None,
        q,
        p.map(|Json(p)| Payload::Create(p)),
    )
    .await
}
pub(super) async fn platform_replace(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    body: Result<Json<AnnouncementWrite>, JsonRejection>,
) -> Response {
    let Ok(Path(target)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        &s,
        &id,
        &h,
        BusinessScope::Platform,
        Some(&target),
        q,
        body.map(|Json(p)| Payload::Replace(p)),
    )
    .await
}
pub(super) async fn platform_status(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    body: Result<Json<AnnouncementStatusUpdate>, JsonRejection>,
) -> Response {
    let Ok(Path(target)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        &s,
        &id,
        &h,
        BusinessScope::Platform,
        Some(&target),
        q,
        body.map(|Json(p)| Payload::Status(p)),
    )
    .await
}
pub(super) async fn organization_list(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Ok(Path(org)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    list(&s, &id, &h, BusinessScope::Organization(&org), q).await
}
pub(super) async fn organization_get(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<(String, String)>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Ok(Path((org, target))) = p else {
        return routes::invalid(&id, Some("path"));
    };
    get(&s, &id, &h, BusinessScope::Organization(&org), &target, q).await
}
pub(super) async fn organization_create(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    body: Result<Json<AnnouncementWrite>, JsonRejection>,
) -> Response {
    let Ok(Path(org)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        &s,
        &id,
        &h,
        BusinessScope::Organization(&org),
        None,
        q,
        body.map(|Json(p)| Payload::Create(p)),
    )
    .await
}
pub(super) async fn organization_replace(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<(String, String)>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    body: Result<Json<AnnouncementWrite>, JsonRejection>,
) -> Response {
    let Ok(Path((org, target))) = p else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        &s,
        &id,
        &h,
        BusinessScope::Organization(&org),
        Some(&target),
        q,
        body.map(|Json(p)| Payload::Replace(p)),
    )
    .await
}
pub(super) async fn organization_status(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<(String, String)>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
    body: Result<Json<AnnouncementStatusUpdate>, JsonRejection>,
) -> Response {
    let Ok(Path((org, target))) = p else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        &s,
        &id,
        &h,
        BusinessScope::Organization(&org),
        Some(&target),
        q,
        body.map(|Json(p)| Payload::Status(p)),
    )
    .await
}
pub(super) async fn platform_published(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    published(&s, &id, &h, BusinessScope::Platform, q).await
}
pub(super) async fn organization_published(
    State(s): State<AppState>,
    Extension(id): Extension<RequestId>,
    p: Result<Path<String>, PathRejection>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Ok(Path(org)) = p else {
        return routes::invalid(&id, Some("path"));
    };
    published(&s, &id, &h, BusinessScope::Organization(&org), q).await
}
