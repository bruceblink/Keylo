//! Manage the organization workflow for publishing announcements.

use super::{
    approval_store::{self as store, ApprovalKind},
    approval_workflow_write::{self, Mutation, WorkflowChange},
    business_request,
    business_write::{self, BusinessScope},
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
use serde::Deserialize;
use serde_json::Value;

const MANAGE: &str = "organization.approvals.manage";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftInput {
    reviewer_member_id: String,
}

fn response(view: store::WorkflowView, org: &str, kind: ApprovalKind) -> Response {
    let etag = store::workflow_etag(org, kind, view.revision);
    let mut response = Json(view).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
    );
    response
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Extension(kind): Extension<ApprovalKind>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some(MANAGE),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    match store::workflow(&mut access.tx, &org, kind).await {
        Ok(view) => response(view, &org, kind),
        Err(_) => routes::unavailable(&id),
    }
}

#[derive(Clone, Copy)]
enum Action {
    Draft,
    Publish,
    Deactivate,
}

async fn change(
    state: AppState,
    id: RequestId,
    path: Result<Path<String>, PathRejection>,
    query: Option<String>,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
    (kind, action): (ApprovalKind, Action),
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let token = match business_write::browser_token(&state, &id, &headers, MANAGE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write = match business_request::write_headers(&headers, &id, true) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    let Ok(Json(value)) = input else {
        return routes::invalid(&id, Some("workflow"));
    };
    let Some(object) = value.as_object() else {
        return routes::invalid(&id, Some("workflow"));
    };
    let reviewer;
    let mutation = match action {
        Action::Draft => {
            let Ok(draft) = serde_json::from_value::<DraftInput>(value) else {
                return routes::invalid(&id, Some("reviewer_member_id"));
            };
            if draft.reviewer_member_id.is_empty()
                || draft.reviewer_member_id.len() > 128
                || draft
                    .reviewer_member_id
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return routes::invalid(&id, Some("reviewer_member_id"));
            }
            reviewer = draft.reviewer_member_id;
            Mutation::Draft(&reviewer)
        }
        Action::Publish if object.is_empty() => Mutation::Publish,
        Action::Deactivate if object.is_empty() => Mutation::Deactivate,
        _ => return routes::invalid(&id, Some("workflow")),
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = WorkflowChange {
        organization: &org,
        kind,
        mutation,
        version: write.version.as_deref().expect("required version"),
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    match approval_workflow_write::change(pool, &token, &input).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &input.binding())
                .await
        }
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn draft(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Extension(kind): Extension<ApprovalKind>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    change(
        state,
        id,
        path,
        query,
        headers,
        input,
        (kind, Action::Draft),
    )
    .await
}

pub(super) async fn publish(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Extension(kind): Extension<ApprovalKind>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    change(
        state,
        id,
        path,
        query,
        headers,
        input,
        (kind, Action::Publish),
    )
    .await
}

pub(super) async fn deactivate(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Extension(kind): Extension<ApprovalKind>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    change(
        state,
        id,
        path,
        query,
        headers,
        input,
        (kind, Action::Deactivate),
    )
    .await
}
