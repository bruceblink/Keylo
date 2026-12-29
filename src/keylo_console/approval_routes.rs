//! Organization announcement approval requests and assigned decisions.

use super::{
    approval_store::{self, ApprovalKind},
    approval_write::{self, Change, Mutation, Outcome, Vote},
    business_request,
    business_write::{self, BusinessScope},
    organization_pagination::Page,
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
use uuid::Uuid;

const READ: &str = "organization.announcements.read";
const PUBLISH: &str = "organization.announcements.publish";
const REVIEW: &str = "organization.approvals.review";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitInput {
    kind: ApprovalKind,
    announcement_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    decision: Vote,
    comment: Option<String>,
}

impl DecisionInput {
    fn comment(&self) -> Result<Option<&str>, ()> {
        let Some(comment) = self.comment.as_deref() else {
            return match self.decision {
                Vote::Approve => Ok(None),
                Vote::Reject => Err(()),
            };
        };
        if comment.chars().count() > 500 || comment.chars().any(char::is_control) {
            return Err(());
        }
        let comment = comment.trim();
        if comment.is_empty() {
            return match self.decision {
                Vote::Approve => Ok(None),
                Vote::Reject => Err(()),
            };
        }
        Ok(Some(comment))
    }
}

fn valid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

fn has_query(query: &Option<String>) -> bool {
    query.as_deref().is_some_and(|q| !q.is_empty())
}

fn list_query(query: Option<&str>) -> Result<(&str, Page), &'static str> {
    let mut view = None;
    let mut pagination = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "view" if view.is_none() => {
                view = Some(match value.as_ref() {
                    "requested" => "requested",
                    "assigned" => "assigned",
                    _ => return Err("view"),
                });
            }
            "page" | "page_size" => {
                pagination.append_pair(&key, &value);
            }
            _ => return Err("query"),
        }
    }
    Ok((
        view.unwrap_or("requested"),
        Page::parse(Some(&pagination.finish()))?,
    ))
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some(READ),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let (view, page) = match list_query(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    if view == "assigned" && !access.permissions.iter().any(|p| p == REVIEW) {
        return routes::forbidden(&id);
    }
    match approval_store::list(
        &mut access.tx,
        &org,
        &access.session.user_id,
        &access.session.principal_id,
        view,
        page,
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((org, approval))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some(READ),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !valid_id(&approval) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    let row = match approval_store::request(&mut access.tx, &org, &approval, false).await {
        Ok(Some(row)) => row,
        Ok(None) => return super::organization_routes::not_found(&id),
        Err(_) => return routes::unavailable(&id),
    };
    let requester = row.requester_id == access.session.user_id;
    let reviewer = row.reviewer_member_id == access.session.principal_id
        && access.permissions.iter().any(|p| p == REVIEW);
    if !requester && !reviewer {
        return super::organization_routes::not_found(&id);
    }
    let mut body = serde_json::to_value(row.view()).expect("approval view serializes");
    body["announcement"] = row.snapshot.clone();
    if let Some(comment) = &row.decision_comment {
        body["decision_comment"] = comment.clone().into();
    }
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&approval_store::etag(&org, &row)).expect("SHA-256 ETag"),
    );
    response
}

pub(super) async fn submit(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let Ok(Json(value)) = input else {
        return routes::invalid(&id, Some("approval"));
    };
    if !value.is_object() {
        return routes::invalid(&id, Some("approval"));
    }
    let Ok(input) = serde_json::from_value::<SubmitInput>(value) else {
        return routes::invalid(&id, Some("approval"));
    };
    if !valid_id(&input.announcement_id) {
        return routes::invalid(&id, Some("approval"));
    }
    write(
        &state,
        &id,
        &org,
        &input.announcement_id,
        Mutation::Submit(input.kind),
        query,
        &headers,
    )
    .await
}

pub(super) async fn decide(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    let Ok(Path((org, approval))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let Ok(Json(value)) = input else {
        return routes::invalid(&id, Some("decision"));
    };
    if !value.is_object() || value.get("comment").is_some_and(Value::is_null) {
        return routes::invalid(&id, Some("decision"));
    }
    let Ok(input) = serde_json::from_value::<DecisionInput>(value) else {
        return routes::invalid(&id, Some("decision"));
    };
    let Ok(comment) = input.comment() else {
        return routes::invalid(&id, Some("comment"));
    };
    write(
        &state,
        &id,
        &org,
        &approval,
        Mutation::Decide(input.decision, comment),
        query,
        &headers,
    )
    .await
}

pub(super) async fn withdraw(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    empty_change(
        &state,
        &id,
        path,
        query,
        &headers,
        input,
        Mutation::Withdraw,
    )
    .await
}

pub(super) async fn execute(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    empty_change(&state, &id, path, query, &headers, input, Mutation::Execute).await
}

async fn empty_change(
    state: &AppState,
    id: &RequestId,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Option<String>,
    headers: &HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
    mutation: Mutation<'_>,
) -> Response {
    let Ok(Path((org, approval))) = path else {
        return routes::invalid(id, Some("path"));
    };
    if !matches!(input, Ok(Json(Value::Object(ref object))) if object.is_empty()) {
        return routes::invalid(id, Some("approval"));
    }
    write(state, id, &org, &approval, mutation, query, headers).await
}

async fn write(
    state: &AppState,
    id: &RequestId,
    org: &str,
    target: &str,
    mutation: Mutation<'_>,
    query: Option<String>,
    headers: &HeaderMap,
) -> Response {
    let permission = match mutation {
        Mutation::Submit(_) | Mutation::Execute => PUBLISH,
        Mutation::Decide(..) => REVIEW,
        Mutation::Withdraw => READ,
    };
    let token = match business_write::browser_token(state, id, headers, permission).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if !valid_id(target) || has_query(&query) {
        return routes::invalid(id, Some("path"));
    }
    let write = match business_request::write_headers(headers, id, true) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    if matches!(mutation, Mutation::Withdraw) && write.proof.is_some() {
        return routes::invalid(id, Some("headers"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    let change = Change {
        organization: org,
        target,
        version: write.version.as_deref().expect("required version"),
        mutation,
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    let binding = change.binding();
    match approval_write::change(pool, &token, &change, &binding).await {
        Ok(Outcome::Write(decision)) => {
            business_request::decision_response(decision, state, id, &token, &binding).await
        }
        Ok(Outcome::Problem(status, code, message)) => routes::error(id, status, code, message),
        Err(_) => routes::unavailable(id),
    }
}
