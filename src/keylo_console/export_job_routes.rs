//! Browser API for an actor's organization dictionary export jobs.

use super::{
    business_request,
    business_write::{self, BusinessReadAccess, BusinessScope},
    dictionary, export_job_store,
    export_job_write::{self, CancelJob, CreateJob, JobDecision},
    file_routes::attachment,
    organization_pagination::Page,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::JsonRejection, rejection::PathRejection, Extension, Path, RawQuery, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

const EXPORT: &str = "organization.dictionaries.export";
const READ: &str = "organization.dictionaries.read";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    kind: String,
    dictionary_code: String,
}

async fn read_access<'a>(
    state: &'a AppState,
    id: &RequestId,
    headers: &HeaderMap,
    org: &str,
) -> Result<BusinessReadAccess<'a>, Box<Response>> {
    business_write::read_access(
        state,
        id,
        headers,
        BusinessScope::Organization(org),
        Some(EXPORT),
    )
    .await
}

fn valid_job_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

fn has_query(query: &Option<String>) -> bool {
    query.as_deref().is_some_and(|q| !q.is_empty())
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
    let mut access = match read_access(&state, &id, &headers, &org).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let page = match Page::parse(query.as_deref()) {
        Ok(page) => page,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match export_job_store::list(&mut access.tx, &org, &access.session.user_id, page).await {
        Ok(jobs) => Json(jobs).into_response(),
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
    let Ok(Path((org, job))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match read_access(&state, &id, &headers, &org).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !valid_job_id(&job) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    match export_job_store::get(&mut access.tx, &org, &access.session.user_id, &job).await {
        Ok(Some(job)) => Json(job).into_response(),
        Ok(None) => super::organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn result(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((org, job))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match read_access(&state, &id, &headers, &org).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access.permissions.iter().any(|p| p == READ) {
        return routes::forbidden(&id);
    }
    if !valid_job_id(&job) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    match export_job_store::content(&mut access.tx, &org, &access.session.user_id, &job).await {
        Ok(Some((job, content))) => {
            attachment(&format!("dictionary-{}.csv", job.dictionary_code), content)
        }
        Ok(None) => {
            match export_job_store::get(&mut access.tx, &org, &access.session.user_id, &job).await {
                Ok(Some(_)) => routes::error(
                    &id,
                    StatusCode::CONFLICT,
                    "job_result_unavailable",
                    "任务结果尚不可用。",
                ),
                Ok(None) => super::organization_routes::not_found(&id),
                Err(_) => routes::unavailable(&id),
            }
        }
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn create(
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
    let token = match business_write::browser_token(&state, &id, &headers, EXPORT).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if has_query(&query) {
        return routes::invalid(&id, Some("query"));
    }
    let write = match business_request::write_headers(&headers, &id, true) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    let Ok(Json(value)) = input else {
        return routes::invalid(&id, Some("job"));
    };
    if !value.is_object() {
        return routes::invalid(&id, Some("job"));
    }
    let Ok(input) = serde_json::from_value::<CreateInput>(value) else {
        return routes::invalid(&id, Some("job"));
    };
    if input.kind != "dictionary_csv_export" || !dictionary::valid_code(&input.dictionary_code) {
        return routes::invalid(&id, Some("job"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let request = CreateJob {
        organization: &org,
        code: &input.dictionary_code,
        version: write.version.as_deref().expect("required version"),
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    match export_job_write::create(pool, &token, &request).await {
        Ok(decision) => decision_response(decision, &state, &id, &token, &request.binding()).await,
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn cancel(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> Response {
    let Ok(Path((org, job))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let token = match business_write::browser_token(&state, &id, &headers, EXPORT).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if !valid_job_id(&job) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    let write = match business_request::write_headers(&headers, &id, false) {
        Ok(write) if write.version.is_none() && write.proof.is_none() => write,
        Ok(_) => return routes::invalid(&id, Some("headers")),
        Err(response) => return *response,
    };
    if !matches!(input, Ok(Json(Value::Object(ref object))) if object.is_empty()) {
        return routes::invalid(&id, Some("job"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let request = CancelJob {
        organization: &org,
        job_id: &job,
        operation: &write.operation,
        request_id: &id.0,
    };
    match export_job_write::cancel(pool, &token, &request).await {
        Ok(decision) => decision_response(decision, &state, &id, &token, &request.binding()).await,
        Err(_) => routes::unavailable(&id),
    }
}

async fn decision_response(
    decision: JobDecision,
    state: &AppState,
    id: &RequestId,
    token: &str,
    binding: &business_write::BusinessBinding,
) -> Response {
    match decision {
        JobDecision::VersionConflict => routes::error(
            id,
            StatusCode::PRECONDITION_FAILED,
            "version_conflict",
            "字典已变化，请刷新。",
        ),
        JobDecision::NotCancellable => routes::error(
            id,
            StatusCode::CONFLICT,
            "job_not_cancellable",
            "任务已开始或结束，无法取消。",
        ),
        JobDecision::Write(decision) => {
            business_request::decision_response(decision, state, id, token, binding).await
        }
    }
}
