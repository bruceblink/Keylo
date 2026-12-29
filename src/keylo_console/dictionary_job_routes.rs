//! Browser API for owned organization dictionary jobs.

use super::{
    business_request,
    business_write::{self, BusinessReadAccess, BusinessScope},
    dictionary,
    dictionary_job_import::{self, ImportProblem},
    dictionary_job_query::{self, Query},
    dictionary_job_result_delete,
    dictionary_job_store::{self, JobKind},
    dictionary_job_write::{self, CancelJob, CreateJob, JobDecision},
    file_routes::attachment,
    organization_role_input::strong_version,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::JsonRejection, rejection::PathRejection, Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub(super) const EXPORT: &str = "organization.dictionaries.export";
pub(super) const IMPORT: &str = "organization.dictionaries.import";
pub(super) const READ: &str = "organization.dictionaries.read";
pub(super) const WRITE: &str = "organization.dictionaries.write";
pub(super) const FILE_READ: &str = "organization.files.read";
pub(super) const FILE_DOWNLOAD: &str = "organization.files.download";

pub(super) fn create_requirements(kind: JobKind) -> &'static [&'static str] {
    match kind {
        JobKind::Export => &[READ],
        JobKind::Import => &[READ, WRITE, FILE_READ, FILE_DOWNLOAD],
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum CreateInput {
    #[serde(rename = "dictionary_csv_export")]
    Export { dictionary_code: String },
    #[serde(rename = "dictionary_csv_import")]
    Import {
        dictionary_code: String,
        file_id: String,
        confirmed: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewInput {
    file_id: String,
    dictionary_code: String,
}

pub(super) fn valid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

fn has_query(query: &Option<String>) -> bool {
    query.as_deref().is_some_and(|q| !q.is_empty())
}

pub(super) fn has_permissions(granted: &[String], required: &[&str]) -> bool {
    required
        .iter()
        .all(|permission| granted.iter().any(|p| p == permission))
}

fn allows(access: &BusinessReadAccess<'_>, permissions: &[&str]) -> bool {
    has_permissions(&access.permissions, permissions)
}

fn allowed_kinds(permissions: &[String]) -> Vec<JobKind> {
    let mut kinds = Vec::new();
    if has_permissions(permissions, &[EXPORT]) {
        kinds.push(JobKind::Export);
    }
    if has_permissions(permissions, &[IMPORT]) {
        kinds.push(JobKind::Import);
    }
    kinds
}

#[derive(Serialize)]
struct ExportCapability {
    can_create: bool,
    can_delete_result: bool,
    result_retention: &'static str,
}

#[derive(Serialize)]
struct ImportCapability {
    can_create: bool,
    result_retention: &'static str,
}

#[derive(Default, Serialize)]
struct JobCatalog {
    #[serde(skip_serializing_if = "Option::is_none")]
    dictionary_csv_export: Option<ExportCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dictionary_csv_import: Option<ImportCapability>,
}

fn job_catalog(permissions: &[String]) -> Option<JobCatalog> {
    let mut catalog = JobCatalog::default();
    let kinds = allowed_kinds(permissions);
    if kinds.is_empty() {
        return None;
    }
    for kind in kinds {
        let can_create = has_permissions(permissions, create_requirements(kind));
        match kind {
            JobKind::Export => {
                catalog.dictionary_csv_export = Some(ExportCapability {
                    can_create,
                    can_delete_result: has_permissions(
                        permissions,
                        dictionary_job_result_delete::ADDITIONAL_PERMISSIONS,
                    ) && has_permissions(
                        permissions,
                        &[dictionary_job_result_delete::PERMISSION],
                    ),
                    result_retention: "manual_cleanup",
                })
            }
            JobKind::Import => {
                catalog.dictionary_csv_import = Some(ImportCapability {
                    can_create,
                    result_retention: "no_export_result",
                })
            }
        }
    }
    Some(catalog)
}

#[cfg(test)]
#[test]
fn catalog_uses_live_permissions_without_job_data() {
    let catalog = |permissions: &[&str]| {
        let granted = permissions
            .iter()
            .map(|permission| (*permission).into())
            .collect::<Vec<_>>();
        job_catalog(&granted).map(|value| serde_json::to_value(value).unwrap())
    };
    let delete = dictionary_job_result_delete::PERMISSION;
    assert!(catalog(&[READ, delete]).is_none());
    assert_eq!(
        catalog(&[EXPORT, delete]).unwrap(),
        serde_json::json!({"dictionary_csv_export": {
            "can_create": false, "can_delete_result": false, "result_retention": "manual_cleanup"
        }})
    );
    assert_eq!(
        catalog(&[IMPORT, READ, WRITE, FILE_READ]).unwrap(),
        serde_json::json!({"dictionary_csv_import": {
            "can_create": false, "result_retention": "no_export_result"
        }})
    );
    assert_eq!(
        catalog(&[
            EXPORT,
            IMPORT,
            READ,
            WRITE,
            FILE_READ,
            FILE_DOWNLOAD,
            delete
        ])
        .unwrap(),
        serde_json::json!({
            "dictionary_csv_export": {
                "can_create": true, "can_delete_result": true, "result_retention": "manual_cleanup"
            },
            "dictionary_csv_import": {"can_create": true, "result_retention": "no_export_result"}
        })
    );
}

pub(super) async fn catalog(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let access = match read_access(&state, &id, &headers, &org).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let Some(catalog) = job_catalog(&access.permissions) else {
        return routes::forbidden(&id);
    };
    if has_query(&query) {
        return routes::invalid(&id, Some("query"));
    }
    Json(catalog).into_response()
}

async fn read_access<'a>(
    state: &'a AppState,
    id: &RequestId,
    headers: &HeaderMap,
    org: &str,
) -> Result<BusinessReadAccess<'a>, Box<Response>> {
    business_write::read_access(state, id, headers, BusinessScope::Organization(org), None).await
}

/// The browser boundary already checked origin, CSRF and rate limits.
async fn token_access<'a>(
    state: &'a AppState,
    id: &RequestId,
    token: &str,
    org: &str,
    permission: Option<&str>,
) -> Result<BusinessReadAccess<'a>, Box<Response>> {
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(routes::unavailable(id)));
    };
    match business_write::read_authorize(pool, token, BusinessScope::Organization(org), permission)
        .await
    {
        Ok(Ok(access)) => Ok(access),
        Ok(Err(error)) => Err(Box::new(business_write::access_error(id, error))),
        Err(_) => Err(Box::new(routes::unavailable(id))),
    }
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
    let kinds = allowed_kinds(&access.permissions);
    if kinds.is_empty() {
        return routes::forbidden(&id);
    }
    let query = match Query::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    if !dictionary_job_query::kind_is_allowed(query.kind, &kinds) {
        return routes::forbidden(&id);
    }
    match dictionary_job_store::list(&mut access.tx, &org, &access.session.user_id, &kinds, query)
        .await
    {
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
    let kinds = allowed_kinds(&access.permissions);
    if kinds.is_empty() {
        return routes::forbidden(&id);
    }
    if !valid_id(&job) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    match dictionary_job_store::get(&mut access.tx, &org, &access.session.user_id, &job, &kinds)
        .await
    {
        Ok(Some(job)) => {
            let etag = dictionary_job_store::etag(&org, &access.session.user_id, &job);
            let mut response = Json(job).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&etag).expect("job ETag"),
            );
            response
        }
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
    if !allows(&access, &[EXPORT, READ]) {
        return routes::forbidden(&id);
    }
    if !valid_id(&job) || has_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    match dictionary_job_store::content(&mut access.tx, &org, &access.session.user_id, &job).await {
        Ok(Some((job, _))) if job.result_deleted_at.is_some() => {
            dictionary_job_result_delete::removed(&id)
        }
        Ok(Some((job, Some(content)))) => {
            attachment(&format!("dictionary-{}.csv", job.dictionary_code), content)
        }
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

pub(super) async fn preview(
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
    let token = match business_write::browser_token(&state, &id, &headers, IMPORT).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let version = match preview_version(&headers, &id) {
        Ok(version) => version,
        Err(response) => return *response,
    };
    if has_query(&query) {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(Json(value)) = input else {
        return routes::invalid(&id, Some("job"));
    };
    if !value.is_object() {
        return routes::invalid(&id, Some("job"));
    }
    let Ok(input) = serde_json::from_value::<PreviewInput>(value) else {
        return routes::invalid(&id, Some("job"));
    };
    if !valid_id(&input.file_id) || !dictionary::valid_code(&input.dictionary_code) {
        return routes::invalid(&id, Some("job"));
    }
    let mut access = match token_access(&state, &id, &token, &org, Some(IMPORT)).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !allows(&access, create_requirements(JobKind::Import)) {
        return routes::forbidden(&id);
    }
    match dictionary_job_import::load(
        &mut access.tx,
        &org,
        &input.dictionary_code,
        &input.file_id,
        &version,
    )
    .await
    {
        Ok(Ok(source)) => {
            Json(dictionary_job_import::preview(&source, &input.file_id)).into_response()
        }
        Ok(Err(problem)) => dictionary_job_import::response(&id, problem),
        Err(_) => routes::unavailable(&id),
    }
}

fn preview_version(headers: &HeaderMap, id: &RequestId) -> Result<String, Box<Response>> {
    if headers.contains_key("idempotency-key") || headers.contains_key("x-step-up-proof") {
        return Err(Box::new(routes::invalid(id, Some("headers"))));
    }
    match strong_version(headers) {
        Ok(Some(version)) => Ok(version),
        Ok(None) => Err(Box::new(routes::error(
            id,
            StatusCode::PRECONDITION_REQUIRED,
            "version_required",
            "请提供资源版本。",
        ))),
        Err(_) => Err(Box::new(routes::invalid(id, Some("If-Match")))),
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
    let token =
        match business_write::browser_token(&state, &id, &headers, "console.jobs.create").await {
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
    let (kind, code, file) = match &input {
        CreateInput::Export { dictionary_code } => (JobKind::Export, dictionary_code, None),
        CreateInput::Import {
            dictionary_code,
            file_id,
            confirmed,
        } if *confirmed && valid_id(file_id) => {
            (JobKind::Import, dictionary_code, Some(file_id.as_str()))
        }
        _ => return routes::invalid(&id, Some("job")),
    };
    if !dictionary::valid_code(code) {
        return routes::invalid(&id, Some("job"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let request = CreateJob {
        organization: &org,
        code,
        kind,
        file,
        version: write.version.as_deref().expect("required version"),
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    match dictionary_job_write::create(pool, &token, &request).await {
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
    let token =
        match business_write::browser_token(&state, &id, &headers, "console.jobs.cancel").await {
            Ok(token) => token,
            Err(response) => return *response,
        };
    if !valid_id(&job) || has_query(&query) {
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
    let mut access = match token_access(&state, &id, &token, &org, None).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let kinds = allowed_kinds(&access.permissions);
    if kinds.is_empty() {
        return routes::forbidden(&id);
    }
    let kind = match dictionary_job_store::get(
        &mut access.tx,
        &org,
        &access.session.user_id,
        &job,
        &kinds,
    )
    .await
    {
        Ok(Some(job)) => match JobKind::parse(&job.kind) {
            Some(kind) => kind,
            None => return routes::unavailable(&id),
        },
        Ok(None) => return super::organization_routes::not_found(&id),
        Err(_) => return routes::unavailable(&id),
    };
    drop(access);
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let request = CancelJob {
        organization: &org,
        job_id: &job,
        kind,
        operation: &write.operation,
        request_id: &id.0,
    };
    match dictionary_job_write::cancel(pool, &token, &request).await {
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
        JobDecision::Import(problem) => dictionary_job_import::response(id, problem),
        JobDecision::VersionConflict => {
            dictionary_job_import::response(id, ImportProblem::VersionConflict)
        }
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
