//! Browser endpoints for platform certificate renewal recovery.

use super::{
    business_request,
    business_write::{self, BusinessScope},
    organization_routes,
    platform_certificate_routes::valid_id,
    platform_renewal_recovery::{self as recovery, Recovery, RecoveryInput},
    platform_renewal_recovery_store::{self as store, RecoveryState},
    routes::{self, RequestId},
    sensitive_write::Object,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use uuid::Uuid;

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some("platform.private_ca.certificates.write"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let Ok(Path(certificate_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&certificate_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match store::get(&mut access.tx, &certificate_id, false).await {
        Ok(RecoveryState::NotFound) => organization_routes::not_found(&id),
        Ok(RecoveryState::Ineligible) => routes::error(
            &id,
            StatusCode::CONFLICT,
            "invalid_transition",
            "当前证书不允许续期恢复。",
        ),
        Ok(RecoveryState::Eligible(eligible)) => {
            let mut response = Json(json!({"certificate_id":certificate_id})).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(eligible.etag()).expect("SHA-256 ETag"),
            );
            response
        }
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn queue(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<RecoveryInput>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(
        &state,
        &id,
        &headers,
        "platform.private_ca.certificates.write",
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(certificate_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&certificate_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write = match business_request::write_headers(&headers, &id, true) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    let Ok(key) = Uuid::parse_str(&write.operation) else {
        return routes::invalid(&id, Some("Idempotency-Key"));
    };
    if key.to_string() != write.operation {
        return routes::invalid(&id, Some("Idempotency-Key"));
    }
    let Ok(Json(Object(_))) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = Recovery {
        id: &certificate_id,
        version: write.version.as_deref().expect("required version"),
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    let binding = input.binding();
    match recovery::queue(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform certificate renewal recovery unavailable");
            routes::unavailable(&id)
        }
    }
}
