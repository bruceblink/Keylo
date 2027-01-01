//! Browser endpoints for platform OIDC source creation and maintenance.

use super::{
    business_request, business_write, installation,
    platform_identity_source_input::{CreateSource, EditSource},
    platform_identity_source_write::{self as write, SourceChange, WriteInput, WRITE},
    routes::{self, RequestId},
    sensitive_write::Object,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};

fn keyring_required(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::SERVICE_UNAVAILABLE,
        "credential_keyring_required",
        "请配置 PROVIDER_CREDENTIAL_KEYRING_FILE 后重试。",
    )
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<CreateSource>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, false) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Some(keyring) = state.config.provider_credential_keyring.as_deref() else {
        return keyring_required(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let origin = match installation::bootstrap_settings(Some(pool), &state.config).await {
        Ok(settings) => match settings.public_url {
            Some(url) => url,
            None => {
                return routes::error(
                    &id,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "public_url_required",
                    "请配置安装公共地址后重试。",
                )
            }
        },
        Err(_) => return routes::unavailable(&id),
    };
    let Some(source) = payload
        .ok()
        .and_then(|Json(Object(value))| value.validate(&origin))
    else {
        return routes::invalid(&id, None);
    };
    execute(
        &state,
        &id,
        &token,
        SourceChange::Create(&source),
        &write_headers,
        keyring,
    )
    .await
}

pub(super) async fn edit(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<EditSource>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(source_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if source_id.is_empty() || source_id.len() > 255 || source_id.chars().any(char::is_control) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Some(keyring) = state.config.provider_credential_keyring.as_deref() else {
        return keyring_required(&id);
    };
    let Some(source) = payload
        .ok()
        .and_then(|Json(Object(value))| value.validate())
    else {
        return routes::invalid(&id, None);
    };
    let change = SourceChange::Edit {
        id: &source_id,
        version: write_headers.version.as_deref().expect("required version"),
        input: &source,
    };
    execute(&state, &id, &token, change, &write_headers, keyring).await
}

async fn execute(
    state: &AppState,
    id: &RequestId,
    token: &str,
    change: SourceChange<'_>,
    headers: &business_request::WriteHeaders,
    keyring: &crate::provider_credentials::ProviderKeyring,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    let binding = change.binding(keyring, &headers.operation);
    let input = WriteInput {
        change,
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
        keyring,
    };
    match write::write(pool, token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, state, id, token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform identity source write unavailable");
            routes::unavailable(id)
        }
    }
}
