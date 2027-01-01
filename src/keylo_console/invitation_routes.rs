//! Browser endpoint for creating and delivering an organization invitation.

use super::{
    invitation_create::{self, CreateInput, Decision, PERMISSION},
    invitation_create_input::InvitationRequest,
    invitation_delivery, invitation_history,
    organization_role_input::{operation_key, step_up_proof},
    organization_routes, organization_write,
    routes::{self, RequestId},
    session_routes, step_up,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// 通过当前组织的权限检查后，读取当前用户发出的邀请。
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
    if organization.contains('\0') {
        return routes::invalid(&id, Some("path"));
    }
    let mut access = match organization_routes::access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some(PERMISSION),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let filters = match invitation_history::Filters::parse(query.as_deref()) {
        Ok(filters) => filters,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match invitation_history::list(
        &mut access.tx,
        &access.organization,
        &access.user_id,
        &filters,
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<InvitationRequest>, JsonRejection>,
) -> Response {
    let token = match organization_write::browser_token(&state, &id, &headers, PERMISSION).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if organization.contains('\0') {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(operation) = operation_key(&headers) else {
        return routes::invalid(&id, Some("Idempotency-Key"));
    };
    let Ok(proof) = step_up_proof(&headers) else {
        return routes::forbidden(&id);
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(recipient) = payload.normalize() else {
        return routes::invalid(&id, Some("recipient"));
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = CreateInput {
        organization: &organization,
        recipient: &recipient,
        operation: &operation,
        proof: proof.as_deref(),
    };
    match invitation_create::begin(pool, &token, &input).await {
        Ok(Decision::Ready(pending)) => {
            // Never retry delivery automatically. A stopped request leaves the
            // invitation pending and unusable, even if the provider received it.
            let delivery = invitation_delivery::deliver(
                &state,
                &pending.recipient,
                &pending.organization_name,
                &pending.credential,
            )
            .await;
            match invitation_create::finish(pool, &pending, delivery, &id.0).await {
                Ok(response) => (StatusCode::CREATED, Json(response.body)).into_response(),
                Err(_) => failure(&id),
            }
        }
        Ok(Decision::Replay(response)) => {
            (StatusCode::CREATED, Json(response.body)).into_response()
        }
        Ok(Decision::Unauthenticated) => session_routes::unauthenticated(&id),
        Ok(Decision::NotFound) => routes::error(
            &id,
            StatusCode::NOT_FOUND,
            "not_found",
            "资源不存在或不可见。",
        ),
        Ok(Decision::Forbidden) => routes::forbidden(&id),
        Ok(Decision::Conflict) => routes::error(
            &id,
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "操作 ID 已用于其他请求。",
        ),
        Ok(Decision::Processing | Decision::Unavailable) => routes::unavailable(&id),
        Ok(Decision::Expired) => routes::error(
            &id,
            StatusCode::GONE,
            "operation_expired",
            "操作回执已过期，请核查结果。",
        ),
        Ok(Decision::StepUp) => step_up_response(&state, &id, &token, &input).await,
        Err(_) => failure(&id),
    }
}

async fn step_up_response(
    state: &AppState,
    id: &RequestId,
    token: &str,
    input: &CreateInput<'_>,
) -> Response {
    if state.config.mfa_secret_key_bytes().is_err() {
        return routes::unavailable(id);
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    match step_up::issue(pool, token, &input.binding()).await {
        Ok(Some(verification_id)) => (
            StatusCode::PRECONDITION_REQUIRED,
            Json(json!({
                "code": "step_up_required", "message": "请完成二次验证。", "request_id": id.0,
                "verification_id": verification_id
            })),
        )
            .into_response(),
        _ => routes::unavailable(id),
    }
}

fn failure(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console invitation creation unavailable");
    routes::unavailable(id)
}
