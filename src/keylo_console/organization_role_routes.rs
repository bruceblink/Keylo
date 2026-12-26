//! Browser endpoint for replacing a member's manageable organization roles.

use super::{
    organization_role_changes::{self, ChangeInput, Decision},
    organization_role_input::{operation_key, step_up_proof, strong_version, ReplaceRoles},
    organization_write,
    routes::{self, RequestId},
    session_routes, sessions, step_up,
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

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<ReplaceRoles>, JsonRejection>,
) -> Response {
    let token = match organization_write::browser_token(
        &state,
        &id,
        &headers,
        "organization.members.roles.write",
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path((organization, member))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if organization.contains('\0') || member.contains('\0') {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(operation) = operation_key(&headers) else {
        return routes::invalid(&id, Some("Idempotency-Key"));
    };
    let version = match strong_version(&headers) {
        Ok(Some(version)) => version,
        Ok(None) => {
            return routes::error(
                &id,
                StatusCode::PRECONDITION_REQUIRED,
                "version_required",
                "请提供成员角色版本。",
            )
        }
        Err(()) => return routes::invalid(&id, Some("If-Match")),
    };
    let proof = match step_up_proof(&headers) {
        Ok(proof) => proof,
        Err(()) => return routes::forbidden(&id),
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(roles) = payload.normalize() else {
        return routes::invalid(&id, Some("role_ids"));
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = ChangeInput {
        organization: &organization,
        member: &member,
        version: &version,
        roles: &roles,
        operation: &operation,
        request_id: &id.0,
        proof: proof.as_deref(),
    };
    let login = sessions::LoginPolicy {
        require_admin_mfa: state.config.mfa_require_for_admins,
        totp_available: state.config.mfa_secret_key_bytes().is_ok(),
    };
    match organization_role_changes::replace(pool, &token, &input, login).await {
        Ok(decision) => decision_response(decision, &state, &id, &token, &input).await,
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console organization role change unavailable");
            routes::unavailable(&id)
        }
    }
}

async fn decision_response(
    decision: Decision,
    state: &AppState,
    id: &RequestId,
    token: &str,
    input: &ChangeInput<'_>,
) -> Response {
    match decision {
        Decision::Response(mut stored) => {
            // The receipt retains the original request ID. Each HTTP response uses its own.
            if stored.status >= 400 {
                stored.body["request_id"] = json!(id.0);
            }
            let status = StatusCode::from_u16(stored.status).expect("stored HTTP status");
            let mut response = (status, Json(stored.body)).into_response();
            if let Some(etag) = stored.etag {
                response.headers_mut().insert(
                    header::ETAG,
                    HeaderValue::from_str(&etag).expect("stored ETag"),
                );
            }
            response
        }
        Decision::Unauthenticated => session_routes::unauthenticated(id),
        Decision::NotFound => routes::error(
            id,
            StatusCode::NOT_FOUND,
            "not_found",
            "资源不存在或不可见。",
        ),
        Decision::Forbidden => routes::forbidden(id),
        Decision::Conflict => routes::error(
            id,
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "操作 ID 已用于其他请求。",
        ),
        Decision::Processing => routes::unavailable(id),
        Decision::Expired => routes::error(
            id,
            StatusCode::GONE,
            "operation_expired",
            "操作回执已过期，请核查结果。",
        ),
        Decision::Unavailable => routes::unavailable(id),
        Decision::StepUp => {
            if state.config.mfa_secret_key_bytes().is_err() {
                return routes::unavailable(id);
            }
            let Some(pool) = state.db.as_deref() else {
                return routes::unavailable(id);
            };
            match step_up::issue(pool, token, &input.binding()).await {
                Ok(Some(verification_id)) => (StatusCode::PRECONDITION_REQUIRED, Json(json!({
                    "code": "step_up_required", "message": "请完成二次验证。", "request_id": id.0,
                    "verification_id": verification_id
                }))).into_response(),
                _ => routes::unavailable(id),
            }
        }
    }
}
