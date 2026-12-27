//! Browser request headers and responses shared by business write endpoints.

use super::{
    business_write::{self, BusinessBinding},
    operations::StoredResponse,
    organization_role_input::{operation_key, step_up_proof, strong_version},
    routes::{self, RequestId},
    session_routes,
};
use crate::state::AppState;
use axum::{
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::borrow::Borrow;

pub(super) struct WriteHeaders {
    pub operation: String,
    pub version: Option<String>,
    pub proof: Option<String>,
}

pub(super) fn write_headers(
    headers: &HeaderMap,
    id: &RequestId,
    require_version: bool,
) -> Result<WriteHeaders, Box<Response>> {
    let operation = operation_key(headers)
        .map_err(|_| Box::new(routes::invalid(id, Some("Idempotency-Key"))))?;
    let version =
        strong_version(headers).map_err(|_| Box::new(routes::invalid(id, Some("If-Match"))))?;
    if require_version && version.is_none() {
        return Err(Box::new(routes::error(
            id,
            StatusCode::PRECONDITION_REQUIRED,
            "version_required",
            "请提供资源版本。",
        )));
    }
    let proof = step_up_proof(headers).map_err(|_| Box::new(routes::forbidden(id)))?;
    Ok(WriteHeaders {
        operation,
        version,
        proof,
    })
}

pub(super) enum WriteDecision {
    Response(StoredResponse),
    Unauthenticated,
    NotFound,
    Forbidden,
    Conflict,
    Processing,
    Expired,
    StepUp,
    Unavailable,
}

/// Restore the original result while assigning this request its own request ID.
pub(super) async fn decision_response(
    decision: WriteDecision,
    state: &AppState,
    id: &RequestId,
    token: &str,
    binding: &BusinessBinding,
) -> Response {
    decision_response_lazy(decision, state, id, token, || binding).await
}

/// Construct a verification binding only when the decision requires verification.
pub(super) async fn decision_response_lazy<B: Borrow<BusinessBinding>>(
    decision: WriteDecision,
    state: &AppState,
    id: &RequestId,
    token: &str,
    binding: impl FnOnce() -> B,
) -> Response {
    if let Ok(response) = ordinary_decision_response(decision, id) {
        return response;
    }
    if state.config.mfa_secret_key_bytes().is_err() {
        return routes::unavailable(id);
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    match business_write::binding_issue(pool, token, binding().borrow()).await {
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

/// Format decisions that do not require creating a verification request.
pub(super) fn ordinary_decision_response(
    decision: WriteDecision,
    id: &RequestId,
) -> Result<Response, WriteDecision> {
    Ok(match decision {
        WriteDecision::Response(mut stored) => {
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
        WriteDecision::Unauthenticated => session_routes::unauthenticated(id),
        WriteDecision::NotFound => super::organization_routes::not_found(id),
        WriteDecision::Forbidden => routes::forbidden(id),
        WriteDecision::Conflict => routes::error(
            id,
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "操作 ID 已用于其他请求。",
        ),
        WriteDecision::Expired => routes::error(
            id,
            StatusCode::GONE,
            "operation_expired",
            "操作回执已过期，请核查结果。",
        ),
        WriteDecision::Processing | WriteDecision::Unavailable => routes::unavailable(id),
        WriteDecision::StepUp => return Err(WriteDecision::StepUp),
    })
}
