//! Anonymous browser entry point for accepting an invitation.

use super::{
    browser,
    invitation_accept::{self, AcceptError, AcceptInvitation, Credential},
    organization_routes,
    routes::{self, RequestId},
    session_routes,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

fn invitation_unavailable(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::FORBIDDEN,
        "invitation_unavailable",
        "邀请不可用，请联系组织管理员。",
    )
}

pub(super) async fn accept(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<AcceptInvitation>, JsonRejection>,
) -> Response {
    if let Some(response) =
        routes::rate_failure(&state, &id, "console:invitation:accept", false).await
    {
        return response;
    }
    let Some(browser_state) = session_routes::browser_state(&state, &headers) else {
        return routes::forbidden(&id);
    };
    if browser_state.session_token().is_some()
        || !browser::valid_write(&headers, &state.config.cors_allowed_origins, &browser_state)
    {
        return routes::forbidden(&id);
    }
    if !session_routes::organization_management(&state) {
        return organization_routes::not_found(&id);
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    if let Err(field) = payload.validate_account() {
        return routes::invalid(&id, Some(field));
    }
    let Some(credential) = Credential::parse(&payload.invitation_credential) else {
        return invitation_unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match invitation_accept::accept(pool, credential, payload.username, payload.password, &id.0)
        .await
    {
        Ok(accepted) => (StatusCode::CREATED, Json(accepted)).into_response(),
        Err(AcceptError::Unavailable) => invitation_unavailable(&id),
        Err(AcceptError::AccountExists) => routes::error(
            &id,
            StatusCode::CONFLICT,
            "account_exists",
            "账号已存在，请联系组织管理员。",
        ),
        Err(AcceptError::ServiceUnavailable) => routes::unavailable(&id),
    }
}
