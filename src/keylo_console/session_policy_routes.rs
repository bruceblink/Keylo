//! Browser access to the single, platform-wide console session policy.

use super::{
    browser, business_request,
    business_write::BusinessScope,
    routes::{self, RequestId},
    session_policy_write::{self, PolicyChange, PolicyUpdate},
    session_routes,
    sessions::lifetime,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use sqlx::{Postgres, Transaction};

/// Use the same named platform administrator definition as login MFA policy.
pub(super) async fn can_manage(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
) -> anyhow::Result<bool> {
    Ok(sessions_admin(tx, user).await?.is_some_and(|admin| admin))
}

async fn sessions_admin(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
) -> anyhow::Result<Option<bool>> {
    Ok(super::sessions::factor_policies(tx, &[user.to_owned()])
        .await?
        .first()
        .map(|factor| factor.admin))
}

fn response(policy: lifetime::SecurityPolicy) -> Response {
    let etag = session_policy_write::etag(policy.version);
    let mut response = Json(policy).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
    );
    response
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if !browser::read_origin_allowed(&headers, &state.config.cors_allowed_origins) {
        return routes::forbidden(&id);
    }
    if let Some(response) =
        routes::rate_failure(&state, &id, "platform.session_policy.read", true).await
    {
        return response;
    }
    let Some(browser) = session_routes::browser_state(&state, &headers) else {
        return session_routes::unauthenticated(&id);
    };
    let Some(token) = browser.session_token() else {
        return session_routes::unauthenticated(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let mut access = match super::business_write::read_authorize(
        pool,
        token,
        BusinessScope::Platform,
        Some("platform.parameters.read"),
    )
    .await
    {
        Ok(Ok(access)) => access,
        Ok(Err(error)) => return super::business_write::access_error(&id, error),
        Err(_) => return routes::unavailable(&id),
    };
    match can_manage(&mut access.tx, &access.session.user_id).await {
        Ok(true) => {}
        Ok(false) => return routes::forbidden(&id),
        Err(_) => return routes::unavailable(&id),
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match lifetime::read_policy(&mut access.tx).await {
        Ok(policy) => response(policy),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<PolicyUpdate>, JsonRejection>,
) -> Response {
    if let Some(response) =
        routes::rate_failure(&state, &id, "platform.session_policy.write", false).await
    {
        return response;
    }
    let Some(browser) = session_routes::browser_state(&state, &headers) else {
        return session_routes::unauthenticated(&id);
    };
    let Some(token) = browser.session_token() else {
        return session_routes::unauthenticated(&id);
    };
    if !browser::valid_write(&headers, &state.config.cors_allowed_origins, &browser) {
        return routes::forbidden(&id);
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write = match business_request::write_headers(&headers, &id, true) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    let Ok(Json(update)) = payload else {
        return routes::invalid(&id, None);
    };
    if !update.valid() {
        return routes::invalid(&id, None);
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = PolicyChange {
        update: &update,
        version: write.version.as_deref().expect("required version"),
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    let binding = input.binding();
    match session_policy_write::change(pool, token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, token, &binding).await
        }
        Err(_) => routes::unavailable(&id),
    }
}
