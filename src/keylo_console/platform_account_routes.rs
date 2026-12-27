//! Browser access to the platform account directory and status changes.

use super::{
    account_query::AccountQuery,
    business_request,
    business_write::{self, BusinessScope},
    organization_routes,
    platform_account_status::{self, StatusChange, StatusUpdate},
    platform_accounts,
    routes::{self, RequestId},
    sessions,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};

fn unavailable(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Platform account directory unavailable");
    routes::unavailable(id)
}

fn valid_user_id(user_id: &str) -> bool {
    !user_id.is_empty() && !user_id.chars().any(char::is_control)
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some("platform.accounts.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match AccountQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match platform_accounts::list(&mut access.tx, query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => unavailable(&id),
    }
}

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
        Some("platform.accounts.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let Ok(Path(user_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_user_id(&user_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match platform_accounts::get(&mut access.tx, &user_id).await {
        Ok(Some(account)) => account.response(),
        Ok(None) => organization_routes::not_found(&id),
        Err(_) => unavailable(&id),
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<StatusUpdate>, JsonRejection>,
) -> Response {
    if !business_write::enabled(&state) {
        return organization_routes::not_found(&id);
    }
    let token =
        match business_write::browser_token(&state, &id, &headers, "platform.accounts.write").await
        {
            Ok(token) => token,
            Err(response) => return *response,
        };
    let Ok(Path(user_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_user_id(&user_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(update)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = StatusChange {
        user_id: &user_id,
        update: &update,
        version: write_headers.version.as_deref().expect("required version"),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    let login = sessions::LoginPolicy {
        require_admin_mfa: state.config.mfa_require_for_admins,
        totp_available: state.config.mfa_secret_key_bytes().is_ok(),
    };
    match platform_account_status::change(pool, &token, &input, &binding, login).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => unavailable(&id),
    }
}

#[cfg(test)]
mod tests {
    use super::valid_user_id;

    #[test]
    fn rejects_control_characters_in_user_ids() {
        assert!(valid_user_id("user-1"));
        assert!(!valid_user_id("user\0id"));
        assert!(!valid_user_id("user\nid"));
        assert!(!valid_user_id(""));
    }
}
