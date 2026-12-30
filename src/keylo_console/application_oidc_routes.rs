//! Browser endpoints for one application's OIDC client.

use super::{
    application_oidc_input::{CreateInput, ReplaceInput, RotateInput},
    application_oidc_view as view,
    application_oidc_write::{self as write, Change},
    application_query::READ as APPLICATION_READ,
    application_store, business_request,
    business_write::{self, BusinessScope},
    department_input::valid_id,
    organization_routes,
    routes::{self, RequestId},
};
use crate::{db, state::AppState};
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};

type ResourcePath = Result<Path<(String, String)>, PathRejection>;

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: ResourcePath,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (org, application) = match resource_path(path, query, &id) {
        Ok(path) => path,
        Err(response) => return *response,
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some(write::READ),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access.permissions.iter().any(|p| p == APPLICATION_READ) {
        return routes::forbidden(&id);
    }
    let app = match application_store::get(&mut access.tx, &org, &application).await {
        Ok(Some(app)) => app,
        Ok(None) => return organization_routes::not_found(&id),
        Err(_) => return organization_routes::database_failure(&id),
    };
    match db::get_application_oidc_client(&mut access.tx, &org, &application).await {
        Ok(client) => {
            let snapshot = view::snapshot(&org, &app, client.as_ref());
            private(
                (
                    [(
                        header::ETAG,
                        HeaderValue::from_str(&snapshot.etag).expect("generated ETag"),
                    )],
                    Json(snapshot.body),
                )
                    .into_response(),
            )
        }
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: ResourcePath,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<CreateInput>, JsonRejection>,
) -> Response {
    let context = match write_context(&state, &id, path, query, &headers).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let Ok(Json(body)) = payload else {
        return routes::invalid(&id, None);
    };
    if let Err(field) = body.validate() {
        return routes::invalid(&id, Some(field));
    }
    execute(&state, &id, context, Change::Create(body)).await
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: ResourcePath,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<ReplaceInput>, JsonRejection>,
) -> Response {
    let context = match write_context(&state, &id, path, query, &headers).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let Ok(Json(body)) = payload else {
        return routes::invalid(&id, None);
    };
    if let Err(field) = body.validate() {
        return routes::invalid(&id, Some(field));
    }
    execute(&state, &id, context, Change::Replace(body)).await
}

pub(super) async fn rotate(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: ResourcePath,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<RotateInput>, JsonRejection>,
) -> Response {
    let context = match write_context(&state, &id, path, query, &headers).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if payload.is_err() {
        return routes::invalid(&id, None);
    }
    execute(&state, &id, context, Change::Rotate).await
}

fn resource_path(
    path: ResourcePath,
    query: Option<String>,
    id: &RequestId,
) -> Result<(String, String), Box<Response>> {
    let Ok(Path((org, application))) = path else {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    };
    if !valid_id(&org) || !valid_id(&application) {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return Err(Box::new(routes::invalid(id, Some("query"))));
    }
    Ok((org, application))
}

struct WriteContext {
    token: String,
    org: String,
    application: String,
    headers: business_request::WriteHeaders,
}

async fn write_context(
    state: &AppState,
    id: &RequestId,
    path: ResourcePath,
    query: Option<String>,
    headers: &HeaderMap,
) -> Result<WriteContext, Box<Response>> {
    let token = business_write::browser_token(state, id, headers, write::WRITE).await?;
    let (org, application) = resource_path(path, query, id)?;
    let headers = business_request::write_headers(headers, id, true)?;
    Ok(WriteContext {
        token,
        org,
        application,
        headers,
    })
}

async fn execute(
    state: &AppState,
    id: &RequestId,
    context: WriteContext,
    change: Change,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    let input = write::Input {
        org: &context.org,
        application: &context.application,
        version: context
            .headers
            .version
            .as_deref()
            .expect("required version"),
        operation: &context.headers.operation,
        request_id: &id.0,
        proof: context.headers.proof.as_deref(),
        change: &change,
    };
    let response = match write::apply(pool, &context.token, &input).await {
        Ok((decision, secret)) => {
            // Only a fresh, committed operation can carry the secret.
            let decision = match (decision, secret) {
                (business_request::WriteDecision::Response(mut response), Some(secret)) => {
                    response.body["client_secret"] = secret.into();
                    business_request::WriteDecision::Response(response)
                }
                (decision, _) => decision,
            };
            business_request::decision_response(
                decision,
                state,
                id,
                &context.token,
                &input.binding(),
            )
            .await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console application OIDC write unavailable");
            routes::unavailable(id)
        }
    };
    private(response)
}

fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
