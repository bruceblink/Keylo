use axum::{
    extract::{Path, Query, State},
    response::Json,
    routing::get,
    Router,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{ApplicationListQuery, Claims, CreateApplicationRequest, UpdateApplicationRequest},
    state::AppState,
};

pub fn organization_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/applications",
            get(list_applications).post(create_application),
        )
        .route(
            "/v1/organizations/{organization_id}/applications/{application_id}",
            get(get_application).put(update_application),
        )
}

fn map_application_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "organization_not_found"
        | "organization_not_active"
        | "organization_manager_principal_not_found"
        | "organization_manager_membership_not_found"
        | "organization_manager_membership_not_active"
        | "organization_manager_principal_inactive"
        | "organization_manager_requires_user_principal"
        | "organization_manager_user_not_found"
        | "organization_manager_user_class_invalid"
        | "organization_manager_role_required" => AuthError::Forbidden,
        "application_slug_required"
        | "application_slug_invalid"
        | "application_name_required"
        | "application_name_invalid"
        | "application_description_invalid"
        | "application_kind_required"
        | "application_kind_invalid"
        | "application_contact_email_invalid"
        | "application_api_base_url_invalid"
        | "application_status_invalid"
        | "application_status_transition_invalid" => AuthError::InvalidRequest(message),
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Application slug already exists in this organization".to_owned())
        }
        _ => AuthError::DatabaseError(message),
    }
}

async fn list_applications(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<ApplicationListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let (applications, has_more, limit, offset) =
        crate::db::list_applications_as_organization_manager(
            db,
            &organization_id,
            &actor.id,
            &query,
        )
        .await
        .map_err(map_application_error)?;
    Ok(Json(json!({
        "success": true,
        "data": applications,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

async fn create_application(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(request): Json<CreateApplicationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let application = crate::db::create_application_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &request,
    )
    .await
    .map_err(map_application_error)?;
    Ok(Json(json!({"success": true, "data": application})))
}

async fn get_application(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, application_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let application = crate::db::get_application_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &application_id,
    )
    .await
    .map_err(map_application_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": application})))
}

async fn update_application(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, application_id)): Path<(String, String)>,
    Json(request): Json<UpdateApplicationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let application = crate::db::update_application_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &application_id,
        &request,
    )
    .await
    .map_err(map_application_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": application})))
}
