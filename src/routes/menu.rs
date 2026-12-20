use axum::{extract::State, response::Json, routing::get, Router};
use serde_json::json;

use crate::{errors::AuthError, models::Claims, state::AppState};

/// Mount the current user's menu read surface.
pub fn menu_routes() -> Router<AppState> {
    Router::new().route("/v1/user/menus", get(list_my_menus))
}

/// Return only active `keylo` menu resources visible to the signed user.
///
/// The existing resource tree remains the authorization implementation. This
/// endpoint is a product-facing menu contract and fixes the application/type
/// coordinates so callers cannot turn navigation into a permission query.
async fn list_my_menus(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Forbidden);
    }
    let principal_id = claims
        .principal_id
        .as_deref()
        .ok_or(AuthError::InvalidToken)?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let principal = crate::db::get_principal_by_id(db, principal_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::Forbidden)?;
    if !principal.active {
        return Err(AuthError::Forbidden);
    }

    let organization_id = claims.organization_id.as_deref();
    let organization_id = if let Some(organization_id) = organization_id {
        crate::db::get_active_organization_membership(db, organization_id, &principal.id)
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?
            .ok_or(AuthError::Forbidden)?;
        Some(organization_id)
    } else {
        None
    };
    let tree = crate::db::authorized_resources_for_principal_in_organization(
        db,
        &principal.id,
        organization_id,
        "keylo",
        "menu",
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": tree,
    })))
}
