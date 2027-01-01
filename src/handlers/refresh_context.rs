//! 刷新令牌时复核用户凭据和当前组织范围。

use super::resolve_tenant_for_organization;
use crate::{errors::AuthError, models::Claims};
use sqlx::PgPool;

pub(super) async fn resolve_refresh_context(
    db: &PgPool,
    refresh_claims: &Claims,
    refresh_token: &str,
) -> Result<Option<String>, AuthError> {
    if !crate::db::mfa::user_credential_is_current(db, refresh_claims)
        .await
        .map_err(|_| AuthError::InvalidToken)?
    {
        return Err(AuthError::InvalidToken);
    }
    let mut resolved_tenant_id = None;
    if let Some(organization_id) = refresh_claims.organization_id.as_deref() {
        if refresh_claims.principal_type.as_deref() != Some("user") {
            return Err(AuthError::InvalidToken);
        }
        let principal_id = refresh_claims
            .principal_id
            .as_deref()
            .ok_or(AuthError::InvalidToken)?;
        let active_membership =
            crate::db::get_active_organization_membership(db, organization_id, principal_id)
                .await
                .map_err(|_| {
                    AuthError::DatabaseError(
                        "Failed to resolve organization membership".to_string(),
                    )
                })?;
        if active_membership.is_none() {
            let _ = crate::db::revoke_refresh_session_by_token(
                db,
                refresh_token,
                Some("organization_membership_inactive"),
            )
            .await;
            return Err(AuthError::InvalidToken);
        }
        let tenant_id = resolve_tenant_for_organization(db, organization_id, principal_id).await?;
        if refresh_claims
            .tenant_id
            .as_deref()
            .is_some_and(|claimed| claimed != tenant_id)
        {
            let _ = crate::db::revoke_refresh_session_by_token(
                db,
                refresh_token,
                Some("tenant_context_mismatch"),
            )
            .await;
            return Err(AuthError::InvalidToken);
        }
        resolved_tenant_id = Some(tenant_id);
    } else if refresh_claims.tenant_id.is_some() {
        // A Tenant claim without its organization binding cannot be checked.
        return Err(AuthError::InvalidToken);
    }
    Ok(resolved_tenant_id)
}
