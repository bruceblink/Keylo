//! 复核原生访问令牌的黑名单、主体和用户凭据版本。

use super::ensure_claim_principal_active;
use crate::{errors::AuthError, models::Claims};
use sqlx::PgPool;

pub(super) async fn validate(db: &PgPool, claims: &Claims, token: &str) -> Result<(), AuthError> {
    if crate::db::is_token_blacklisted(db, token)
        .await
        .map_err(|_| AuthError::DatabaseError("Database error during token validation".into()))?
    {
        return Err(AuthError::InvalidToken);
    }
    ensure_claim_principal_active(db, claims).await?;
    if !crate::db::mfa::user_credential_is_current(db, claims)
        .await
        .unwrap_or(false)
    {
        return Err(AuthError::InvalidToken);
    }
    Ok(())
}
