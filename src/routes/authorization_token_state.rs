//! 授权入口对原生访问令牌执行凭据版本和黑名单复核。

use crate::{errors::AuthError, models::Claims};
use sqlx::PgPool;

pub(super) async fn validate(db: &PgPool, claims: &Claims, token: &str) -> Result<(), AuthError> {
    if !crate::db::mfa::user_credential_is_current(db, claims)
        .await
        .map_err(|_| AuthError::InvalidToken)?
        || crate::db::is_token_blacklisted(db, token)
            .await
            .map_err(|_| AuthError::DatabaseError("Token validation failed".to_string()))?
    {
        return Err(AuthError::InvalidToken);
    }
    Ok(())
}
