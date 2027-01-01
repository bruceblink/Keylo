//! 从请求提取原生用户令牌并复核凭据版本。

use super::Claims;
use crate::{errors::AuthError, state::AppState};
use axum::{extract::FromRequestParts, RequestPartsExt};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use http::request::Parts;

impl FromRequestParts<AppState> for Claims {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(claims) = parts.extensions.get::<Claims>() {
            return Ok(claims.clone());
        }

        let TypedHeader(Authorization(bearer)) = parts
            .extract::<TypedHeader<Authorization<Bearer>>>()
            .await
            .map_err(|_| AuthError::InvalidToken)?;

        let claims = state.jwt_keys.decode_token(bearer.token())?;
        if let Some(db) = state.db.as_deref() {
            if !crate::db::mfa::user_credential_is_current(db, &claims)
                .await
                .unwrap_or(false)
            {
                return Err(AuthError::InvalidToken);
            }
        }
        Ok(claims)
    }
}
