//! 管理客户端的访问令牌和刷新令牌声明。

use super::{access_scope, claim_role};
use crate::{config::Config, models::Claims, utils};

pub(super) fn management_claims(
    config: &Config,
    principal_id: &str,
    client_id: &str,
    now: i64,
) -> (Claims, Claims) {
    let subject_prefix = "client";
    let access_claims = Claims {
        credential_version: None,
        sub: format!("{}:{}", subject_prefix, client_id),
        uid: None,
        principal_id: Some(principal_id.to_owned()),
        principal_type: Some("client".to_string()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        password_change_required: false,
        iss: config.jwt_issuer.clone(),
        aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
        scope: access_scope(subject_prefix, true),
        role: claim_role(subject_prefix, true),
        iat: now,
        exp: now + config.token_expiry_seconds,
        jti: utils::generate_jti(),
        token_type: "access".to_string(),
    };

    let refresh_claims = Claims {
        credential_version: None,
        sub: format!("{}:{}", subject_prefix, client_id),
        uid: None,
        principal_id: Some(principal_id.to_owned()),
        principal_type: Some("client".to_string()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        password_change_required: false,
        iss: config.jwt_issuer.clone(),
        aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
        scope: vec!["refresh".into()],
        // Refresh tokens are not authorization artifacts and never carry roles.
        role: Vec::new(),
        iat: now,
        exp: now + config.refresh_token_expiry_seconds,
        jti: utils::generate_jti(),
        token_type: "refresh".to_string(),
    };

    (access_claims, refresh_claims)
}
