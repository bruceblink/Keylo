//! Read the product browser session against current native Keylo account state.

use super::browser::token_digest;
use anyhow::Result;
use sqlx::PgPool;

pub struct LiveSession {
    pub user_id: String,
    pub organization_id: Option<String>,
}

/// A token alone never grants access after expiry, account changes, or loss of
/// the selected organization. Global lookup is limited to the token digest;
/// subsequent organization operations must establish verified tenant scope.
pub async fn live_session(pool: &PgPool, token: &str) -> Result<Option<LiveSession>> {
    let mut tx = pool.begin().await?;
    crate::db::set_global_scope(&mut tx).await?;
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT session.user_id, session.organization_id
         FROM console_browser_sessions AS session
         INNER JOIN users AS account ON account.id = session.user_id
         INNER JOIN principals AS principal
             ON principal.principal_type = 'user' AND principal.ref_id = account.id
         LEFT JOIN organizations AS organization ON organization.id = session.organization_id
         LEFT JOIN tenants AS tenant ON tenant.id = session.tenant_id
         LEFT JOIN organization_memberships AS membership
             ON membership.organization_id = session.organization_id
            AND membership.principal_id = principal.id
         WHERE session.token_hash = $1 AND session.expires_at > NOW()
           AND account.active AND principal.active
           AND account.browser_auth_version = session.browser_auth_version
           AND (session.organization_id IS NULL OR
                (organization.status = 'active' AND tenant.status = 'active'
                 AND membership.status = 'active'))",
    )
    .bind(token_digest(token))
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(|(user_id, organization_id)| LiveSession {
        user_id,
        organization_id,
    }))
}
