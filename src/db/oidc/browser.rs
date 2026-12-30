use super::*;

/// Create an opaque browser session with a hash-only database representation.
pub async fn create_browser_session(
    pool: &PgPool,
    raw_session: &str,
    session: &OidcBrowserSession,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, &session.user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    sqlx::query(
        "INSERT INTO oidc_browser_sessions (id, session_hash, user_id, expires_at) VALUES ($1,$2,$3,to_timestamp($4))",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(browser_session_hash(raw_session))
    .bind(&session.user_id)
    .bind(session.expires_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Resolve an active browser cookie and touch it without extending its absolute expiry.
pub async fn resolve_browser_session(
    pool: &PgPool,
    raw_session: &str,
) -> Result<Option<OidcBrowserSession>> {
    let mut transaction = pool.begin().await?;
    // The cookie is the only locator available before its user is known. Use
    // explicit Global scope for that minimal lookup, then narrow the same
    // transaction to the user's verified Tenant before touching the row.
    crate::db::set_global_scope(&mut transaction).await?;
    let session_hash = browser_session_hash(raw_session);
    let user_id = sqlx::query_scalar::<_, String>(
        "SELECT user_id FROM oidc_browser_sessions
         WHERE session_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()",
    )
    .bind(&session_hash)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(user_id) = user_id else {
        transaction.commit().await?;
        return Ok(None);
    };
    if crate::db::set_tenant_context_for_user(&mut transaction, &user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let row = sqlx::query_as::<_, (String, i64)>(
        "UPDATE oidc_browser_sessions AS session
         SET last_seen_at = NOW()
         FROM users
         WHERE session.session_hash = $1
           AND session.revoked_at IS NULL
           AND session.expires_at > NOW()
           AND users.id = session.user_id
           AND users.active = TRUE
         RETURNING session.user_id, extract(epoch from session.expires_at)::bigint",
    )
    .bind(session_hash)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(|(user_id, expires_at)| OidcBrowserSession {
        user_id,
        expires_at,
    }))
}

/// Revoke a browser session by its opaque cookie value; callers never expose the stored hash.
pub async fn revoke_browser_session(pool: &PgPool, raw_session: &str) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    // Resolve the opaque cookie under explicit Global scope first. The stored
    // user ID then determines the Tenant scope used by the revocation write.
    crate::db::set_global_scope(&mut transaction).await?;
    let session_hash = browser_session_hash(raw_session);
    let user_id = sqlx::query_scalar::<_, String>(
        "SELECT user_id FROM oidc_browser_sessions
         WHERE session_hash = $1 AND revoked_at IS NULL",
    )
    .bind(&session_hash)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(user_id) = user_id {
        if crate::db::set_tenant_context_for_user(&mut transaction, &user_id)
            .await?
            .is_none()
        {
            crate::db::set_global_scope(&mut transaction).await?;
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let result = sqlx::query(
        "UPDATE oidc_browser_sessions SET revoked_at = NOW() WHERE session_hash = $1 AND revoked_at IS NULL",
    )
    .bind(session_hash)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}
