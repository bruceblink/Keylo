//! Read and change external identity links within their verified scope.

use super::*;

/// List only the upstream OIDC sources associated with a user, without exposing credentials.
pub async fn list_linked_oidc_identity_sources(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<LinkedOidcIdentitySource>> {
    list_linked_oidc_identity_sources_scoped(pool, user_id).await
}

/// List linked upstream sources inside the user's verified Tenant scope.
/// A user without an active membership remains in explicit Global scope so
/// platform-scoped links retain the existing behavior without leaking a
/// transaction-local setting into the pool.
pub async fn list_linked_oidc_identity_sources_scoped(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<LinkedOidcIdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let sources = sqlx::query_as::<_, LinkedOidcIdentitySource>(
        r#"
        SELECT source.id AS source_id, source.name, source.display_name,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN identity_sources AS source
            ON mapping.provider = CONCAT('oidc_upstream:', source.id)
        WHERE mapping.user_id = $1 AND source.source_type = 'oidc_upstream'
        ORDER BY mapping.created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(sources)
}

/// List local users linked to one upstream source without returning external subject values.
pub async fn list_oidc_identity_source_links(
    pool: &PgPool,
    source_id: &str,
) -> Result<Vec<OidcIdentitySourceLink>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let organization_id: Option<String> = sqlx::query_scalar(
        "SELECT organization_id FROM identity_sources
         WHERE id = $1 AND source_type = 'oidc_upstream'",
    )
    .bind(source_id)
    .fetch_optional(&mut *transaction)
    .await?
    .flatten();
    if let Some(organization_id) = organization_id {
        crate::db::set_public_tenant_context_for_organization(&mut transaction, &organization_id)
            .await?;
    }
    let links = sqlx::query_as::<_, OidcIdentitySourceLink>(
        r#"
        SELECT user_record.id AS user_id,
               user_record.username,
               user_record.email,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN users AS user_record ON user_record.id = mapping.user_id
        WHERE mapping.provider = CONCAT('oidc_upstream:', $1)
        ORDER BY mapping.created_at DESC, user_record.id
        "#,
    )
    .bind(source_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(links)
}

/// List users linked to one source after checking the administrator's scope.
pub async fn list_oidc_identity_source_links_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    source_id: &str,
) -> Result<Vec<OidcIdentitySourceLink>> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let links = sqlx::query_as::<_, OidcIdentitySourceLink>(
        r#"
        SELECT user_record.id AS user_id,
               user_record.username,
               user_record.email,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN users AS user_record ON user_record.id = mapping.user_id
        INNER JOIN identity_sources AS source
            ON source.id = $1
           AND mapping.provider = CONCAT('oidc_upstream:', source.id)
        WHERE ($2::text IS NULL OR source.organization_id = $2)
        ORDER BY mapping.created_at DESC, user_record.id
        "#,
    )
    .bind(source_id)
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(links)
}

/// Remove one linked source inside a verified Tenant or Global transaction.
/// The last-login-method guard matches the existing user-domain operation;
/// this wrapper only adds the database scope and connection-pool boundary.
pub async fn unlink_external_user_mapping_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    provider: &str,
    user_id: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    transaction.commit().await?;
    Ok(result)
}

/// Remove one external identity, revoke sessions issued by that identity source,
/// and record the security event in the same verified Tenant/Global transaction.
pub async fn unlink_external_user_mapping_and_revoke_sessions_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    provider: &str,
    user_id: &str,
    audit: ExternalIdentityUnlinkAudit<'_>,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    if result != crate::db::ExternalUserMappingUnlinkResult::Unlinked {
        transaction.commit().await?;
        return Ok(result);
    }

    let principal_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let revoked_sessions = if let Some(principal_id) = principal_id {
        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = COALESCE(revoked_at, NOW()),
                 revoke_reason = COALESCE(revoke_reason, $3)
             WHERE principal_id = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(principal_id)
        .bind(provider)
        .bind(audit.revoke_reason)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
    } else {
        0
    };
    let detail = match audit.audit_detail {
        Some(detail) => format!("{}; revoked_refresh_sessions={revoked_sessions}", detail),
        None => format!("revoked_refresh_sessions={revoked_sessions}"),
    };
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(audit.audit_event)
    .bind(audit.audit_actor)
    .bind(detail)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result)
}

/// Apply the last-login-method guard and remove one external mapping.
async fn unlink_external_user_mapping_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    provider: &str,
    user_id: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let user = sqlx::query(
        "SELECT password_hash IS NOT NULL AS has_password FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(user) = user else {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::NotFound);
    };
    let mapping_exists = sqlx::query(
        "SELECT 1 FROM external_user_mappings WHERE provider = $1 AND user_id = $2 LIMIT 1",
    )
    .bind(provider)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .is_some();
    if !mapping_exists {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::NotFound);
    }

    let has_password: bool = user.get("has_password");
    let has_other_external_mapping = sqlx::query(
        "SELECT 1 FROM external_user_mappings WHERE user_id = $1 AND provider <> $2 LIMIT 1",
    )
    .bind(user_id)
    .bind(provider)
    .fetch_optional(&mut **transaction)
    .await?
    .is_some();
    let has_oauth_account =
        sqlx::query("SELECT 1 FROM user_oauth_accounts WHERE user_id = $1 LIMIT 1")
            .bind(user_id)
            .fetch_optional(&mut **transaction)
            .await?
            .is_some();
    if !has_password && !has_other_external_mapping && !has_oauth_account {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::LastLoginMethod);
    }

    sqlx::query("DELETE FROM external_user_mappings WHERE provider = $1 AND user_id = $2")
        .bind(provider)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    Ok(crate::db::ExternalUserMappingUnlinkResult::Unlinked)
}

/// Remove one linked source for the current user after deriving its scope from
/// active memberships. The client cannot select a Tenant identifier here.
pub async fn unlink_external_user_mapping_for_user_scoped(
    pool: &PgPool,
    user_id: &str,
    provider: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction = begin_user_identity_scope_transaction(pool, user_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    transaction.commit().await?;
    Ok(result)
}

/// Load one external mapping inside the identity source's verified Tenant or Global scope.
pub async fn get_external_user_mapping_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
) -> Result<Option<crate::db::ExternalUserMapping>> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let external_subject_hash = crate::db::external_subject_hash(external_user_id);
    let row = sqlx::query(
        "SELECT user_id, metadata FROM external_user_mappings
         WHERE provider = $1 AND external_user_id = $2",
    )
    .bind(provider)
    .bind(external_subject_hash)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(|row| crate::db::ExternalUserMapping {
        user_id: row.get("user_id"),
        metadata: row.get("metadata"),
    }))
}

/// Create one immutable external mapping in the identity source's scope.
pub async fn create_external_user_mapping_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
    user_id: &str,
    metadata: Option<&Value>,
) -> Result<()> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    sqlx::query(
        "INSERT INTO external_user_mappings
             (id, provider, external_user_id, user_id, metadata, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(provider)
    .bind(crate::db::external_subject_hash(external_user_id))
    .bind(user_id)
    .bind(metadata)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Update observed email metadata without changing the immutable subject binding.
pub async fn update_external_user_mapping_email_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
    user_id: &str,
    metadata: &Value,
) -> Result<bool> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let result = sqlx::query(
        "UPDATE external_user_mappings
         SET metadata = $4, updated_at = NOW()
         WHERE provider = $1 AND external_user_id = $2 AND user_id = $3
           AND metadata IS DISTINCT FROM $4",
    )
    .bind(provider)
    .bind(crate::db::external_subject_hash(external_user_id))
    .bind(user_id)
    .bind(metadata)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}
