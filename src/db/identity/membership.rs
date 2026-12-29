//! Resolve and create memberships authorized by an identity source.

use super::*;

/// Create the active membership explicitly authorized by a fixed identity-source policy.
pub async fn ensure_identity_source_membership(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<()> {
    ensure_identity_source_membership_scoped(pool, source, user_id).await
}

/// Create a fixed source membership inside the source's verified Tenant scope.
pub async fn ensure_identity_source_membership_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<()> {
    let Some(organization_id) = source.organization_id.as_deref() else {
        return Ok(());
    };
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let principal_id: String = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("identity_source_user_principal_not_found"))?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM organization_memberships
            WHERE organization_id = $1 AND principal_id = $2
        )",
    )
    .bind(organization_id)
    .bind(&principal_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        sqlx::query(
            "INSERT INTO organization_memberships
                 (organization_id, principal_id, status, joined_at, invited_by, updated_at)
             VALUES ($1, $2, 'active', NOW(), $3, NOW())",
        )
        .bind(organization_id)
        .bind(&principal_id)
        .bind(format!("identity_source:{}", source.id))
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Return a fixed source's organization only when the user's membership is live.
pub async fn identity_source_login_organization(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<Option<String>> {
    identity_source_login_organization_scoped(pool, source, user_id).await
}

/// Return a fixed source organization only after checking the user's live membership
/// inside the source Tenant scope.
pub async fn identity_source_login_organization_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<Option<String>> {
    let Some(organization_id) = source.organization_id.as_deref() else {
        return Ok(None);
    };
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let principal_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let result = if let Some(principal_id) = principal_id {
        sqlx::query_scalar(
            "SELECT organization_id FROM organization_memberships
             WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'",
        )
        .bind(organization_id)
        .bind(principal_id)
        .fetch_optional(&mut *transaction)
        .await?
    } else {
        None
    };
    transaction.commit().await?;
    Ok(result)
}
