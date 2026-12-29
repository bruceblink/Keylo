//! Resolve verified identity scopes and public callback sources.

use super::*;

/// Start an identity-source transaction with an explicit Tenant or Global scope.
/// A Tenant scope always uses the verified active membership supplied by the caller.
pub(super) async fn begin_identity_scope_transaction<'a>(
    pool: &'a PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    // Resolve organization metadata from an explicit Global scope first. The
    // helper may then narrow the same transaction to the verified Tenant.
    crate::db::set_global_scope(&mut transaction).await?;
    if let Some(organization_id) = organization_id {
        let principal_id = principal_id
            .ok_or_else(|| anyhow::anyhow!("identity_source_tenant_scope_requires_principal"))?;
        crate::db::set_tenant_context_for_organization(
            &mut transaction,
            principal_id,
            organization_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    Ok(transaction)
}

/// Start a transaction anchored to the active identity source's Tenant.
///
/// Public OIDC callbacks do not have an authenticated Keylo principal yet.
/// The source itself is the trusted boundary for this short onboarding step,
/// so the organization and Tenant are checked before any mapping or membership
/// write is performed.
pub(super) async fn begin_identity_source_public_scope_transaction<'a>(
    pool: &'a PgPool,
    source: &IdentitySource,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source_is_active: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM identity_sources
            WHERE id = $1
              AND active = TRUE
              AND source_type = 'oidc_upstream'
              AND organization_id IS NOT DISTINCT FROM $2
        )",
    )
    .bind(&source.id)
    .bind(source.organization_id.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    if !source_is_active {
        anyhow::bail!("identity_source_not_active");
    }
    match source.organization_id.as_deref() {
        Some(organization_id) => {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
        None => crate::db::set_global_scope(&mut transaction).await?,
    }
    Ok(transaction)
}

/// Start a scope for a user-owned identity operation. A user with one active
/// Tenant uses that verified membership; a platform-only user uses Global.
pub(super) async fn begin_user_identity_scope_transaction<'a>(
    pool: &'a PgPool,
    user_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    Ok(transaction)
}

/// Enforce the closed user-class and organization-strategy combinations.
fn validate_policy_values(
    allowed_user_class: &str,
    organization_strategy: &str,
    organization_id: Option<&str>,
) -> Result<()> {
    if !matches!(
        allowed_user_class,
        IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER | IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE
    ) {
        anyhow::bail!("identity_source_allowed_user_class_invalid");
    }
    match organization_strategy {
        IDENTITY_SOURCE_ORGANIZATION_STRATEGY_NONE if organization_id.is_none() => Ok(()),
        IDENTITY_SOURCE_ORGANIZATION_STRATEGY_FIXED if organization_id.is_some() => Ok(()),
        _ => anyhow::bail!("identity_source_organization_policy_invalid"),
    }
}

/// Validate a fixed source against a live organization before persisting policy.
pub(super) async fn validate_fixed_organization(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    allowed_user_class: &str,
    organization_strategy: &str,
    organization_id: Option<&str>,
) -> Result<()> {
    validate_policy_values(allowed_user_class, organization_strategy, organization_id)?;
    let Some(organization_id) = organization_id else {
        return Ok(());
    };
    let row = sqlx::query("SELECT kind, status FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(organization_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("identity_source_organization_not_found"))?;
    let kind: String = sqlx::Row::get(&row, "kind");
    let status: String = sqlx::Row::get(&row, "status");
    if status != "active" {
        anyhow::bail!("identity_source_organization_not_active");
    }
    if allowed_user_class == IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER && kind != "customer" {
        anyhow::bail!("identity_source_external_customer_requires_customer_organization");
    }
    if allowed_user_class == IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE && kind != "internal" {
        anyhow::bail!("identity_source_internal_employee_requires_internal_organization");
    }
    Ok(())
}

/// Find an active identity source by its stable public name.
pub async fn get_active_identity_source_by_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping, jit_enabled, auto_link_enabled, active, allowed_user_class, organization_strategy, organization_id, created_at, updated_at FROM identity_sources WHERE name = $1 AND active = TRUE",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(source) = source.as_ref() {
        if let Some(organization_id) = source.organization_id.as_deref() {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
    }
    transaction.commit().await?;
    Ok(source)
}

/// Resolve one active upstream source for a public browser redirect while
/// binding the read to the source's active Tenant or explicit Global scope.
pub async fn get_active_identity_source_by_name_public(
    pool: &PgPool,
    name: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping,
                jit_enabled, auto_link_enabled, active, allowed_user_class,
                organization_strategy, organization_id, created_at, updated_at
         FROM identity_sources
         WHERE name = $1 AND active = TRUE AND source_type = 'oidc_upstream'",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(source) = source.as_ref() {
        match source.organization_id.as_deref() {
            Some(organization_id) => {
                crate::db::set_public_tenant_context_for_organization(
                    &mut transaction,
                    organization_id,
                )
                .await?;
            }
            None => crate::db::set_global_scope(&mut transaction).await?,
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    transaction.commit().await?;
    Ok(source)
}

/// Resolve an upstream source for a consumed public callback transaction.
/// The source row establishes the Tenant/Global scope before it is returned.
pub async fn get_identity_source_for_public_callback(
    pool: &PgPool,
    source_id: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping,
                jit_enabled, auto_link_enabled, active, allowed_user_class,
                organization_strategy, organization_id, created_at, updated_at
         FROM identity_sources
         WHERE id = $1 AND active = TRUE AND source_type = 'oidc_upstream'",
    )
    .bind(source_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(source) = source else {
        transaction.commit().await?;
        return Ok(None);
    };
    match source.organization_id.as_deref() {
        Some(organization_id) => {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
        None => crate::db::set_global_scope(&mut transaction).await?,
    }
    transaction.commit().await?;
    Ok(Some(source))
}
