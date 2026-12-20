use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{TenantSelfServiceProfile, TenantSelfServiceUpdateRequest};

fn normalize_tenant_name(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("tenant_self_service_name_required");
    }
    if value.len() > 120 || value.chars().any(char::is_control) {
        bail!("tenant_self_service_name_invalid");
    }
    Ok(value.to_owned())
}

async fn load_profile(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<TenantSelfServiceProfile> {
    sqlx::query_as::<_, TenantSelfServiceProfile>(
        "SELECT tenant.id, tenant.slug, tenant.name, tenant.status,
                tenant.created_at, tenant.updated_at
         FROM tenants AS tenant
         INNER JOIN organizations AS organization
             ON organization.tenant_id = tenant.id
         WHERE organization.id = $1
         FOR SHARE",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("tenant_self_service_not_found"))
}

/// Read the Tenant profile after verifying the caller's active membership.
/// The Tenant scope is derived from the stored Organization mapping.
pub async fn get_tenant_self_service_profile(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
) -> Result<TenantSelfServiceProfile> {
    let mut transaction = pool.begin().await?;
    crate::db::set_tenant_context_for_organization(&mut transaction, principal_id, organization_id)
        .await?;
    let profile = load_profile(&mut transaction, organization_id).await?;
    transaction.commit().await?;
    Ok(profile)
}

/// Update only the Tenant display name under a locked owner/admin membership.
/// Identity, status and future entitlement fields remain platform controlled.
pub async fn update_tenant_self_service_profile(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    request: &TenantSelfServiceUpdateRequest,
) -> Result<TenantSelfServiceProfile> {
    let name = normalize_tenant_name(&request.name)?;
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        principal_id,
    )
    .await?;
    let previous = load_profile(&mut transaction, organization_id).await?;
    let profile = sqlx::query_as::<_, TenantSelfServiceProfile>(
        "UPDATE tenants
         SET name = $2, updated_at = NOW()
         WHERE id = $1
         RETURNING id, slug, name, status, created_at, updated_at",
    )
    .bind(&previous.id)
    .bind(&name)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind("tenant.self_service.updated")
    .bind(principal_id)
    .bind(format!(
        "tenant_id={};organization_id={};status={}",
        profile.id, organization_id, profile.status
    ))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(profile)
}
