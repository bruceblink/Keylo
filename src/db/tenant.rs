use anyhow::{bail, Result};
use sqlx::{Postgres, Transaction};

/// PostgreSQL transaction-local setting that carries a verified Tenant scope.
pub const TENANT_CONTEXT_SETTING: &str = "keylo.tenant_id";

/// Tenant ID created only after an active membership has been checked in the
/// same PostgreSQL transaction that will use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTenantId(String);

impl VerifiedTenantId {
    /// Return the stable ID for SQL predicates and audit fields.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Verify an active principal membership before a Tenant context can be set.
///
/// The caller may provide a client-selected candidate ID, but this function
/// only returns a `VerifiedTenantId` when the database confirms an active
/// Tenant and an active Organization membership inside the same transaction.
pub async fn verify_tenant_membership(
    transaction: &mut Transaction<'_, Postgres>,
    principal_id: &str,
    tenant_id: &str,
) -> Result<VerifiedTenantId> {
    let principal_id = principal_id.trim();
    let tenant_id = tenant_id.trim();
    if principal_id.is_empty() {
        bail!("tenant_context_principal_required");
    }
    if tenant_id.is_empty() {
        bail!("tenant_context_tenant_required");
    }

    let row = sqlx::query_as::<_, (String, bool)>(
        "SELECT status, EXISTS (
             SELECT 1
             FROM organizations AS organization
             INNER JOIN organization_memberships AS membership
                 ON membership.organization_id = organization.id
             WHERE organization.tenant_id = tenant.id
               AND membership.principal_id = $2
               AND membership.status = 'active'
         )
         FROM tenants AS tenant
         WHERE tenant.id = $1
         FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(principal_id)
    .fetch_optional(&mut **transaction)
    .await?;

    let Some((status, has_membership)) = row else {
        bail!("tenant_context_tenant_not_found");
    };
    if status != "active" {
        bail!("tenant_context_tenant_not_active");
    }
    if !has_membership {
        bail!("tenant_context_membership_required");
    }

    Ok(VerifiedTenantId(tenant_id.to_string()))
}

/// Set the verified Tenant ID for the current transaction only.
///
/// `SET LOCAL` is automatically cleared by PostgreSQL at COMMIT or ROLLBACK.
/// The private `VerifiedTenantId` constructor prevents this API from accepting
/// an unchecked request string.
pub async fn set_tenant_context(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &VerifiedTenantId,
) -> Result<()> {
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(TENANT_CONTEXT_SETTING)
        .bind(tenant_id.as_str())
        .execute(&mut **transaction)
        .await?;

    let current: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting($1, true), '')")
            .bind(TENANT_CONTEXT_SETTING)
            .fetch_one(&mut **transaction)
            .await?;
    if current.as_deref() != Some(tenant_id.as_str()) {
        bail!("tenant_context_set_failed");
    }
    Ok(())
}

/// Resolve an Organization to its stored Tenant and set that Tenant after
/// verifying the principal's active membership in the same transaction.
///
/// Callers pass an Organization selected by an existing API contract. The
/// Tenant ID is always read from the database, so a request cannot choose an
/// unrelated Tenant string. If a transaction already carries a different
/// verified Tenant, the operation fails closed.
pub async fn set_tenant_context_for_organization(
    transaction: &mut Transaction<'_, Postgres>,
    principal_id: &str,
    organization_id: &str,
) -> Result<VerifiedTenantId> {
    let tenant_id: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(&mut **transaction)
            .await?;
    let Some(tenant_id) = tenant_id else {
        bail!("tenant_context_organization_not_found");
    };

    let verified = verify_tenant_membership(transaction, principal_id, &tenant_id).await?;
    if let Some(current) = current_tenant_context(transaction).await? {
        if current != verified {
            bail!("tenant_context_scope_mismatch");
        }
    } else {
        set_tenant_context(transaction, &verified).await?;
    }
    Ok(verified)
}

/// Read and validate the current transaction-local Tenant context.
pub async fn current_tenant_context(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<Option<VerifiedTenantId>> {
    let Some(tenant_id) =
        sqlx::query_scalar::<_, Option<String>>("SELECT NULLIF(current_setting($1, true), '')")
            .bind(TENANT_CONTEXT_SETTING)
            .fetch_one(&mut **transaction)
            .await?
    else {
        return Ok(None);
    };

    let status =
        sqlx::query_scalar::<_, Option<String>>("SELECT status FROM tenants WHERE id = $1")
            .bind(&tenant_id)
            .fetch_one(&mut **transaction)
            .await?;
    match status.as_deref() {
        Some("active") => Ok(Some(VerifiedTenantId(tenant_id))),
        Some(_) => bail!("tenant_context_tenant_not_active"),
        None => bail!("tenant_context_tenant_not_found"),
    }
}

/// Require a valid Tenant context for a tenant-scoped database operation.
pub async fn require_tenant_context(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<VerifiedTenantId> {
    current_tenant_context(transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("tenant_context_required"))
}
