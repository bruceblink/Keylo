use anyhow::{bail, Result};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;

/// PostgreSQL transaction-local setting that carries a verified Tenant scope.
pub const TENANT_CONTEXT_SETTING: &str = "keylo.tenant_id";
/// PostgreSQL transaction-local setting that selects tenant or explicit global scope.
pub const SCOPE_CONTEXT_SETTING: &str = "keylo.scope";
pub const TENANT_SCOPE_VALUE: &str = "tenant";
pub const GLOBAL_SCOPE_VALUE: &str = "global";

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

/// Scope selected for one explicit database transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedTenantScope {
    Tenant(VerifiedTenantId),
    Global,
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
        .bind(SCOPE_CONTEXT_SETTING)
        .bind(TENANT_SCOPE_VALUE)
        .execute(&mut **transaction)
        .await?;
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

/// Select the explicit global scope for one transaction.
///
/// Global scope is required for platform NULL rows. It is never inferred from
/// a missing Tenant context, so a missing or forgotten scope remains denied.
pub async fn set_global_scope(transaction: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(SCOPE_CONTEXT_SETTING)
        .bind(GLOBAL_SCOPE_VALUE)
        .execute(&mut **transaction)
        .await?;
    sqlx::query("SELECT set_config($1, '', true)")
        .bind(TENANT_CONTEXT_SETTING)
        .execute(&mut **transaction)
        .await?;
    let current: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting($1, true), '')")
            .bind(SCOPE_CONTEXT_SETTING)
            .fetch_one(&mut **transaction)
            .await?;
    if current.as_deref() != Some(GLOBAL_SCOPE_VALUE) {
        bail!("global_scope_set_failed");
    }
    Ok(())
}

/// Read the explicit transaction scope. No setting means no usable scope.
pub async fn current_tenant_scope(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<Option<VerifiedTenantScope>> {
    let scope: Option<String> = sqlx::query_scalar("SELECT NULLIF(current_setting($1, true), '')")
        .bind(SCOPE_CONTEXT_SETTING)
        .fetch_one(&mut **transaction)
        .await?;
    match scope.as_deref() {
        Some(GLOBAL_SCOPE_VALUE) => Ok(Some(VerifiedTenantScope::Global)),
        Some(TENANT_SCOPE_VALUE) | None => Ok(current_tenant_context(transaction)
            .await?
            .map(VerifiedTenantScope::Tenant)),
        Some(value) => bail!("unknown_tenant_scope:{value}"),
    }
}

/// Require an explicit global scope for platform rows.
pub async fn require_global_scope(transaction: &mut Transaction<'_, Postgres>) -> Result<()> {
    match current_tenant_scope(transaction).await? {
        Some(VerifiedTenantScope::Global) => Ok(()),
        Some(VerifiedTenantScope::Tenant(_)) => bail!("global_scope_required"),
        None => bail!("database_scope_required"),
    }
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

/// Set the Tenant context for a user when its active memberships identify one
/// Tenant. A user with no active membership remains platform-scoped; a user
/// with memberships in multiple Tenants must select a Tenant explicitly in a
/// later request flow and is rejected by this unqualified helper.
pub async fn set_tenant_context_for_user(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Option<VerifiedTenantId>> {
    let rows = sqlx::query_as::<_, (String, String, String)>(
        "SELECT principal.id, organization.id, organization.tenant_id
         FROM users AS user_account
         INNER JOIN principals AS principal
             ON principal.principal_type = 'user'
            AND principal.ref_id = user_account.id
            AND principal.active = TRUE
         INNER JOIN organization_memberships AS membership
             ON membership.principal_id = principal.id
            AND membership.status = 'active'
         INNER JOIN organizations AS organization
             ON organization.id = membership.organization_id
            AND organization.status = 'active'
         WHERE user_account.id = $1
           AND user_account.active = TRUE",
    )
    .bind(user_id)
    .fetch_all(&mut **transaction)
    .await?;
    let mut tenants = BTreeMap::new();
    for (principal_id, organization_id, tenant_id) in rows {
        tenants
            .entry(tenant_id)
            .or_insert((principal_id, organization_id));
    }
    if tenants.len() > 1 {
        bail!("tenant_context_user_ambiguous");
    }
    let Some((tenant_id, (principal_id, organization_id))) = tenants.into_iter().next() else {
        return Ok(None);
    };
    let verified =
        set_tenant_context_for_organization(transaction, &principal_id, &organization_id).await?;
    if verified.as_str() != tenant_id {
        bail!("tenant_context_user_scope_mismatch");
    }
    Ok(Some(verified))
}

/// Set the Tenant context when an actor value resolves to one active Tenant.
/// Unknown actors remain platform-scoped because an audit event may be emitted
/// before authentication or by a global platform client.
pub async fn set_tenant_context_for_actor(
    transaction: &mut Transaction<'_, Postgres>,
    actor: Option<&str>,
) -> Result<Option<VerifiedTenantId>> {
    let Some(actor) = actor.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let rows = sqlx::query_as::<_, (String, String, String)>(
        "SELECT principal.id, organization.id, organization.tenant_id
         FROM principals AS principal
         INNER JOIN organization_memberships AS membership
             ON membership.principal_id = principal.id
            AND membership.status = 'active'
         INNER JOIN organizations AS organization
             ON organization.id = membership.organization_id
            AND organization.status = 'active'
         WHERE principal.id = $1
            OR principal.subject = $1
            OR principal.ref_id = $1",
    )
    .bind(actor)
    .fetch_all(&mut **transaction)
    .await?;
    let mut tenants = BTreeMap::new();
    for (principal_id, organization_id, tenant_id) in rows {
        tenants
            .entry(tenant_id)
            .or_insert((principal_id, organization_id));
    }
    if tenants.len() > 1 {
        bail!("tenant_context_actor_ambiguous");
    }
    let Some((tenant_id, (principal_id, organization_id))) = tenants.into_iter().next() else {
        return Ok(None);
    };
    let verified =
        set_tenant_context_for_organization(transaction, &principal_id, &organization_id).await?;
    if verified.as_str() != tenant_id {
        bail!("tenant_context_actor_scope_mismatch");
    }
    Ok(Some(verified))
}

/// Set Tenant context for an organization only when the principal is an active
/// member. This keeps denied authorization audit rows recordable while still
/// binding successful writes to the verified transaction context.
pub async fn set_tenant_context_for_organization_if_member(
    transaction: &mut Transaction<'_, Postgres>,
    principal_id: Option<&str>,
    organization_id: &str,
) -> Result<Option<VerifiedTenantId>> {
    let Some(principal_id) = principal_id else {
        return Ok(None);
    };
    let has_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM organizations AS organization
             INNER JOIN organization_memberships AS membership
                 ON membership.organization_id = organization.id
             WHERE organization.id = $1
               AND organization.status = 'active'
               AND membership.principal_id = $2
               AND membership.status = 'active'
         )",
    )
    .bind(organization_id)
    .bind(principal_id)
    .fetch_one(&mut **transaction)
    .await?;
    if !has_membership {
        return Ok(None);
    }
    Ok(Some(
        set_tenant_context_for_organization(transaction, principal_id, organization_id).await?,
    ))
}

/// Read and validate the current transaction-local Tenant context.
pub async fn current_tenant_context(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<Option<VerifiedTenantId>> {
    let scope: Option<String> = sqlx::query_scalar("SELECT NULLIF(current_setting($1, true), '')")
        .bind(SCOPE_CONTEXT_SETTING)
        .fetch_one(&mut **transaction)
        .await?;
    if scope.as_deref() == Some(GLOBAL_SCOPE_VALUE) {
        return Ok(None);
    }
    if let Some(scope) = scope.as_deref() {
        if scope != TENANT_SCOPE_VALUE {
            bail!("unknown_tenant_scope:{scope}");
        }
    }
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
