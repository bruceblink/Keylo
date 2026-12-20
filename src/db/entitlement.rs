use anyhow::{bail, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    is_valid_entitlement_status, CreateTenantEntitlementForOrganizationRequest,
    CreateTenantEntitlementRequest, TenantEntitlement, TenantEntitlementListQuery,
    UpdateTenantEntitlementRequest, ENTITLEMENT_STATUS_ACTIVE, ENTITLEMENT_STATUS_EXPIRED,
};

const SELECT_ENTITLEMENT: &str = "SELECT id, tenant_id, entitlement_key,
    CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()
         THEN 'expired' ELSE status END AS status,
    expires_at, created_by, created_at, updated_at
    FROM tenant_entitlements";

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn normalize_entitlement_key(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 120
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
        || !value.as_bytes()[0].is_ascii_alphanumeric()
    {
        bail!("entitlement_key_invalid");
    }
    Ok(value.to_owned())
}

fn parse_expiry(value: Option<&str>) -> Result<Option<NaiveDateTime>> {
    let Some(value) = value else { return Ok(None) };
    let parsed = DateTime::parse_from_rfc3339(value.trim())
        .map_err(|_| anyhow::anyhow!("entitlement_expiry_invalid"))?
        .with_timezone(&Utc)
        .naive_utc();
    Ok(Some(parsed))
}

fn effective_status(status: &str, expires_at: Option<NaiveDateTime>) -> &str {
    if status == ENTITLEMENT_STATUS_ACTIVE
        && expires_at.is_some_and(|expiry| expiry <= Utc::now().naive_utc())
    {
        ENTITLEMENT_STATUS_EXPIRED
    } else {
        status
    }
}

async fn insert_entitlement_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: &str,
    entitlement: &TenantEntitlement,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(format!(
        "entitlement_id={};tenant_id={};key={};status={}",
        entitlement.id, entitlement.tenant_id, entitlement.entitlement_key, entitlement.status
    ))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub async fn list_tenant_entitlements(
    pool: &PgPool,
    query: &TenantEntitlementListQuery,
) -> Result<Vec<TenantEntitlement>> {
    if let Some(status) = query.status.as_deref() {
        if !is_valid_entitlement_status(status) {
            bail!("entitlement_status_invalid");
        }
    }
    let mut transaction = global_transaction(pool).await?;
    let rows = sqlx::query_as::<_, TenantEntitlement>(sqlx::AssertSqlSafe(format!(
        "{SELECT_ENTITLEMENT}
         WHERE ($1::TEXT IS NULL OR tenant_id = $1)
           AND ($2::TEXT IS NULL OR status = $2
                OR ($2 = 'expired' AND status = 'active' AND expires_at <= NOW()))
         ORDER BY entitlement_key, id"
    )))
    .bind(query.tenant_id.as_deref())
    .bind(query.status.as_deref())
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

pub async fn get_tenant_entitlement(
    pool: &PgPool,
    entitlement_id: &str,
) -> Result<Option<TenantEntitlement>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TenantEntitlement>(sqlx::AssertSqlSafe(format!(
        "{SELECT_ENTITLEMENT} WHERE id = $1"
    )))
    .bind(entitlement_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn create_tenant_entitlement(
    pool: &PgPool,
    request: &CreateTenantEntitlementRequest,
    actor: &str,
) -> Result<TenantEntitlement> {
    let mut transaction = global_transaction(pool).await?;
    let tenant_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM tenants WHERE id = $1 FOR SHARE")
            .bind(request.tenant_id.trim())
            .fetch_optional(&mut *transaction)
            .await?;
    if tenant_status.as_deref() != Some("active") {
        bail!("entitlement_tenant_not_active");
    }
    let entitlement = create_entitlement_in_transaction(
        &mut transaction,
        request.tenant_id.trim(),
        request,
        actor,
    )
    .await?;
    insert_entitlement_audit(&mut transaction, "entitlement.created", actor, &entitlement).await?;
    transaction.commit().await?;
    Ok(entitlement)
}

async fn create_entitlement_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    request: &CreateTenantEntitlementRequest,
    actor: &str,
) -> Result<TenantEntitlement> {
    let key = normalize_entitlement_key(&request.entitlement_key)?;
    let expires_at = parse_expiry(request.expires_at.as_deref())?;
    let stored_status = if expires_at.is_some_and(|expiry| expiry <= Utc::now().naive_utc()) {
        ENTITLEMENT_STATUS_EXPIRED
    } else {
        ENTITLEMENT_STATUS_ACTIVE
    };
    let entitlement = sqlx::query_as::<_, TenantEntitlement>(
        "INSERT INTO tenant_entitlements
            (id, tenant_id, entitlement_key, status, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, tenant_id, entitlement_key, status, expires_at,
                   created_by, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(&key)
    .bind(stored_status)
    .bind(expires_at)
    .bind(actor)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(entitlement)
}

/// Create an entitlement after locking the caller's active organization manager
/// membership. The Tenant ID is read from the organization row and never from
/// the request body.
pub async fn create_tenant_entitlement_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    request: &CreateTenantEntitlementForOrganizationRequest,
    actor: &str,
) -> Result<TenantEntitlement> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        principal_id,
    )
    .await?;
    let (tenant_id, tenant_status): (String, String) = sqlx::query_as(
        "SELECT tenant.id, tenant.status
         FROM tenants AS tenant
         INNER JOIN organizations AS organization ON organization.tenant_id = tenant.id
         WHERE organization.id = $1
         FOR SHARE",
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("organization_not_found"))?;
    if tenant_status != "active" {
        bail!("entitlement_tenant_not_active");
    }
    let input = CreateTenantEntitlementRequest {
        tenant_id,
        entitlement_key: request.entitlement_key.clone(),
        expires_at: request.expires_at.clone(),
    };
    let entitlement =
        create_entitlement_in_transaction(&mut transaction, &input.tenant_id, &input, actor)
            .await?;
    insert_entitlement_audit(&mut transaction, "entitlement.created", actor, &entitlement).await?;
    transaction.commit().await?;
    Ok(entitlement)
}

pub async fn update_tenant_entitlement(
    pool: &PgPool,
    entitlement_id: &str,
    request: &UpdateTenantEntitlementRequest,
    actor: &str,
) -> Result<Option<TenantEntitlement>> {
    let mut transaction = global_transaction(pool).await?;
    let entitlement =
        update_entitlement_in_transaction(&mut transaction, entitlement_id, None, request, actor)
            .await?;
    transaction.commit().await?;
    Ok(entitlement)
}

async fn update_entitlement_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    entitlement_id: &str,
    tenant_id: Option<&str>,
    request: &UpdateTenantEntitlementRequest,
    actor: &str,
) -> Result<Option<TenantEntitlement>> {
    if let Some(status) = request.status.as_deref() {
        if !is_valid_entitlement_status(status) {
            bail!("entitlement_status_invalid");
        }
    }
    let expires_at = parse_expiry(request.expires_at.as_deref())?;
    let current = sqlx::query_as::<_, TenantEntitlement>(sqlx::AssertSqlSafe(format!(
        "{SELECT_ENTITLEMENT}
         WHERE id = $1 AND ($2::TEXT IS NULL OR tenant_id = $2)
         FOR UPDATE"
    )))
    .bind(entitlement_id)
    .bind(tenant_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(current) = current else {
        return Ok(None);
    };
    let next_status = request.status.as_deref().unwrap_or(current.status.as_str());
    let next_expiry = request.expires_at.is_some().then_some(expires_at).flatten();
    if next_status == ENTITLEMENT_STATUS_ACTIVE
        && next_expiry
            .or(current.expires_at)
            .is_some_and(|expiry| expiry <= Utc::now().naive_utc())
    {
        bail!("entitlement_active_requires_future_expiry");
    }
    let entitlement = sqlx::query_as::<_, TenantEntitlement>(
        "UPDATE tenant_entitlements
         SET status = $2,
             expires_at = CASE WHEN $3::BOOLEAN THEN $4 ELSE expires_at END,
             updated_at = NOW()
         WHERE id = $1 AND ($5::TEXT IS NULL OR tenant_id = $5)
         RETURNING id, tenant_id, entitlement_key, status, expires_at,
                   created_by, created_at, updated_at",
    )
    .bind(entitlement_id)
    .bind(next_status)
    .bind(request.expires_at.is_some())
    .bind(expires_at)
    .bind(tenant_id)
    .fetch_one(&mut **transaction)
    .await?;
    let event = if effective_status(&current.status, current.expires_at)
        != effective_status(&entitlement.status, entitlement.expires_at)
    {
        "entitlement.status_changed"
    } else {
        "entitlement.updated"
    };
    insert_entitlement_audit(&mut *transaction, event, actor, &entitlement).await?;
    Ok(Some(entitlement))
}

/// Update an entitlement after locking the caller's active organization
/// manager membership. The row must belong to that manager's Tenant.
pub async fn update_tenant_entitlement_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    entitlement_id: &str,
    request: &UpdateTenantEntitlementRequest,
    actor: &str,
) -> Result<Option<TenantEntitlement>> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        principal_id,
    )
    .await?;
    let tenant_id: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let Some(tenant_id) = tenant_id else {
        transaction.commit().await?;
        return Ok(None);
    };
    let entitlement = update_entitlement_in_transaction(
        &mut transaction,
        entitlement_id,
        Some(&tenant_id),
        request,
        actor,
    )
    .await?;
    transaction.commit().await?;
    Ok(entitlement)
}

pub async fn list_tenant_entitlements_for_organization(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
) -> Result<Vec<TenantEntitlement>> {
    let mut transaction = pool.begin().await?;
    let tenant_id = crate::db::set_tenant_context_for_organization(
        &mut transaction,
        principal_id,
        organization_id,
    )
    .await?;
    let rows = sqlx::query_as::<_, TenantEntitlement>(
        "SELECT id, tenant_id, entitlement_key,
                CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()
                     THEN 'expired' ELSE status END AS status,
                expires_at, created_by, created_at, updated_at
         FROM tenant_entitlements
         WHERE tenant_id = $1
         ORDER BY entitlement_key, id",
    )
    .bind(tenant_id.as_str())
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}
