use anyhow::{bail, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    is_valid_quota_status, CreateTenantQuotaForOrganizationRequest, CreateTenantQuotaRequest,
    QuotaOperationRequest, TenantQuota, TenantQuotaListQuery, UpdateTenantQuotaRequest,
    QUOTA_STATUS_ACTIVE, QUOTA_STATUS_EXPIRED,
};

const SELECT_QUOTA: &str = "SELECT id, tenant_id, quota_key, limit_value, used_value,
    CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()
         THEN 'expired' ELSE status END AS status,
    expires_at, created_by, created_at, updated_at
    FROM tenant_quotas";

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn normalize_quota_key(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 120
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
        || !value.as_bytes()[0].is_ascii_alphanumeric()
    {
        bail!("quota_key_invalid");
    }
    Ok(value.to_owned())
}

fn validate_limit(value: i64) -> Result<()> {
    if value <= 0 {
        bail!("quota_limit_invalid");
    }
    Ok(())
}

fn validate_amount(value: i64) -> Result<()> {
    if value <= 0 {
        bail!("quota_amount_invalid");
    }
    Ok(())
}

fn parse_expiry(value: Option<&str>) -> Result<Option<NaiveDateTime>> {
    let Some(value) = value else { return Ok(None) };
    let parsed = DateTime::parse_from_rfc3339(value.trim())
        .map_err(|_| anyhow::anyhow!("quota_expiry_invalid"))?
        .with_timezone(&Utc)
        .naive_utc();
    Ok(Some(parsed))
}

fn effective_status(status: &str, expires_at: Option<NaiveDateTime>) -> &str {
    if status == QUOTA_STATUS_ACTIVE
        && expires_at.is_some_and(|expiry| expiry <= Utc::now().naive_utc())
    {
        QUOTA_STATUS_EXPIRED
    } else {
        status
    }
}

async fn insert_quota_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: &str,
    quota: &TenantQuota,
    amount: Option<i64>,
) -> Result<()> {
    let amount_detail = amount.map_or_else(String::new, |value| format!(";amount={value}"));
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(format!(
        "quota_id={};tenant_id={};key={};status={}{}",
        quota.id, quota.tenant_id, quota.quota_key, quota.status, amount_detail
    ))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub async fn list_tenant_quotas(
    pool: &PgPool,
    query: &TenantQuotaListQuery,
) -> Result<Vec<TenantQuota>> {
    if let Some(status) = query.status.as_deref() {
        if !is_valid_quota_status(status) {
            bail!("quota_status_invalid");
        }
    }
    let mut transaction = global_transaction(pool).await?;
    let rows = sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
        "{SELECT_QUOTA}
         WHERE ($1::TEXT IS NULL OR tenant_id = $1)
           AND ($2::TEXT IS NULL OR status = $2
                OR ($2 = 'expired' AND status = 'active' AND expires_at <= NOW()))
         ORDER BY quota_key, id"
    )))
    .bind(query.tenant_id.as_deref())
    .bind(query.status.as_deref())
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

pub async fn get_tenant_quota(pool: &PgPool, quota_id: &str) -> Result<Option<TenantQuota>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
        "{SELECT_QUOTA} WHERE id = $1"
    )))
    .bind(quota_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn create_tenant_quota(
    pool: &PgPool,
    request: &CreateTenantQuotaRequest,
    actor: &str,
) -> Result<TenantQuota> {
    validate_limit(request.limit_value)?;
    let mut transaction = global_transaction(pool).await?;
    let tenant_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM tenants WHERE id = $1 FOR SHARE")
            .bind(request.tenant_id.trim())
            .fetch_optional(&mut *transaction)
            .await?;
    if tenant_status.as_deref() != Some("active") {
        bail!("quota_tenant_not_active");
    }
    let quota =
        create_quota_in_transaction(&mut transaction, request.tenant_id.trim(), request, actor)
            .await?;
    insert_quota_audit(&mut transaction, "quota.created", actor, &quota, None).await?;
    transaction.commit().await?;
    Ok(quota)
}

async fn create_quota_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    request: &CreateTenantQuotaRequest,
    actor: &str,
) -> Result<TenantQuota> {
    validate_limit(request.limit_value)?;
    let key = normalize_quota_key(&request.quota_key)?;
    let expires_at = parse_expiry(request.expires_at.as_deref())?;
    let stored_status = if expires_at.is_some_and(|expiry| expiry <= Utc::now().naive_utc()) {
        QUOTA_STATUS_EXPIRED
    } else {
        QUOTA_STATUS_ACTIVE
    };
    let quota = sqlx::query_as::<_, TenantQuota>(
        "INSERT INTO tenant_quotas
            (id, tenant_id, quota_key, limit_value, status, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, tenant_id, quota_key, limit_value, used_value, status,
                   expires_at, created_by, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(&key)
    .bind(request.limit_value)
    .bind(stored_status)
    .bind(expires_at)
    .bind(actor)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(quota)
}

pub async fn create_tenant_quota_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    request: &CreateTenantQuotaForOrganizationRequest,
    actor: &str,
) -> Result<TenantQuota> {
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
        bail!("quota_tenant_not_active");
    }
    let input = CreateTenantQuotaRequest {
        tenant_id,
        quota_key: request.quota_key.clone(),
        limit_value: request.limit_value,
        expires_at: request.expires_at.clone(),
    };
    let quota =
        create_quota_in_transaction(&mut transaction, &input.tenant_id, &input, actor).await?;
    insert_quota_audit(&mut transaction, "quota.created", actor, &quota, None).await?;
    transaction.commit().await?;
    Ok(quota)
}

pub async fn update_tenant_quota(
    pool: &PgPool,
    quota_id: &str,
    request: &UpdateTenantQuotaRequest,
    actor: &str,
) -> Result<Option<TenantQuota>> {
    let mut transaction = global_transaction(pool).await?;
    let quota =
        update_quota_in_transaction(&mut transaction, quota_id, None, request, actor).await?;
    transaction.commit().await?;
    Ok(quota)
}

async fn update_quota_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    quota_id: &str,
    tenant_id: Option<&str>,
    request: &UpdateTenantQuotaRequest,
    actor: &str,
) -> Result<Option<TenantQuota>> {
    if let Some(status) = request.status.as_deref() {
        if !is_valid_quota_status(status) {
            bail!("quota_status_invalid");
        }
    }
    if let Some(limit) = request.limit_value {
        validate_limit(limit)?;
    }
    let expires_at = parse_expiry(request.expires_at.as_deref())?;
    let current = sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
        "{SELECT_QUOTA}
         WHERE id = $1 AND ($2::TEXT IS NULL OR tenant_id = $2)
         FOR UPDATE"
    )))
    .bind(quota_id)
    .bind(tenant_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(current) = current else {
        return Ok(None);
    };
    let next_status = request.status.as_deref().unwrap_or(current.status.as_str());
    let next_expiry = request.expires_at.is_some().then_some(expires_at).flatten();
    let effective_expiry = next_expiry.or(current.expires_at);
    if next_status == QUOTA_STATUS_ACTIVE
        && effective_expiry.is_some_and(|expiry| expiry <= Utc::now().naive_utc())
    {
        bail!("quota_active_requires_future_expiry");
    }
    let next_limit = request.limit_value.unwrap_or(current.limit_value);
    if next_limit < current.used_value {
        bail!("quota_limit_below_used");
    }
    let quota = sqlx::query_as::<_, TenantQuota>(
        "UPDATE tenant_quotas
         SET limit_value = $2,
             status = $3,
             expires_at = CASE WHEN $4::BOOLEAN THEN $5 ELSE expires_at END,
             updated_at = NOW()
         WHERE id = $1 AND ($6::TEXT IS NULL OR tenant_id = $6)
         RETURNING id, tenant_id, quota_key, limit_value, used_value, status,
                   expires_at, created_by, created_at, updated_at",
    )
    .bind(quota_id)
    .bind(next_limit)
    .bind(next_status)
    .bind(request.expires_at.is_some())
    .bind(expires_at)
    .bind(tenant_id)
    .fetch_one(&mut **transaction)
    .await?;
    let event = if effective_status(&current.status, current.expires_at)
        != effective_status(&quota.status, quota.expires_at)
    {
        "quota.status_changed"
    } else {
        "quota.updated"
    };
    insert_quota_audit(transaction, event, actor, &quota, None).await?;
    Ok(Some(quota))
}

pub async fn update_tenant_quota_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    quota_id: &str,
    request: &UpdateTenantQuotaRequest,
    actor: &str,
) -> Result<Option<TenantQuota>> {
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
    let quota =
        update_quota_in_transaction(&mut transaction, quota_id, Some(&tenant_id), request, actor)
            .await?;
    transaction.commit().await?;
    Ok(quota)
}

pub async fn list_tenant_quotas_for_organization(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
) -> Result<Vec<TenantQuota>> {
    let mut transaction = pool.begin().await?;
    let tenant_id = crate::db::set_tenant_context_for_organization(
        &mut transaction,
        principal_id,
        organization_id,
    )
    .await?;
    let rows = sqlx::query_as::<_, TenantQuota>(
        "SELECT id, tenant_id, quota_key, limit_value, used_value,
                CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()
                     THEN 'expired' ELSE status END AS status,
                expires_at, created_by, created_at, updated_at
         FROM tenant_quotas
         WHERE tenant_id = $1
         ORDER BY quota_key, id",
    )
    .bind(tenant_id.as_str())
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

async fn operate_on_quota(
    transaction: &mut Transaction<'_, Postgres>,
    quota_id: &str,
    amount: i64,
    consume: bool,
    actor: &str,
) -> Result<TenantQuota> {
    validate_amount(amount)?;
    let query = if consume {
        "UPDATE tenant_quotas
         SET used_value = used_value + $2, updated_at = NOW()
         WHERE id = $1
           AND status = 'active'
           AND (expires_at IS NULL OR expires_at > NOW())
           AND used_value <= limit_value - $2
         RETURNING id, tenant_id, quota_key, limit_value, used_value, status,
                   expires_at, created_by, created_at, updated_at"
    } else {
        "UPDATE tenant_quotas
         SET used_value = used_value - $2, updated_at = NOW()
         WHERE id = $1
           AND used_value >= $2
         RETURNING id, tenant_id, quota_key, limit_value, used_value, status,
                   expires_at, created_by, created_at, updated_at"
    };
    let row = sqlx::query_as::<_, TenantQuota>(query)
        .bind(quota_id)
        .bind(amount)
        .fetch_optional(&mut **transaction)
        .await?;
    let Some(quota) = row else {
        let current = sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
            "{SELECT_QUOTA} WHERE id = $1"
        )))
        .bind(quota_id)
        .fetch_optional(&mut **transaction)
        .await?;
        let Some(current) = current else {
            bail!("quota_not_found");
        };
        if consume {
            if effective_status(&current.status, current.expires_at) != QUOTA_STATUS_ACTIVE {
                bail!("quota_unavailable");
            }
            bail!("quota_exceeded");
        }
        bail!("quota_release_exceeds_used");
    };
    let event = if consume {
        "quota.consumed"
    } else {
        "quota.released"
    };
    insert_quota_audit(transaction, event, actor, &quota, Some(amount)).await?;
    Ok(quota)
}

pub async fn consume_tenant_quota_for_organization(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    quota_id: &str,
    request: &QuotaOperationRequest,
    actor: &str,
) -> Result<TenantQuota> {
    let mut transaction = pool.begin().await?;
    crate::db::set_tenant_context_for_organization(&mut transaction, principal_id, organization_id)
        .await?;
    let quota = operate_on_quota(&mut transaction, quota_id, request.amount, true, actor).await?;
    transaction.commit().await?;
    Ok(quota)
}

pub async fn release_tenant_quota_for_organization(
    pool: &PgPool,
    organization_id: &str,
    principal_id: &str,
    quota_id: &str,
    request: &QuotaOperationRequest,
    actor: &str,
) -> Result<TenantQuota> {
    let mut transaction = pool.begin().await?;
    crate::db::set_tenant_context_for_organization(&mut transaction, principal_id, organization_id)
        .await?;
    let quota = operate_on_quota(&mut transaction, quota_id, request.amount, false, actor).await?;
    transaction.commit().await?;
    Ok(quota)
}
