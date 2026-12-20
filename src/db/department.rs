use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{CreateDepartmentRequest, Department, UpdateDepartmentRequest};

fn required_value(field: &str, value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    Ok(value.to_string())
}

fn required_organization_id(organization_id: &str) -> Result<String> {
    required_value("organization_id", organization_id)
}

fn normalize_parent_id(parent_id: Option<&str>) -> Result<Option<String>> {
    parent_id
        .map(|value| required_value("department_parent_id", value))
        .transpose()
}

fn validate_sort_order(sort_order: i32) -> Result<()> {
    if sort_order < 0 {
        bail!("department_sort_order_invalid");
    }
    Ok(())
}

async fn lock_department_organization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    require_active: bool,
) -> Result<String> {
    let row = sqlx::query(
        "SELECT tenant_id, status
         FROM organizations
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        bail!("organization_not_found");
    };
    let tenant_id: String = sqlx::Row::try_get(&row, "tenant_id")?;
    let status: String = sqlx::Row::try_get(&row, "status")?;
    if require_active && status != "active" {
        bail!("organization_not_active");
    }
    Ok(tenant_id)
}

async fn ensure_department_parent(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    parent_id: Option<&str>,
    department_id: Option<&str>,
) -> Result<()> {
    let Some(parent_id) = parent_id else {
        return Ok(());
    };
    if department_id == Some(parent_id) {
        bail!("department_parent_self");
    }
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id
         FROM departments
         WHERE id = $1 AND organization_id = $2
         FOR KEY SHARE",
    )
    .bind(parent_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if found.is_none() {
        bail!("department_parent_not_found");
    }
    Ok(())
}

async fn list_departments_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Department>, bool)> {
    let limit = limit.clamp(1, 200);
    let mut departments = sqlx::query_as::<_, Department>(
        "SELECT id, tenant_id, organization_id, code, name, parent_id,
                active, sort_order, created_at, updated_at
         FROM departments
         WHERE organization_id = $1
           AND ($2::BOOLEAN IS NULL OR active = $2)
         ORDER BY sort_order, code, id
         LIMIT $3 OFFSET $4",
    )
    .bind(organization_id)
    .bind(active)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(&mut **transaction)
    .await?;
    let has_more = departments.len() > limit as usize;
    departments.truncate(limit as usize);
    Ok((departments, has_more))
}

async fn create_department_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    organization_id: &str,
    code: &str,
    name: &str,
    parent_id: Option<&str>,
    sort_order: i32,
) -> Result<Department> {
    let code = required_value("department_code", code)?;
    let name = required_value("department_name", name)?;
    let parent_id = normalize_parent_id(parent_id)?;
    validate_sort_order(sort_order)?;
    ensure_department_parent(transaction, organization_id, parent_id.as_deref(), None).await?;

    let department = sqlx::query_as::<_, Department>(
        "INSERT INTO departments
            (id, tenant_id, organization_id, code, name, parent_id, active, sort_order)
         VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7)
         RETURNING id, tenant_id, organization_id, code, name, parent_id,
                   active, sort_order, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(organization_id)
    .bind(code)
    .bind(name)
    .bind(parent_id)
    .bind(sort_order)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(department)
}

async fn update_department_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    department_id: &str,
    request: &UpdateDepartmentRequest,
) -> Result<Option<Department>> {
    let current = sqlx::query_as::<_, Department>(
        "SELECT id, tenant_id, organization_id, code, name, parent_id,
                active, sort_order, created_at, updated_at
         FROM departments
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(department_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(current) = current else {
        return Ok(None);
    };

    let code = request
        .code
        .as_deref()
        .map(|value| required_value("department_code", value))
        .transpose()?
        .unwrap_or(current.code);
    let name = request
        .name
        .as_deref()
        .map(|value| required_value("department_name", value))
        .transpose()?
        .unwrap_or(current.name);
    let parent_id = match request.parent_id.as_ref() {
        None => current.parent_id,
        Some(None) => None,
        Some(Some(value)) => Some(required_value("department_parent_id", value)?),
    };
    let sort_order = request.sort_order.unwrap_or(current.sort_order);
    validate_sort_order(sort_order)?;
    ensure_department_parent(
        transaction,
        organization_id,
        parent_id.as_deref(),
        Some(department_id),
    )
    .await?;

    let department = sqlx::query_as::<_, Department>(
        "UPDATE departments
         SET code = $3,
             name = $4,
             parent_id = $5,
             sort_order = $6,
             updated_at = NOW()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, tenant_id, organization_id, code, name, parent_id,
                   active, sort_order, created_at, updated_at",
    )
    .bind(department_id)
    .bind(organization_id)
    .bind(code)
    .bind(name)
    .bind(parent_id)
    .bind(sort_order)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(Some(department))
}

async fn deactivate_department_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    department_id: &str,
) -> Result<Option<Department>> {
    let department = sqlx::query_as::<_, Department>(
        "UPDATE departments
         SET active = FALSE,
             updated_at = NOW()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, tenant_id, organization_id, code, name, parent_id,
                   active, sort_order, created_at, updated_at",
    )
    .bind(department_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(department)
}

/// List departments through an explicit platform Global scope.
pub async fn list_departments_for_platform(
    pool: &PgPool,
    organization_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Department>, bool)> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_department_organization(&mut transaction, &organization_id, false).await?;
    let result =
        list_departments_in_transaction(&mut transaction, &organization_id, active, limit, offset)
            .await?;
    transaction.commit().await?;
    Ok(result)
}

/// List departments after rechecking an organization's live manager membership.
pub async fn list_departments_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Department>, bool)> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let result =
        list_departments_in_transaction(&mut transaction, &organization_id, active, limit, offset)
            .await?;
    transaction.commit().await?;
    Ok(result)
}

/// Create a department in a platform-selected Organization.
pub async fn create_department_for_platform(
    pool: &PgPool,
    organization_id: &str,
    request: &CreateDepartmentRequest,
) -> Result<Department> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let tenant_id = lock_department_organization(&mut transaction, &organization_id, true).await?;
    let department = create_department_in_transaction(
        &mut transaction,
        &tenant_id,
        &organization_id,
        &request.code,
        &request.name,
        request.parent_id.as_deref(),
        request.sort_order.unwrap_or(0),
    )
    .await?;
    transaction.commit().await?;
    Ok(department)
}

/// Create a department after rechecking an organization's live manager membership.
pub async fn create_department_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    request: &CreateDepartmentRequest,
) -> Result<Department> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let tenant_id: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .fetch_one(&mut *transaction)
        .await?;
    let department = create_department_in_transaction(
        &mut transaction,
        &tenant_id,
        &organization_id,
        &request.code,
        &request.name,
        request.parent_id.as_deref(),
        request.sort_order.unwrap_or(0),
    )
    .await?;
    transaction.commit().await?;
    Ok(department)
}

/// Update department metadata in a platform-selected Organization.
pub async fn update_department_for_platform(
    pool: &PgPool,
    organization_id: &str,
    department_id: &str,
    request: &UpdateDepartmentRequest,
) -> Result<Option<Department>> {
    let organization_id = required_organization_id(organization_id)?;
    let department_id = required_value("department_id", department_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_department_organization(&mut transaction, &organization_id, false).await?;
    let department = update_department_in_transaction(
        &mut transaction,
        &organization_id,
        &department_id,
        request,
    )
    .await?;
    transaction.commit().await?;
    Ok(department)
}

/// Update department metadata after rechecking an organization's live manager membership.
pub async fn update_department_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    department_id: &str,
    request: &UpdateDepartmentRequest,
) -> Result<Option<Department>> {
    let organization_id = required_organization_id(organization_id)?;
    let department_id = required_value("department_id", department_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let department = update_department_in_transaction(
        &mut transaction,
        &organization_id,
        &department_id,
        request,
    )
    .await?;
    transaction.commit().await?;
    Ok(department)
}

/// Deactivate one department without deleting its stable ID or history.
pub async fn deactivate_department_for_platform(
    pool: &PgPool,
    organization_id: &str,
    department_id: &str,
) -> Result<Option<Department>> {
    let organization_id = required_organization_id(organization_id)?;
    let department_id = required_value("department_id", department_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_department_organization(&mut transaction, &organization_id, false).await?;
    let department =
        deactivate_department_in_transaction(&mut transaction, &organization_id, &department_id)
            .await?;
    transaction.commit().await?;
    Ok(department)
}

/// Deactivate one department after rechecking an organization's live manager membership.
pub async fn deactivate_department_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    department_id: &str,
) -> Result<Option<Department>> {
    let organization_id = required_organization_id(organization_id)?;
    let department_id = required_value("department_id", department_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let department =
        deactivate_department_in_transaction(&mut transaction, &organization_id, &department_id)
            .await?;
    transaction.commit().await?;
    Ok(department)
}
