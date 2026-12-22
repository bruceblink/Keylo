//! Service-client database administration and metadata queries.

use anyhow::Result;
use sqlx::{PgPool, Row};

use super::{UpdateServiceClientParams, SERVICE_CLIENT_SCOPE_ORGANIZATION};
use crate::models::service::ServiceInfo;

pub async fn get_service_client(pool: &PgPool, service_id: &str) -> Result<Option<ServiceInfo>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let row = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE service_id = $1",
    )
    .bind(service_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let service = row.map(service_info_from_row);
    transaction.commit().await?;
    Ok(service)
}

/// Reads one service only when it belongs to the requested organization.
///
/// The organization filter belongs in the database query so a caller cannot
/// turn a globally unique service id into a cross-tenant read.
pub async fn get_service_client_in_organization(
    pool: &PgPool,
    organization_id: &str,
    service_id: &str,
) -> Result<Option<ServiceInfo>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_public_tenant_context_for_organization(&mut transaction, organization_id)
        .await?;
    let row = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE service_id = $1
           AND organization_id = $2
           AND scope_kind = 'organization'",
    )
    .bind(service_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let service = row.map(service_info_from_row);
    transaction.commit().await?;
    Ok(service)
}

/// Read one organization service only after deriving Tenant scope from an active manager.
pub async fn get_service_client_in_organization_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    service_id: &str,
) -> Result<Option<ServiceInfo>> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let row = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE service_id = $1 AND organization_id = $2 AND scope_kind = 'organization'",
    )
    .bind(service_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let service = row.map(service_info_from_row);
    transaction.commit().await?;
    Ok(service)
}

/// 列出所有服务客户端
pub async fn list_service_clients(pool: &PgPool) -> Result<Vec<ServiceInfo>> {
    list_service_clients_filtered(pool, None, None, None, i64::MAX, 0).await
}

/// List service clients with exact scope filters and bounded pagination for admin APIs.
#[allow(clippy::too_many_arguments)]
pub async fn list_service_clients_filtered(
    pool: &PgPool,
    organization_id: Option<&str>,
    scope_kind: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<Vec<ServiceInfo>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let rows = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE ($1::text IS NULL OR organization_id = $1)
           AND ($2::text IS NULL OR scope_kind = $2)
           AND ($3::bool IS NULL OR active = $3)
         ORDER BY created_at DESC, service_id
         LIMIT $4 OFFSET $5",
    )
    .bind(organization_id)
    .bind(scope_kind)
    .bind(active)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let services = rows.into_iter().map(service_info_from_row).collect();
    transaction.commit().await?;
    Ok(services)
}

/// Return a bounded service-client page and whether another page exists.
#[allow(clippy::too_many_arguments)]
pub async fn list_service_clients_filtered_page(
    pool: &PgPool,
    organization_id: Option<&str>,
    scope_kind: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<ServiceInfo>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let rows = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE ($1::text IS NULL OR organization_id = $1)
           AND ($2::text IS NULL OR scope_kind = $2)
           AND ($3::bool IS NULL OR active = $3)
         ORDER BY service_clients.created_at DESC, service_clients.service_id
         LIMIT $4 OFFSET $5",
    )
    .bind(organization_id)
    .bind(scope_kind)
    .bind(active)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    let services = rows
        .into_iter()
        .take(limit as usize)
        .map(service_info_from_row)
        .collect();
    transaction.commit().await?;
    Ok((services, has_more))
}

/// Lists the service clients whose immutable scope is exactly one organization.
pub async fn list_service_clients_in_organization(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Vec<ServiceInfo>> {
    list_service_clients_in_organization_paginated(pool, organization_id, i64::MAX, 0).await
}

/// List only organization-scoped services with the same bounded pagination contract.
pub async fn list_service_clients_in_organization_paginated(
    pool: &PgPool,
    organization_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<ServiceInfo>> {
    list_service_clients_filtered(
        pool,
        Some(organization_id),
        Some(SERVICE_CLIENT_SCOPE_ORGANIZATION),
        None,
        limit,
        offset,
    )
    .await
}

/// Return a bounded page for one organization without allowing a broader scope filter.
pub async fn list_service_clients_in_organization_page(
    pool: &PgPool,
    organization_id: &str,
    limit: i64,
    offset: i64,
) -> Result<(Vec<ServiceInfo>, bool)> {
    list_service_clients_filtered_page(
        pool,
        Some(organization_id),
        Some(SERVICE_CLIENT_SCOPE_ORGANIZATION),
        None,
        limit,
        offset,
    )
    .await
}

/// List one organization service page under an explicit Tenant transaction scope.
pub async fn list_service_clients_in_organization_page_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    limit: i64,
    offset: i64,
) -> Result<(Vec<ServiceInfo>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let rows = sqlx::query(
        "SELECT service_id, name, description, scope_kind, organization_id, allowed_scopes,
                allowed_audiences, active, integration_type, introspection_allowed,
                certificate_auth_required, token_ttl_seconds, owner, contact,
                extract(epoch from created_at)::bigint as created_at,
                extract(epoch from updated_at)::bigint as updated_at
         FROM service_clients
         WHERE organization_id = $1 AND scope_kind = 'organization'
         ORDER BY created_at DESC, service_id
         LIMIT $2 OFFSET $3",
    )
    .bind(organization_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    let services = rows
        .into_iter()
        .take(limit as usize)
        .map(service_info_from_row)
        .collect();
    transaction.commit().await?;
    Ok((services, has_more))
}

/// 更新服务客户端信息
pub async fn update_service_client(
    pool: &PgPool,
    params: UpdateServiceClientParams<'_>,
) -> Result<bool> {
    update_service_client_with_certificate_requirement(pool, params, None).await
}

/// Updates service metadata and, when provided, its certificate-auth policy in
/// one transaction.
pub async fn update_service_client_with_certificate_requirement(
    pool: &PgPool,
    params: UpdateServiceClientParams<'_>,
    certificate_auth_required: Option<bool>,
) -> Result<bool> {
    let scopes: Option<Vec<&str>> = params
        .allowed_scopes
        .map(|s| s.iter().map(|x| x.as_str()).collect());
    let audiences: Option<Vec<&str>> = params
        .allowed_audiences
        .map(|a| a.iter().map(|x| x.as_str()).collect());

    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let result = sqlx::query(
        "UPDATE service_clients
         SET name              = COALESCE($2, name),
             description       = COALESCE($3, description),
             allowed_scopes    = COALESCE($4, allowed_scopes),
             allowed_audiences = COALESCE($5, allowed_audiences),
             active            = COALESCE($6, active),
             integration_type  = COALESCE($7, integration_type),
             introspection_allowed = COALESCE($8, introspection_allowed),
             certificate_auth_required = COALESCE($9, certificate_auth_required),
             token_ttl_seconds = COALESCE($10, token_ttl_seconds),
             owner             = COALESCE($11, owner),
             contact           = COALESCE($12, contact),
             updated_at        = NOW()
         WHERE service_id = $1",
    )
    .bind(params.service_id)
    .bind(params.name)
    .bind(params.description)
    .bind(scopes)
    .bind(audiences)
    .bind(params.active)
    .bind(params.integration_type)
    .bind(params.introspection_allowed)
    .bind(certificate_auth_required)
    .bind(params.token_ttl_seconds)
    .bind(params.owner)
    .bind(params.contact)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    if result.rows_affected() > 0 {
        let _ = crate::db::ensure_service_principal(pool, params.service_id).await?;
    }

    Ok(result.rows_affected() > 0)
}

/// Updates a service only after locking the delegated manager's live context.
///
/// A missing row covers both unknown service ids and ids owned by a different
/// organization, so callers can return the same non-disclosing result.
pub async fn update_service_client_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    params: UpdateServiceClientParams<'_>,
) -> Result<bool> {
    update_service_client_as_organization_manager_with_certificate_requirement(
        pool,
        organization_id,
        actor_principal_id,
        params,
        None,
    )
    .await
}

/// Updates an organization service and optionally its certificate-auth policy
/// after locking the delegated manager's live context.
pub async fn update_service_client_as_organization_manager_with_certificate_requirement(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    params: UpdateServiceClientParams<'_>,
    certificate_auth_required: Option<bool>,
) -> Result<bool> {
    let scopes: Option<Vec<&str>> = params
        .allowed_scopes
        .map(|values| values.iter().map(|value| value.as_str()).collect());
    let audiences: Option<Vec<&str>> = params
        .allowed_audiences
        .map(|values| values.iter().map(|value| value.as_str()).collect());

    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let result = sqlx::query(
        "UPDATE service_clients
         SET name = COALESCE($3, name),
             description = COALESCE($4, description),
             allowed_scopes = COALESCE($5, allowed_scopes),
             allowed_audiences = COALESCE($6, allowed_audiences),
             active = COALESCE($7, active),
             integration_type = COALESCE($8, integration_type),
             introspection_allowed = COALESCE($9, introspection_allowed),
             certificate_auth_required = COALESCE($10, certificate_auth_required),
             token_ttl_seconds = COALESCE($11, token_ttl_seconds),
             owner = COALESCE($12, owner),
             contact = COALESCE($13, contact),
             updated_at = NOW()
         WHERE service_id = $1
           AND organization_id = $2
           AND scope_kind = 'organization'",
    )
    .bind(params.service_id)
    .bind(organization_id)
    .bind(params.name)
    .bind(params.description)
    .bind(scopes)
    .bind(audiences)
    .bind(params.active)
    .bind(params.integration_type)
    .bind(params.introspection_allowed)
    .bind(certificate_auth_required)
    .bind(params.token_ttl_seconds)
    .bind(params.owner)
    .bind(params.contact)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(result.rows_affected() > 0)
}

/// Converts a service-client result row into the metadata safe for API output.
fn service_info_from_row(row: sqlx::postgres::PgRow) -> ServiceInfo {
    ServiceInfo {
        service_id: row.get("service_id"),
        name: row.get("name"),
        description: row.get("description"),
        scope_kind: row.get("scope_kind"),
        organization_id: row.get("organization_id"),
        allowed_scopes: row.get("allowed_scopes"),
        allowed_audiences: row.get("allowed_audiences"),
        active: row.get("active"),
        integration_type: row.get("integration_type"),
        introspection_allowed: row.get("introspection_allowed"),
        certificate_auth_required: row.get("certificate_auth_required"),
        token_ttl_seconds: row.get("token_ttl_seconds"),
        owner: row.get("owner"),
        contact: row.get("contact"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
