use anyhow::Result;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use crate::models::{Permission, Resource, ResourceChangeHistory, ResourceTreeNode};

/// Execute one resource query inside an explicit Tenant or Global transaction.
/// The caller must provide a principal for an organization scope. Platform rows
/// are only available through the explicit Global scope branch.
async fn begin_resource_scope_transaction<'a>(
    pool: &'a PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    match organization_id {
        Some(organization_id) => {
            if allow_global_for_organization {
                crate::db::set_global_scope(&mut transaction).await?;
            } else {
                let principal_id = principal_id
                    .ok_or_else(|| anyhow::anyhow!("resource_tenant_scope_requires_principal"))?;
                let organization_membership =
                    crate::db::set_tenant_context_for_organization_if_member(
                        &mut transaction,
                        Some(principal_id),
                        organization_id,
                    )
                    .await?;
                if organization_membership.is_none() {
                    anyhow::bail!("resource_organization_membership_required");
                }
            }
            sqlx::query("SELECT set_config('keylo.resource_organization_id', $1, true)")
                .bind(organization_id)
                .execute(&mut *transaction)
                .await?;
        }
        None => crate::db::set_global_scope(&mut transaction).await?,
    }
    Ok(transaction)
}

pub struct CreateResourceParams<'a> {
    pub app: &'a str,
    pub resource_type: &'a str,
    pub code: &'a str,
    pub name: &'a str,
    pub parent_id: Option<&'a str>,
    pub display_order: i32,
    pub description: Option<&'a str>,
    pub metadata: Option<&'a serde_json::Value>,
    pub permission_ids: &'a [String],
}

pub struct UpdateResourceParams<'a> {
    pub name: Option<&'a str>,
    pub display_order: Option<i32>,
    pub description: Option<&'a str>,
    pub metadata: Option<&'a serde_json::Value>,
    pub active: Option<bool>,
    pub expected_version: i64,
}

/// One already-verified resource request scope.
#[derive(Clone, Copy)]
pub struct ResourceScope<'a> {
    pub principal_id: Option<&'a str>,
    pub organization_id: Option<&'a str>,
    pub allow_global_for_organization: bool,
}

/// Creates or reactivates a platform resource for callers that use the original API.
pub async fn create_resource(pool: &PgPool, params: CreateResourceParams<'_>) -> Result<Resource> {
    create_resource_in_organization(pool, None, params).await
}

/// Creates or reactivates one resource inside an explicit tenant scope.
///
/// A missing organization keeps the historical platform-resource behavior. PostgreSQL 12 needs
/// different conflict targets for platform and tenant rows because NULL is distinct by default.
pub async fn create_resource_in_organization(
    pool: &PgPool,
    organization_id: Option<&str>,
    params: CreateResourceParams<'_>,
) -> Result<Resource> {
    match organization_id {
        Some(organization_id) => {
            create_resource_in_organization_global(pool, organization_id, params).await
        }
        None => create_resource_in_organization_scoped(pool, None, None, params).await,
    }
}

/// Creates a resource under an explicitly verified Tenant or Global scope.
/// This keeps the insert and permission bindings in one transaction so a
/// failed scope check cannot leave a partially visible resource.
pub async fn create_resource_in_organization_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    params: CreateResourceParams<'_>,
) -> Result<Resource> {
    let mut transaction =
        begin_resource_scope_transaction(pool, principal_id, organization_id, false).await?;
    let resource_id = Uuid::new_v4().to_string();
    let resource = if let Some(organization_id) = organization_id {
        sqlx::query_as::<_, Resource>(
            r#"
            INSERT INTO resources
                (id, organization_id, app, resource_type, code, name, parent_id, display_order,
                 description, metadata)
            VALUES ($1, $10, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (organization_id, app, resource_type, code)
                WHERE organization_id IS NOT NULL DO UPDATE
            SET name = EXCLUDED.name,
                parent_id = EXCLUDED.parent_id,
                display_order = EXCLUDED.display_order,
                description = EXCLUDED.description,
                metadata = EXCLUDED.metadata,
                active = TRUE,
                version = resources.version + 1,
                updated_at = NOW()
            RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                      description, metadata, active, version, created_at, updated_at
            "#,
        )
        .bind(&resource_id)
        .bind(params.app)
        .bind(params.resource_type)
        .bind(params.code)
        .bind(params.name)
        .bind(params.parent_id)
        .bind(params.display_order)
        .bind(params.description)
        .bind(params.metadata.cloned())
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await?
    } else {
        sqlx::query_as::<_, Resource>(
            r#"
            INSERT INTO resources
                (id, organization_id, app, resource_type, code, name, parent_id, display_order,
                 description, metadata)
            VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (app, resource_type, code) WHERE organization_id IS NULL DO UPDATE
            SET name = EXCLUDED.name,
                parent_id = EXCLUDED.parent_id,
                display_order = EXCLUDED.display_order,
                description = EXCLUDED.description,
                metadata = EXCLUDED.metadata,
                active = TRUE,
                version = resources.version + 1,
                updated_at = NOW()
            RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                      description, metadata, active, version, created_at, updated_at
            "#,
        )
        .bind(&resource_id)
        .bind(params.app)
        .bind(params.resource_type)
        .bind(params.code)
        .bind(params.name)
        .bind(params.parent_id)
        .bind(params.display_order)
        .bind(params.description)
        .bind(params.metadata.cloned())
        .fetch_one(&mut *transaction)
        .await?
    };
    for permission_id in params.permission_ids {
        sqlx::query(
            "INSERT INTO resource_permissions (resource_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&resource.id)
        .bind(permission_id)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(resource)
}

/// Creates a tenant resource from an explicit platform maintenance scope.
/// The tenant-scoped API never falls back to this branch implicitly.
pub async fn create_resource_in_organization_global(
    pool: &PgPool,
    organization_id: &str,
    params: CreateResourceParams<'_>,
) -> Result<Resource> {
    let mut transaction =
        begin_resource_scope_transaction(pool, None, Some(organization_id), true).await?;
    let resource = sqlx::query_as::<_, Resource>(
        r#"
        INSERT INTO resources
            (id, organization_id, app, resource_type, code, name, parent_id, display_order,
             description, metadata)
        VALUES ($1, $10, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (organization_id, app, resource_type, code)
            WHERE organization_id IS NOT NULL DO UPDATE
        SET name = EXCLUDED.name,
            parent_id = EXCLUDED.parent_id,
            display_order = EXCLUDED.display_order,
            description = EXCLUDED.description,
            metadata = EXCLUDED.metadata,
            active = TRUE,
            version = resources.version + 1,
            updated_at = NOW()
        RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                  description, metadata, active, version, created_at, updated_at
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(params.app)
    .bind(params.resource_type)
    .bind(params.code)
    .bind(params.name)
    .bind(params.parent_id)
    .bind(params.display_order)
    .bind(params.description)
    .bind(params.metadata.cloned())
    .bind(organization_id)
    .fetch_one(&mut *transaction)
    .await?;
    for permission_id in params.permission_ids {
        sqlx::query(
            "INSERT INTO resource_permissions (resource_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&resource.id)
        .bind(permission_id)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(resource)
}

/// Updates mutable resource fields only when the caller's version still matches the stored row.
pub async fn update_resource(
    pool: &PgPool,
    resource_id: &str,
    params: UpdateResourceParams<'_>,
) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let resource = sqlx::query_as::<_, Resource>(
        r#"
        UPDATE resources
        SET name = COALESCE($2, name),
            display_order = COALESCE($3, display_order),
            description = COALESCE($4, description),
            metadata = COALESCE($5, metadata),
            active = COALESCE($6, active),
            version = version + 1,
            updated_at = NOW()
        WHERE id = $1 AND version = $7
        RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                  description, metadata, active, version, created_at, updated_at
        "#,
    )
    .bind(resource_id)
    .bind(params.name)
    .bind(params.display_order)
    .bind(params.description)
    .bind(params.metadata.cloned())
    .bind(params.active)
    .bind(params.expected_version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resource)
}

/// Read one resource inside an explicitly verified Tenant or Global scope.
pub async fn get_resource_by_id_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let resource = sqlx::query_as::<_, Resource>(
        "SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
                description, metadata, active, version, created_at, updated_at
         FROM resources
         WHERE id = $1 AND ($2::text IS NULL OR organization_id = $2)",
    )
    .bind(resource_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resource)
}

/// Update one resource only after the current scope has been verified.
pub async fn update_resource_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    params: UpdateResourceParams<'_>,
) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let resource = sqlx::query_as::<_, Resource>(
        "UPDATE resources
         SET name = COALESCE($2, name),
             display_order = COALESCE($3, display_order),
             description = COALESCE($4, description),
             metadata = COALESCE($5, metadata),
             active = COALESCE($6, active),
             version = version + 1,
             updated_at = NOW()
         WHERE id = $1 AND version = $7
           AND ($8::text IS NULL OR organization_id = $8)
         RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                   description, metadata, active, version, created_at, updated_at",
    )
    .bind(resource_id)
    .bind(params.name)
    .bind(params.display_order)
    .bind(params.description)
    .bind(params.metadata.cloned())
    .bind(params.active)
    .bind(params.expected_version)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resource)
}

/// Stores immutable resource snapshots so UI/API capability changes can be inspected safely.
pub async fn create_resource_change_history(
    pool: &PgPool,
    actor: Option<&str>,
    change_reason: Option<&str>,
    before: &Resource,
    after: &Resource,
) -> Result<()> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    sqlx::query(
        r#"
        INSERT INTO object_change_history
            (object_type, id, object_id, version, actor, change_reason, before_state, after_state)
        VALUES ('resource', $1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&after.id)
    .bind(after.version)
    .bind(actor)
    .bind(change_reason)
    .bind(serde_json::to_value(before)?)
    .bind(serde_json::to_value(after)?)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Store a resource snapshot only when the resource belongs to the verified scope.
pub async fn create_resource_change_history_in_scope(
    pool: &PgPool,
    scope: ResourceScope<'_>,
    actor: Option<&str>,
    change_reason: Option<&str>,
    before: &Resource,
    after: &Resource,
) -> Result<()> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        scope.principal_id,
        scope.organization_id,
        scope.allow_global_for_organization,
    )
    .await?;
    let visible: Option<String> = sqlx::query_scalar(
        "SELECT id FROM resources
         WHERE id = $1 AND ($2::text IS NULL OR organization_id = $2)",
    )
    .bind(&after.id)
    .bind(scope.organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if visible.is_none() {
        anyhow::bail!("resource_scope_mismatch");
    }
    sqlx::query(
        "INSERT INTO object_change_history
            (object_type, id, object_id, version, actor, change_reason, before_state, after_state)
         VALUES ('resource', $1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&after.id)
    .bind(after.version)
    .bind(actor)
    .bind(change_reason)
    .bind(serde_json::to_value(before)?)
    .bind(serde_json::to_value(after)?)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Lists resource snapshots from newest to oldest for bounded administrative inspection.
pub async fn list_resource_change_history(
    pool: &PgPool,
    resource_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<ResourceChangeHistory>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let changes = sqlx::query_as::<_, ResourceChangeHistory>(
        r#"
        SELECT id, object_id AS resource_id, version, actor, change_reason, before_state, after_state,
               created_at
        FROM object_change_history
        WHERE object_type = 'resource' AND object_id = $1
        ORDER BY version DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(resource_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(changes)
}

/// List resource history inside a verified scope.
pub async fn list_resource_change_history_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<ResourceChangeHistory>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let changes = sqlx::query_as::<_, ResourceChangeHistory>(
        "SELECT h.id, h.object_id AS resource_id, h.version, h.actor, h.change_reason,
                h.before_state, h.after_state, h.created_at
         FROM object_change_history h
         INNER JOIN resources r ON r.id = h.object_id
         WHERE h.object_type = 'resource' AND h.object_id = $1 AND ($2::text IS NULL OR r.organization_id = $2)
         ORDER BY h.version DESC LIMIT $3 OFFSET $4",
    )
    .bind(resource_id)
    .bind(organization_id)
    .bind(limit.max(0))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(changes)
}

/// Loads a recorded resource change whose before_state is the exact target for a revert.
pub async fn get_resource_change_history(
    pool: &PgPool,
    resource_id: &str,
    version: i64,
) -> Result<Option<ResourceChangeHistory>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let change = sqlx::query_as::<_, ResourceChangeHistory>(
        r#"
        SELECT id, object_id AS resource_id, version, actor, change_reason, before_state, after_state,
               created_at
        FROM object_change_history
        WHERE object_type = 'resource' AND object_id = $1 AND version = $2
        "#,
    )
    .bind(resource_id)
    .bind(version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(change)
}

/// Load one resource history snapshot inside a verified scope.
pub async fn get_resource_change_history_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    version: i64,
) -> Result<Option<ResourceChangeHistory>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let change = sqlx::query_as::<_, ResourceChangeHistory>(
        "SELECT h.id, h.object_id AS resource_id, h.version, h.actor, h.change_reason,
                h.before_state, h.after_state, h.created_at
         FROM object_change_history h
         INNER JOIN resources r ON r.id = h.object_id
         WHERE h.object_type = 'resource' AND h.object_id = $1 AND h.version = $2
           AND ($3::text IS NULL OR r.organization_id = $3)",
    )
    .bind(resource_id)
    .bind(version)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(change)
}

/// Restores mutable resource fields exactly, including nullable values, when the version matches.
pub async fn restore_resource(
    pool: &PgPool,
    resource_id: &str,
    target: &Resource,
    expected_version: i64,
) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let resource = sqlx::query_as::<_, Resource>(
        r#"
        UPDATE resources
        SET name = $2,
            display_order = $3,
            description = $4,
            metadata = $5,
            active = $6,
            version = version + 1,
            updated_at = NOW()
        WHERE id = $1 AND version = $7
        RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                  description, metadata, active, version, created_at, updated_at
        "#,
    )
    .bind(resource_id)
    .bind(&target.name)
    .bind(target.display_order)
    .bind(&target.description)
    .bind(&target.metadata)
    .bind(target.active)
    .bind(expected_version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resource)
}

/// Restore one resource snapshot inside a verified scope.
pub async fn restore_resource_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    target: &Resource,
    expected_version: i64,
) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let resource = sqlx::query_as::<_, Resource>(
        "UPDATE resources
         SET name = $2, display_order = $3, description = $4, metadata = $5,
             active = $6, version = version + 1, updated_at = NOW()
         WHERE id = $1 AND version = $7
           AND ($8::text IS NULL OR organization_id = $8)
         RETURNING id, organization_id, app, resource_type, code, name, parent_id, display_order,
                   description, metadata, active, version, created_at, updated_at",
    )
    .bind(resource_id)
    .bind(&target.name)
    .bind(target.display_order)
    .bind(&target.description)
    .bind(&target.metadata)
    .bind(target.active)
    .bind(expected_version)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resource)
}

pub async fn list_resources(
    pool: &PgPool,
    app: Option<&str>,
    resource_type: Option<&str>,
    active: Option<bool>,
) -> Result<Vec<Resource>> {
    list_resources_for_admin(pool, None, app, resource_type, active).await
}

/// Lists administrative resources with an optional exact tenant filter.
///
/// `None` intentionally means no organization filter so existing list clients still see the same
/// result set. Supplying an ID selects that tenant only.
pub async fn list_resources_for_admin(
    pool: &PgPool,
    organization_id: Option<&str>,
    app: Option<&str>,
    resource_type: Option<&str>,
    active: Option<bool>,
) -> Result<Vec<Resource>> {
    let mut transaction =
        begin_resource_scope_transaction(pool, None, organization_id, true).await?;
    let resources = sqlx::query_as::<_, Resource>(
        r#"
        SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
               description, metadata, active, version, created_at, updated_at
        FROM resources
        WHERE ($1::text IS NULL OR organization_id = $1)
          AND ($2::text IS NULL OR app = $2)
          AND ($3::text IS NULL OR resource_type = $3)
          AND ($4::boolean IS NULL OR active = $4)
        ORDER BY organization_id NULLS FIRST, app, resource_type, display_order, code
        "#,
    )
    .bind(organization_id)
    .bind(app)
    .bind(resource_type)
    .bind(active)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resources)
}

/// Lists resources after setting an explicit Tenant or Global transaction scope.
/// This path is used by request handlers that already validated the caller's
/// principal and must not rely on a client supplied organization filter alone.
pub async fn list_resources_for_admin_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    app: Option<&str>,
    resource_type: Option<&str>,
    active: Option<bool>,
) -> Result<Vec<Resource>> {
    let mut transaction =
        begin_resource_scope_transaction(pool, principal_id, organization_id, false).await?;
    let resources = sqlx::query_as::<_, Resource>(
        r#"
        SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
               description, metadata, active, version, created_at, updated_at
        FROM resources
        WHERE ($1::text IS NULL OR organization_id = $1)
          AND ($2::text IS NULL OR app = $2)
          AND ($3::text IS NULL OR resource_type = $3)
          AND ($4::boolean IS NULL OR active = $4)
        ORDER BY organization_id NULLS FIRST, app, resource_type, display_order, code
        "#,
    )
    .bind(organization_id)
    .bind(app)
    .bind(resource_type)
    .bind(active)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resources)
}

/// Lists one tenant's resources from an explicit platform maintenance scope.
pub async fn list_resources_for_admin_global(
    pool: &PgPool,
    organization_id: &str,
    app: Option<&str>,
    resource_type: Option<&str>,
    active: Option<bool>,
) -> Result<Vec<Resource>> {
    let mut transaction =
        begin_resource_scope_transaction(pool, None, Some(organization_id), true).await?;
    let resources = sqlx::query_as::<_, Resource>(
        r#"
        SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
               description, metadata, active, version, created_at, updated_at
        FROM resources
        WHERE organization_id = $1
          AND ($2::text IS NULL OR app = $2)
          AND ($3::text IS NULL OR resource_type = $3)
          AND ($4::boolean IS NULL OR active = $4)
        ORDER BY app, resource_type, display_order, code
        "#,
    )
    .bind(organization_id)
    .bind(app)
    .bind(resource_type)
    .bind(active)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(resources)
}

/// List one administrative resource page and report whether another page exists.
pub async fn list_resources_for_admin_page(
    pool: &PgPool,
    organization_id: Option<&str>,
    app: Option<&str>,
    resource_type: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Resource>, bool)> {
    let limit = limit.max(0);
    // This compatibility entry point is used by platform support reads. It
    // always selects Global explicitly before applying the exact organization
    // filter, so a support token never relies on an unset connection scope.
    let mut transaction =
        begin_resource_scope_transaction(pool, None, organization_id, true).await?;
    let mut resources = sqlx::query_as::<_, Resource>(
        r#"
        SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
               description, metadata, active, version, created_at, updated_at
        FROM resources
        WHERE ($1::text IS NULL OR organization_id = $1)
          AND ($2::text IS NULL OR app = $2)
          AND ($3::text IS NULL OR resource_type = $3)
          AND ($4::boolean IS NULL OR active = $4)
        ORDER BY organization_id NULLS FIRST, app, resource_type, display_order, code
        LIMIT $5 OFFSET $6
        "#,
    )
    .bind(organization_id)
    .bind(app)
    .bind(resource_type)
    .bind(active)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = resources.len() > limit as usize;
    resources.truncate(limit as usize);
    transaction.commit().await?;
    Ok((resources, has_more))
}

pub async fn get_resource_by_id(pool: &PgPool, resource_id: &str) -> Result<Option<Resource>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let resource = sqlx::query_as::<_, Resource>("SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order, description, metadata, active, version, created_at, updated_at FROM resources WHERE id = $1")
        .bind(resource_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(resource)
}

pub async fn get_resource_by_code(
    pool: &PgPool,
    app: &str,
    resource_type: &str,
    code: &str,
) -> Result<Option<Resource>> {
    get_resource_by_code_in_organization(pool, None, app, resource_type, code).await
}

/// Resolves a resource identity inside exactly one platform or tenant scope.
pub async fn get_resource_by_code_in_organization(
    pool: &PgPool,
    organization_id: Option<&str>,
    app: &str,
    resource_type: &str,
    code: &str,
) -> Result<Option<Resource>> {
    let mut transaction =
        begin_resource_scope_transaction(pool, None, organization_id, true).await?;
    let resource = sqlx::query_as::<_, Resource>("SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order, description, metadata, active, version, created_at, updated_at FROM resources WHERE app = $1 AND resource_type = $2 AND code = $3 AND organization_id IS NOT DISTINCT FROM $4")
        .bind(app)
        .bind(resource_type)
        .bind(code)
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(resource)
}

pub async fn assign_permission_to_resource(
    pool: &PgPool,
    resource_id: &str,
    permission_id: &str,
) -> Result<()> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    sqlx::query(
        "INSERT INTO resource_permissions (resource_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(resource_id)
    .bind(permission_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Assign a permission only when the resource belongs to the verified scope.
pub async fn assign_permission_to_resource_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    permission_id: &str,
) -> Result<()> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let visible: Option<String> = sqlx::query_scalar(
        "SELECT id FROM resources WHERE id = $1 AND ($2::text IS NULL OR organization_id = $2)",
    )
    .bind(resource_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if visible.is_none() {
        anyhow::bail!("resource_scope_mismatch");
    }
    sqlx::query(
        "INSERT INTO resource_permissions (resource_id, permission_id)
         VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(resource_id)
    .bind(permission_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Removes one explicit resource-permission binding and reports whether it existed.
pub async fn revoke_permission_from_resource(
    pool: &PgPool,
    resource_id: &str,
    permission_id: &str,
) -> Result<bool> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let result = sqlx::query(
        "DELETE FROM resource_permissions WHERE resource_id = $1 AND permission_id = $2",
    )
    .bind(resource_id)
    .bind(permission_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Revoke a permission only when the resource belongs to the verified scope.
pub async fn revoke_permission_from_resource_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
    permission_id: &str,
) -> Result<bool> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let result = sqlx::query(
        "DELETE FROM resource_permissions rp
         USING resources r
         WHERE rp.resource_id = r.id AND rp.resource_id = $1 AND rp.permission_id = $2
           AND ($3::text IS NULL OR r.organization_id = $3)",
    )
    .bind(resource_id)
    .bind(permission_id)
    .bind(organization_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}

pub async fn get_resource_permissions(pool: &PgPool, resource_id: &str) -> Result<Vec<Permission>> {
    let mut transaction = begin_resource_scope_transaction(pool, None, None, false).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        r#"
        SELECT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM permissions p
        INNER JOIN resource_permissions rp ON rp.permission_id = p.id
        WHERE rp.resource_id = $1
        ORDER BY p.name
        "#,
    )
    .bind(resource_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(permissions)
}

/// Load permissions only when the resource belongs to the verified scope.
pub async fn get_resource_permissions_in_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    allow_global_for_organization: bool,
    resource_id: &str,
) -> Result<Vec<Permission>> {
    let mut transaction = begin_resource_scope_transaction(
        pool,
        principal_id,
        organization_id,
        allow_global_for_organization,
    )
    .await?;
    let permissions = sqlx::query_as::<_, Permission>(
        "SELECT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
         FROM permissions p
         INNER JOIN resource_permissions rp ON rp.permission_id = p.id
         INNER JOIN resources r ON r.id = rp.resource_id
         WHERE rp.resource_id = $1 AND ($2::text IS NULL OR r.organization_id = $2)
         ORDER BY p.name",
    )
    .bind(resource_id)
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(permissions)
}

pub async fn authorized_resources_for_principal(
    pool: &PgPool,
    principal_id: &str,
    app: &str,
    resource_type: &str,
) -> Result<Vec<ResourceTreeNode>> {
    authorized_resources_for_principal_in_organization(pool, principal_id, None, app, resource_type)
        .await
}

/// Builds a resource tree from roles that are valid in exactly one authorization scope.
///
/// Platform and tenant role sources stay separate: an internal wildcard does not silently grant
/// access to customer resources, while tenant roles require a currently active organization and
/// membership on every read.
pub async fn authorized_resources_for_principal_in_organization(
    pool: &PgPool,
    principal_id: &str,
    organization_id: Option<&str>,
    app: &str,
    resource_type: &str,
) -> Result<Vec<ResourceTreeNode>> {
    let mut transaction =
        begin_resource_scope_transaction(pool, Some(principal_id), organization_id, false).await?;
    let wildcard =
        principal_has_wildcard_in_transaction(&mut transaction, principal_id, organization_id)
            .await?;
    let rows = if wildcard {
        sqlx::query_as::<_, Resource>(
            r#"
            SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
                   description, metadata, active, version, created_at, updated_at
            FROM resources
            WHERE app = $1
              AND resource_type = $2
              AND organization_id IS NOT DISTINCT FROM $3
              AND active = TRUE
            ORDER BY display_order, code
            "#,
        )
        .bind(app)
        .bind(resource_type)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
    } else {
        sqlx::query_as::<_, Resource>(
            r#"
            WITH RECURSIVE platform_roles(role_id) AS (
                SELECT pr.role_id
                FROM principal_roles pr
                INNER JOIN roles role ON role.id = pr.role_id
                INNER JOIN principals principal ON principal.id = pr.principal_id
                LEFT JOIN users u
                    ON principal.principal_type = 'user' AND u.id = principal.ref_id
                WHERE $4::text IS NULL
                  AND pr.principal_id = $1
                  AND role.scope = 'platform'
                  AND (principal.principal_type <> 'user'
                       OR u.user_class = 'internal_employee'
                       OR role.name = 'ordinary_user')

                UNION

                SELECT inheritance.parent_role_id
                FROM role_inheritances inheritance
                INNER JOIN platform_roles effective
                    ON effective.role_id = inheritance.child_role_id
                INNER JOIN roles inherited_role
                    ON inherited_role.id = inheritance.parent_role_id
                WHERE inheritance.scope = 'platform'
                  AND EXISTS (
                      SELECT 1
                      FROM principals principal
                      LEFT JOIN users u
                          ON principal.principal_type = 'user' AND u.id = principal.ref_id
                      WHERE principal.id = $1
                        AND (
                            principal.principal_type <> 'user'
                            OR u.user_class = 'internal_employee'
                            OR inherited_role.name = 'ordinary_user'
                        )
                  )
            ),
            effective_roles(role_id) AS (
                SELECT role_id FROM platform_roles WHERE $4::text IS NULL

                UNION

                SELECT binding.role_id
                FROM organization_role_bindings binding
                INNER JOIN roles role
                    ON role.id = binding.role_id AND role.scope = 'organization'
                   AND role.organization_role_status = 'active'
                INNER JOIN principals principal ON principal.id = binding.principal_id
                LEFT JOIN users user_account
                    ON principal.principal_type = 'user' AND user_account.id = principal.ref_id
                INNER JOIN organization_memberships membership
                    ON membership.organization_id = binding.organization_id
                   AND membership.principal_id = binding.principal_id
                   AND membership.status = 'active'
                INNER JOIN organizations organization
                    ON organization.id = binding.organization_id
                   AND organization.status = 'active'
                WHERE $4::text IS NOT NULL
                  AND binding.organization_id = $4
                  AND binding.principal_id = $1
                  AND principal.active = TRUE
                  AND (
                      principal.principal_type <> 'user'
                      OR (
                          user_account.active = TRUE
                          AND user_account.user_class IN ('internal_employee', 'external_customer')
                          AND (
                              user_account.user_class <> 'external_customer'
                              OR organization.kind = 'customer'
                          )
                      )
                  )
            ),
            permitted AS (
                SELECT DISTINCT r.*
                FROM resources r
                INNER JOIN resource_permissions rperm ON rperm.resource_id = r.id
                INNER JOIN role_permissions rp ON rp.permission_id = rperm.permission_id
                INNER JOIN effective_roles role ON role.role_id = rp.role_id
                WHERE r.app = $2
                  AND r.resource_type = $3
                  AND r.organization_id IS NOT DISTINCT FROM $4
                  AND r.active = TRUE
            ),
            visible AS (
                SELECT * FROM permitted
                UNION
                SELECT parent.*
                FROM resources parent
                INNER JOIN visible child ON child.parent_id = parent.id
                WHERE parent.organization_id IS NOT DISTINCT FROM $4
                  AND parent.active = TRUE
            )
            SELECT id, organization_id, app, resource_type, code, name, parent_id, display_order,
                   description, metadata, active, version, created_at, updated_at
            FROM visible
            ORDER BY display_order, code
            "#,
        )
        .bind(principal_id)
        .bind(app)
        .bind(resource_type)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
    };

    let resource_ids = rows
        .iter()
        .map(|resource| resource.id.clone())
        .collect::<Vec<_>>();
    let permission_map = resource_permission_map(&mut transaction, &resource_ids).await?;

    transaction.commit().await?;

    Ok(build_tree(rows, permission_map))
}

/// Resolves wildcard access from only the role table that belongs to the requested scope.
async fn principal_has_wildcard_in_transaction(
    connection: &mut PgConnection,
    principal_id: &str,
    organization_id: Option<&str>,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            WITH RECURSIVE effective_roles(role_id) AS (
                SELECT pr.role_id FROM principal_roles pr WHERE pr.principal_id = $1
                UNION
                SELECT inheritance.parent_role_id
                FROM role_inheritances inheritance
                INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
                WHERE inheritance.scope = 'platform'
            )
            SELECT 1
            FROM effective_roles effective
            INNER JOIN roles role ON role.id = effective.role_id
            INNER JOIN principals principal ON principal.id = $1
            LEFT JOIN users u
                ON principal.principal_type = 'user' AND u.id = principal.ref_id
            INNER JOIN role_permissions rp ON rp.role_id = effective.role_id
            INNER JOIN permissions permission ON permission.id = rp.permission_id
            WHERE $2::text IS NULL
              AND role.scope = 'platform'
              AND (principal.principal_type <> 'user'
                   OR u.user_class = 'internal_employee'
                   OR role.name = 'ordinary_user')
              AND permission.name = '*:*:*'

            UNION ALL

            SELECT 1
            FROM organization_role_bindings binding
            INNER JOIN roles role
                ON role.id = binding.role_id AND role.scope = 'organization'
               AND role.organization_role_status = 'active'
            INNER JOIN principals principal ON principal.id = binding.principal_id
            LEFT JOIN users user_account
                ON principal.principal_type = 'user' AND user_account.id = principal.ref_id
            INNER JOIN organization_memberships membership
                ON membership.organization_id = binding.organization_id
               AND membership.principal_id = binding.principal_id
               AND membership.status = 'active'
            INNER JOIN organizations organization
                ON organization.id = binding.organization_id
               AND organization.status = 'active'
            INNER JOIN role_permissions rp ON rp.role_id = binding.role_id
            INNER JOIN permissions permission ON permission.id = rp.permission_id
            WHERE $2::text IS NOT NULL
              AND binding.organization_id = $2
              AND binding.principal_id = $1
              AND principal.active = TRUE
              AND (
                  principal.principal_type <> 'user'
                  OR (
                      user_account.active = TRUE
                      AND user_account.user_class IN ('internal_employee', 'external_customer')
                      AND (
                          user_account.user_class <> 'external_customer'
                          OR organization.kind = 'customer'
                      )
                  )
              )
              AND permission.name = '*:*:*'
        )
        "#,
    )
    .bind(principal_id)
    .bind(organization_id)
    .fetch_one(&mut *connection)
    .await?)
}

async fn resource_permission_map(
    connection: &mut PgConnection,
    resource_ids: &[String],
) -> Result<HashMap<String, Vec<Permission>>> {
    if resource_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let rows = sqlx::query(
        r#"
        SELECT rp.resource_id,
               p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM resource_permissions rp
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE rp.resource_id = ANY($1)
        ORDER BY p.name
        "#,
    )
    .bind(resource_ids)
    .fetch_all(&mut *connection)
    .await?;

    let mut map: HashMap<String, Vec<Permission>> = HashMap::new();
    for row in rows {
        let resource_id: String = row.get("resource_id");
        map.entry(resource_id).or_default().push(Permission {
            id: row.get("id"),
            name: row.get("name"),
            description: row.get("description"),
            version: row.get("version"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        });
    }

    Ok(map)
}

fn build_tree(
    resources: Vec<Resource>,
    mut permission_map: HashMap<String, Vec<Permission>>,
) -> Vec<ResourceTreeNode> {
    let visible_ids = resources
        .iter()
        .map(|resource| resource.id.clone())
        .collect::<HashSet<_>>();
    let mut children_by_parent: HashMap<Option<String>, Vec<Resource>> = HashMap::new();

    for resource in resources {
        let parent = resource
            .parent_id
            .clone()
            .filter(|parent_id| visible_ids.contains(parent_id));
        children_by_parent.entry(parent).or_default().push(resource);
    }

    fn build_level(
        parent_id: Option<String>,
        children_by_parent: &mut HashMap<Option<String>, Vec<Resource>>,
        permission_map: &mut HashMap<String, Vec<Permission>>,
    ) -> Vec<ResourceTreeNode> {
        let mut children = children_by_parent.remove(&parent_id).unwrap_or_default();
        children.sort_by(|left, right| {
            left.display_order
                .cmp(&right.display_order)
                .then_with(|| left.code.cmp(&right.code))
        });

        children
            .into_iter()
            .map(|resource| {
                let resource_id = resource.id.clone();
                ResourceTreeNode {
                    permissions: permission_map.remove(&resource_id).unwrap_or_default(),
                    children: build_level(Some(resource_id), children_by_parent, permission_map),
                    resource,
                }
            })
            .collect()
    }

    build_level(None, &mut children_by_parent, &mut permission_map)
}
