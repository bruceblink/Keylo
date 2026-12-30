use anyhow::Result;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    AuthorizationAuditLog, Permission, Principal, ResolvedResourcePermissionTarget, Role,
};

fn principal_id(principal_type: &str, ref_id: &str) -> String {
    format!("{}-{}", principal_type, ref_id)
}

fn subject(principal_type: &str, ref_id: &str) -> String {
    format!("{}:{}", principal_type, ref_id)
}

/// Begin one explicitly scoped Principal transaction.
///
/// Tenant scope is derived from an active membership in the same transaction.
/// A missing organization selects the explicit platform Global scope. Callers
/// must not pass a client supplied tenant identifier to this helper.
async fn begin_principal_scope_transaction<'a>(
    pool: &'a PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    // Resolve any organization metadata from an explicit Global scope before
    // narrowing the same transaction to a verified Tenant.
    crate::db::set_global_scope(&mut transaction).await?;
    if let Some(organization_id) = organization_id {
        let actor_principal_id = actor_principal_id
            .ok_or_else(|| anyhow::anyhow!("principal_tenant_scope_requires_actor"))?;
        crate::db::set_tenant_context_for_organization(
            &mut transaction,
            actor_principal_id,
            organization_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    Ok(transaction)
}

/// Begin a read transaction anchored to an organization source rather than a
/// caller membership. This is used by public protocol and legacy compatibility
/// helpers that already receive the exact organization identifier.
async fn begin_principal_public_scope_transaction<'a>(
    pool: &'a PgPool,
    organization_id: Option<&str>,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if let Some(organization_id) = organization_id {
        crate::db::set_public_tenant_context_for_organization(&mut transaction, organization_id)
            .await?;
    }
    Ok(transaction)
}

pub(super) async fn upsert_principal_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    principal_type: &str,
    ref_id: &str,
    display_name: &str,
    active: bool,
) -> Result<Principal> {
    let id = principal_id(principal_type, ref_id);
    let subject = subject(principal_type, ref_id);

    Ok(sqlx::query_as::<_, Principal>(
        r#"
        INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (principal_type, ref_id) DO UPDATE
        SET subject = EXCLUDED.subject,
            display_name = EXCLUDED.display_name,
            active = EXCLUDED.active,
            updated_at = NOW()
        RETURNING id, principal_type, subject, ref_id, display_name, active, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(principal_type)
    .bind(subject)
    .bind(ref_id)
    .bind(display_name)
    .bind(active)
    .fetch_one(&mut **transaction)
    .await?)
}

pub async fn upsert_principal(
    pool: &PgPool,
    principal_type: &str,
    ref_id: &str,
    display_name: &str,
    active: bool,
) -> Result<Principal> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let principal = upsert_principal_in_transaction(
        &mut transaction,
        principal_type,
        ref_id,
        display_name,
        active,
    )
    .await?;
    transaction.commit().await?;
    Ok(principal)
}

pub async fn get_principal_by_id(pool: &PgPool, principal_id: &str) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let principal = sqlx::query_as::<_, Principal>("SELECT id, principal_type, subject, ref_id, display_name, active, created_at, updated_at FROM principals WHERE id = $1")
        .bind(principal_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(principal)
}

pub async fn get_principal_by_ref(
    pool: &PgPool,
    principal_type: &str,
    ref_id: &str,
) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let principal = sqlx::query_as::<_, Principal>("SELECT id, principal_type, subject, ref_id, display_name, active, created_at, updated_at FROM principals WHERE principal_type = $1 AND ref_id = $2")
        .bind(principal_type)
        .bind(ref_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(principal)
}

pub async fn get_principal_by_subject(pool: &PgPool, subject: &str) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let principal = sqlx::query_as::<_, Principal>("SELECT id, principal_type, subject, ref_id, display_name, active, created_at, updated_at FROM principals WHERE subject = $1")
        .bind(subject)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(principal)
}

/// List one Principal page and report whether another page exists.
pub async fn list_principals_page(
    pool: &PgPool,
    principal_type: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Principal>, bool)> {
    list_principals_page_in_verified_scope(pool, None, None, principal_type, active, limit, offset)
        .await
}

pub async fn list_principals(
    pool: &PgPool,
    principal_type: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<Vec<Principal>> {
    Ok(
        list_principals_page(pool, principal_type, active, limit, offset)
            .await?
            .0,
    )
}

/// List Principals inside one verified Tenant or explicit Global scope.
#[allow(clippy::too_many_arguments)]
pub async fn list_principals_page_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    principal_type: Option<&str>,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Principal>, bool)> {
    let mut transaction =
        begin_principal_scope_transaction(pool, actor_principal_id, organization_id).await?;
    let limit = limit.max(0);
    let mut rows = sqlx::query_as::<_, Principal>(
        r#"
        SELECT principal.id, principal.principal_type, principal.subject,
               principal.ref_id, principal.display_name, principal.active,
               principal.created_at, principal.updated_at
        FROM principals AS principal
        WHERE ($1::text IS NULL OR principal.principal_type = $1)
          AND ($2::boolean IS NULL OR principal.active = $2)
          AND (
              $3::text IS NULL
              OR EXISTS (
                  SELECT 1
                  FROM organization_memberships AS membership
                  WHERE membership.organization_id = $3
                    AND membership.principal_id = principal.id
                    AND membership.status = 'active'
              )
          )
        ORDER BY principal.updated_at DESC, principal.id
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(principal_type)
    .bind(active)
    .bind(organization_id)
    .bind(limit.saturating_add(1))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    Ok((rows, has_more))
}

/// Fetch one Principal only when it belongs to the verified Tenant scope.
pub async fn get_principal_by_id_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    principal_id: &str,
) -> Result<Option<Principal>> {
    let mut transaction =
        begin_principal_scope_transaction(pool, actor_principal_id, organization_id).await?;
    let principal = sqlx::query_as::<_, Principal>(
        r#"
        SELECT principal.id, principal.principal_type, principal.subject,
               principal.ref_id, principal.display_name, principal.active,
               principal.created_at, principal.updated_at
        FROM principals AS principal
        WHERE principal.id = $1
          AND (
              $2::text IS NULL
              OR EXISTS (
                  SELECT 1
                  FROM organization_memberships AS membership
                  WHERE membership.organization_id = $2
                    AND membership.principal_id = principal.id
                    AND membership.status = 'active'
              )
          )
        "#,
    )
    .bind(principal_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(principal)
}

pub async fn ensure_user_principal(pool: &PgPool, user_id: &str) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let row = sqlx::query("SELECT username, active FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *transaction)
        .await?;

    let principal = match row {
        Some(row) => {
            let username: String = row.get("username");
            let active: bool = row.get("active");
            Some(
                upsert_principal_in_transaction(
                    &mut transaction,
                    "user",
                    user_id,
                    &username,
                    active,
                )
                .await?,
            )
        }
        None => None,
    };
    transaction.commit().await?;
    Ok(principal)
}

pub async fn ensure_client_principal(pool: &PgPool, client_id: &str) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let row = sqlx::query("SELECT name, active FROM clients WHERE id = $1")
        .bind(client_id)
        .fetch_optional(&mut *transaction)
        .await?;

    let principal = match row {
        Some(row) => {
            let name: String = row.get("name");
            let active: bool = row.get("active");
            Some(
                upsert_principal_in_transaction(
                    &mut transaction,
                    "client",
                    client_id,
                    &name,
                    active,
                )
                .await?,
            )
        }
        None => None,
    };
    transaction.commit().await?;
    Ok(principal)
}

pub async fn ensure_service_principal(
    pool: &PgPool,
    service_id: &str,
) -> Result<Option<Principal>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let row = sqlx::query("SELECT name, active FROM service_clients WHERE service_id = $1")
        .bind(service_id)
        .fetch_optional(&mut *transaction)
        .await?;

    let principal = match row {
        Some(row) => {
            let name: String = row.get("name");
            let active: bool = row.get("active");
            Some(
                upsert_principal_in_transaction(
                    &mut transaction,
                    "service",
                    service_id,
                    &name,
                    active,
                )
                .await?,
            )
        }
        None => None,
    };
    transaction.commit().await?;
    Ok(principal)
}

pub async fn assign_role_to_principal(
    pool: &PgPool,
    principal_id: &str,
    role_id: &str,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let principal = sqlx::query("SELECT principal_type, ref_id FROM principals WHERE id = $1")
        .bind(principal_id)
        .fetch_optional(&mut *transaction)
        .await?;

    let Some(principal) = principal else {
        anyhow::bail!("principal_or_role_not_found");
    };

    let principal_type: String = principal.get("principal_type");
    let principal_ref_id: String = principal.get("ref_id");
    // User-role assignment locks this same row before it reads role metadata.
    // Follow the same order here to avoid a user/principal API deadlock.
    let user_class = if principal_type == "user" {
        sqlx::query("SELECT user_class FROM users WHERE id = $1 FOR UPDATE")
            .bind(&principal_ref_id)
            .fetch_optional(&mut *transaction)
            .await?
            .map(|row| row.get::<String, _>("user_class"))
    } else {
        None
    };
    let row = sqlx::query("SELECT name, assignable_to, scope FROM roles WHERE id = $1 FOR SHARE")
        .bind(role_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(row) = row else {
        anyhow::bail!("principal_or_role_not_found");
    };
    let role_name: String = row.get("name");
    let assignable_to: String = row.get("assignable_to");
    let scope: String = row.get("scope");
    crate::db::ensure_platform_role_assignment(role_id, &assignable_to, &scope, &principal_type)?;
    if principal_type == "user" {
        crate::db::ensure_user_can_receive_platform_role(
            role_id,
            &role_name,
            &assignable_to,
            &scope,
            user_class
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("user_not_found: {}", principal_ref_id))?,
        )?;
    }

    if principal_type == "user" {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&principal_ref_id)
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
    }
    sqlx::query(
        "INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(principal_id)
    .bind(role_id)
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;
    Ok(())
}

pub async fn sync_user_roles_to_principal(pool: &PgPool, user_id: &str) -> Result<()> {
    let Some(principal) = ensure_user_principal(pool, user_id).await? else {
        return Ok(());
    };

    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    // Follow the user-first lock order of grant and revoke. Synchronization
    // must not recreate a revoked binding or race a role type change.
    let user_class: Option<String> =
        sqlx::query_scalar("SELECT user_class FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if user_class.as_deref() != Some(crate::models::USER_CLASS_INTERNAL_EMPLOYEE) {
        transaction.commit().await?;
        return Ok(());
    }

    sqlx::query(
        r#"
        WITH compatible_roles AS (
            SELECT ur.role_id, ur.assigned_at
            FROM user_roles ur
            INNER JOIN roles r ON r.id = ur.role_id
            WHERE ur.user_id = $2
              AND r.assignable_to IN ('all', 'user')
              AND r.scope = 'platform'
            ORDER BY r.id
            FOR SHARE OF r
        )
        INSERT INTO principal_roles (principal_id, role_id, assigned_at)
        SELECT $1, role_id, assigned_at FROM compatible_roles
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(&principal.id)
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(())
}

pub async fn revoke_role_from_principal(
    pool: &PgPool,
    principal_id: &str,
    role_id: &str,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let principal = sqlx::query("SELECT principal_type, ref_id FROM principals WHERE id = $1")
        .bind(principal_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(principal) = principal else {
        transaction.commit().await?;
        return Ok(false);
    };
    let principal_type: String = principal.get("principal_type");
    let ref_id: String = principal.get("ref_id");
    if principal_type == "user" {
        crate::db::rbac::enforce_last_platform_admin_guard(
            &mut transaction,
            &ref_id,
            crate::admin_guard::Operation::RevokeRole,
            Some(role_id),
        )
        .await?;
        // Keep the same user-first lock order as every human role writer.
        let user_exists = sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(&ref_id)
            .fetch_optional(&mut *transaction)
            .await?
            .is_some();
        if !user_exists {
            anyhow::bail!("user_not_found: {}", ref_id);
        }
    }
    let principal_result =
        sqlx::query("DELETE FROM principal_roles WHERE principal_id = $1 AND role_id = $2")
            .bind(principal_id)
            .bind(role_id)
            .execute(&mut *transaction)
            .await?;
    let user_rows_affected = if principal_type == "user" {
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2")
            .bind(&ref_id)
            .bind(role_id)
            .execute(&mut *transaction)
            .await?
            .rows_affected()
    } else {
        0
    };
    transaction.commit().await?;

    Ok(principal_result.rows_affected() > 0 || user_rows_affected > 0)
}

pub async fn get_principal_roles(pool: &PgPool, principal_id: &str) -> Result<Vec<Role>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let roles = sqlx::query_as::<_, Role>(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id
            FROM principal_roles pr
            WHERE pr.principal_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective
                ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT r.id, r.name, r.description, r.assignable_to, r.system, r.version, r.created_at, r.updated_at
        FROM roles r
        INNER JOIN effective_roles effective ON effective.role_id = r.id
        INNER JOIN principals principal ON principal.id = $1
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        WHERE r.scope = 'platform'
          AND (principal.principal_type <> 'user'
               OR u.user_class = 'internal_employee'
               OR r.name = 'ordinary_user')
        ORDER BY r.name
        "#,
    )
    .bind(principal_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(roles)
}

/// Lists roles that are effective only inside one live organization context.
///
/// The lifecycle predicates are repeated in the authorization query so a
/// membership or organization disabled after token issuance fails closed.
pub async fn get_principal_organization_roles(
    pool: &PgPool,
    principal_id: &str,
    organization_id: &str,
) -> Result<Vec<Role>> {
    let mut transaction =
        begin_principal_public_scope_transaction(pool, Some(organization_id)).await?;
    let roles = sqlx::query_as::<_, Role>(
        r#"
        SELECT r.id, r.name, r.description, r.assignable_to, r.system, r.version, r.created_at, r.updated_at
        FROM roles r
        INNER JOIN organization_role_bindings binding
            ON binding.role_id = r.id AND binding.scope = r.scope
        INNER JOIN organization_memberships membership
            ON membership.organization_id = binding.organization_id
           AND membership.principal_id = binding.principal_id
        INNER JOIN organizations organization ON organization.id = binding.organization_id
        INNER JOIN principals principal ON principal.id = binding.principal_id
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        WHERE binding.principal_id = $1
          AND binding.organization_id = $2
          AND r.scope = 'organization'
          AND r.organization_role_status = 'active'
          AND organization.status = 'active'
          AND membership.status = 'active'
          AND principal.active = TRUE
          AND (
              principal.principal_type <> 'user'
              OR (
                  u.active = TRUE
                  AND u.user_class IN ('internal_employee', 'external_customer')
                  AND (u.user_class <> 'external_customer' OR organization.kind = 'customer')
              )
          )
        ORDER BY r.name
        "#,
    )
    .bind(principal_id)
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(roles)
}

pub async fn get_principal_permissions(
    pool: &PgPool,
    principal_id: &str,
) -> Result<Vec<Permission>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr WHERE pr.principal_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT DISTINCT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM permissions p
        INNER JOIN role_permissions rp ON rp.permission_id = p.id
        INNER JOIN effective_roles effective ON effective.role_id = rp.role_id
        INNER JOIN roles r ON r.id = effective.role_id
        INNER JOIN principals principal ON principal.id = $1
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        WHERE r.scope = 'platform'
          AND (principal.principal_type <> 'user'
               OR u.user_class = 'internal_employee'
               OR r.name = 'ordinary_user')
        ORDER BY p.name
        "#,
    )
    .bind(principal_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(permissions)
}

/// Return effective roles inside an explicitly verified Tenant or Global scope.
pub async fn get_principal_roles_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    principal_id: &str,
) -> Result<Vec<Role>> {
    let mut transaction =
        begin_principal_scope_transaction(pool, actor_principal_id, organization_id).await?;
    let roles = if let Some(organization_id) = organization_id {
        sqlx::query_as::<_, Role>(
            r#"
            SELECT role.id, role.name, role.description, role.assignable_to,
                   role.system, role.version, role.created_at, role.updated_at
            FROM roles AS role
            INNER JOIN organization_role_bindings AS binding
                ON binding.role_id = role.id AND binding.scope = role.scope
            INNER JOIN organization_memberships AS membership
                ON membership.organization_id = binding.organization_id
               AND membership.principal_id = binding.principal_id
            INNER JOIN organizations AS organization
                ON organization.id = binding.organization_id
            WHERE binding.principal_id = $1
              AND binding.organization_id = $2
              AND role.scope = 'organization'
              AND role.organization_role_status = 'active'
              AND organization.status = 'active'
              AND membership.status = 'active'
            ORDER BY role.name
            "#,
        )
        .bind(principal_id)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
    } else {
        sqlx::query_as::<_, Role>(
            r#"
            WITH RECURSIVE effective_roles(role_id) AS (
                SELECT binding.role_id FROM principal_roles binding WHERE binding.principal_id = $1
                UNION
                SELECT inheritance.parent_role_id
                FROM role_inheritances inheritance
                INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
                WHERE inheritance.scope = 'platform'
            )
            SELECT role.id, role.name, role.description, role.assignable_to,
                   role.system, role.version, role.created_at, role.updated_at
            FROM roles AS role
            INNER JOIN effective_roles effective ON effective.role_id = role.id
            WHERE role.id = effective.role_id
              AND role.scope = 'platform'
            ORDER BY role.name
            "#,
        )
        .bind(principal_id)
        .fetch_all(&mut *transaction)
        .await?
    };
    transaction.commit().await?;
    Ok(roles)
}

/// Return effective permissions inside an explicitly verified Tenant or Global scope.
pub async fn get_principal_permissions_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    principal_id: &str,
) -> Result<Vec<Permission>> {
    let mut transaction =
        begin_principal_scope_transaction(pool, actor_principal_id, organization_id).await?;
    let permissions = if let Some(organization_id) = organization_id {
        sqlx::query_as::<_, Permission>(
            r#"
            SELECT DISTINCT permission.id, permission.name, permission.description,
                            permission.version, permission.created_at, permission.updated_at
            FROM permissions AS permission
            INNER JOIN role_permissions AS role_permission
                ON role_permission.permission_id = permission.id
            INNER JOIN roles AS role ON role.id = role_permission.role_id
            INNER JOIN organization_role_bindings AS binding
                ON binding.role_id = role.id AND binding.scope = role.scope
            INNER JOIN organization_memberships AS membership
                ON membership.organization_id = binding.organization_id
               AND membership.principal_id = binding.principal_id
            INNER JOIN organizations AS organization
                ON organization.id = binding.organization_id
            WHERE binding.principal_id = $1
              AND binding.organization_id = $2
              AND role.scope = 'organization'
              AND role.organization_role_status = 'active'
              AND organization.status = 'active'
              AND membership.status = 'active'
            ORDER BY permission.name
            "#,
        )
        .bind(principal_id)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
    } else {
        sqlx::query_as::<_, Permission>(
            r#"
            WITH RECURSIVE effective_roles(role_id) AS (
                SELECT binding.role_id FROM principal_roles binding WHERE binding.principal_id = $1
                UNION
                SELECT inheritance.parent_role_id
                FROM role_inheritances inheritance
                INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
                WHERE inheritance.scope = 'platform'
            )
            SELECT DISTINCT permission.id, permission.name, permission.description,
                            permission.version, permission.created_at, permission.updated_at
            FROM permissions AS permission
            INNER JOIN role_permissions AS role_permission
                ON role_permission.permission_id = permission.id
            INNER JOIN roles AS role ON role.id = role_permission.role_id
            INNER JOIN effective_roles effective ON effective.role_id = role.id
            WHERE role.id = effective.role_id
              AND role.scope = 'platform'
            ORDER BY permission.name
            "#,
        )
        .bind(principal_id)
        .fetch_all(&mut *transaction)
        .await?
    };
    transaction.commit().await?;
    Ok(permissions)
}

/// Lists permissions supplied by organization-scoped role bindings in one
/// active organization. Platform roles never participate in this query.
pub async fn get_principal_organization_permissions(
    pool: &PgPool,
    principal_id: &str,
    organization_id: &str,
) -> Result<Vec<Permission>> {
    let mut transaction =
        begin_principal_public_scope_transaction(pool, Some(organization_id)).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        r#"
        SELECT DISTINCT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM permissions p
        INNER JOIN role_permissions rp ON rp.permission_id = p.id
        INNER JOIN roles r ON r.id = rp.role_id
        INNER JOIN organization_role_bindings binding
            ON binding.role_id = r.id AND binding.scope = r.scope
        INNER JOIN organization_memberships membership
            ON membership.organization_id = binding.organization_id
           AND membership.principal_id = binding.principal_id
        INNER JOIN organizations organization ON organization.id = binding.organization_id
        INNER JOIN principals principal ON principal.id = binding.principal_id
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        WHERE binding.principal_id = $1
          AND binding.organization_id = $2
          AND r.scope = 'organization'
          AND r.organization_role_status = 'active'
          AND organization.status = 'active'
          AND membership.status = 'active'
          AND principal.active = TRUE
          AND (
              principal.principal_type <> 'user'
              OR (
                  u.active = TRUE
                  AND u.user_class IN ('internal_employee', 'external_customer')
                  AND (u.user_class <> 'external_customer' OR organization.kind = 'customer')
              )
          )
        ORDER BY p.name
        "#,
    )
    .bind(principal_id)
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(permissions)
}

pub async fn principal_has_permission(
    pool: &PgPool,
    principal_id: &str,
    permission_name: &str,
) -> Result<bool> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let row = sqlx::query(
        r#"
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
        INNER JOIN roles r ON r.id = effective.role_id
        INNER JOIN principals principal ON principal.id = $1
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        INNER JOIN role_permissions rp ON rp.role_id = effective.role_id
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE r.scope = 'platform'
          AND (principal.principal_type <> 'user'
               OR u.user_class = 'internal_employee'
               OR r.name = 'ordinary_user')
          AND (p.name = $2 OR p.name = '*:*:*')
        LIMIT 1
        "#,
    )
    .bind(principal_id)
    .bind(permission_name)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(row.is_some())
}

/// Checks one permission against live organization-scoped role bindings.
/// Platform bindings are intentionally excluded even for internal employees.
pub async fn principal_has_organization_permission(
    pool: &PgPool,
    principal_id: &str,
    organization_id: &str,
    permission_name: &str,
) -> Result<bool> {
    let mut transaction =
        begin_principal_public_scope_transaction(pool, Some(organization_id)).await?;
    let row = sqlx::query(
        r#"
        SELECT 1
        FROM organization_role_bindings binding
        INNER JOIN roles r ON r.id = binding.role_id AND r.scope = binding.scope
        INNER JOIN organization_memberships membership
            ON membership.organization_id = binding.organization_id
           AND membership.principal_id = binding.principal_id
        INNER JOIN organizations organization ON organization.id = binding.organization_id
        INNER JOIN principals principal ON principal.id = binding.principal_id
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        INNER JOIN role_permissions rp ON rp.role_id = binding.role_id
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE binding.principal_id = $1
          AND binding.organization_id = $2
          AND binding.scope = 'organization'
          AND r.organization_role_status = 'active'
          AND organization.status = 'active'
          AND membership.status = 'active'
          AND principal.active = TRUE
          AND (
              principal.principal_type <> 'user'
              OR (
                  u.active = TRUE
                  AND u.user_class IN ('internal_employee', 'external_customer')
                  AND (u.user_class <> 'external_customer' OR organization.kind = 'customer')
              )
          )
          AND (p.name = $3 OR p.name = '*:*:*')
        LIMIT 1
        "#,
    )
    .bind(principal_id)
    .bind(organization_id)
    .bind(permission_name)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(row.is_some())
}

/// Checks whether one live organization role grants the wildcard permission.
pub async fn principal_has_organization_wildcard_permission(
    pool: &PgPool,
    principal_id: &str,
    organization_id: &str,
) -> Result<bool> {
    principal_has_organization_permission(pool, principal_id, organization_id, "*:*:*").await
}

pub async fn principal_has_wildcard_permission(pool: &PgPool, principal_id: &str) -> Result<bool> {
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let row = sqlx::query(
        r#"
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
        INNER JOIN roles r ON r.id = effective.role_id
        INNER JOIN principals principal ON principal.id = $1
        LEFT JOIN users u ON principal.principal_type = 'user' AND u.id = principal.ref_id
        INNER JOIN role_permissions rp ON rp.role_id = effective.role_id
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE r.scope = 'platform'
          AND (principal.principal_type <> 'user'
               OR u.user_class = 'internal_employee'
               OR r.name = 'ordinary_user')
          AND p.name = '*:*:*'
        LIMIT 1
        "#,
    )
    .bind(principal_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(row.is_some())
}

pub async fn permission_for_resource(
    pool: &PgPool,
    app: &str,
    resource_type: &str,
    resource_code: &str,
    organization_id: Option<&str>,
) -> Result<Option<ResolvedResourcePermissionTarget>> {
    let mut transaction = begin_principal_public_scope_transaction(pool, organization_id).await?;
    let row = sqlx::query(
        r#"
        WITH candidate_resource AS (
            SELECT r.id, r.organization_id
            FROM resources r
            WHERE r.app = $1
              AND r.resource_type = $2
              AND r.code = $3
              AND r.active = TRUE
              AND (
                  ($4::TEXT IS NULL AND r.organization_id IS NULL)
                  OR (
                      $4::TEXT IS NOT NULL
                      AND (r.organization_id = $4 OR r.organization_id IS NULL)
                  )
              )
            ORDER BY CASE WHEN r.organization_id = $4 THEN 0 ELSE 1 END
            LIMIT 1
        )
        SELECT r.id, r.organization_id, p.name
        FROM candidate_resource r
        INNER JOIN resource_permissions rp ON rp.resource_id = r.id
        INNER JOIN permissions p ON p.id = rp.permission_id
        ORDER BY p.name
        LIMIT 1
        "#,
    )
    .bind(app)
    .bind(resource_type)
    .bind(resource_code)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(row.map(|row| ResolvedResourcePermissionTarget {
        permission_name: row.get("name"),
        resource_id: row.get("id"),
        organization_id: row.get("organization_id"),
    }))
}

pub async fn create_authorization_audit_log(
    pool: &PgPool,
    principal_id: Option<&str>,
    decision: &str,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    create_authorization_audit_log_in_organization(
        pool,
        None,
        principal_id,
        decision,
        permission_name,
        resource_id,
        detail,
    )
    .await
}

/// Records the signed tenant context for a decision without making it a
/// foreign key, so an audit row remains useful after an organization is archived.
pub async fn create_authorization_audit_log_in_organization(
    pool: &PgPool,
    organization_id: Option<&str>,
    principal_id: Option<&str>,
    decision: &str,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    // Authorization audit writes may record denied requests from principals
    // without active membership. The organization_id remains an exact audit
    // field, while the write uses explicit Global scope so archived or denied
    // organization contexts remain auditable without an unset connection.
    crate::db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        r#"
        INSERT INTO authorization_audit_logs
            (id, organization_id, principal_id, decision, permission_name, resource_id, detail)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(organization_id)
    .bind(principal_id)
    .bind(decision)
    .bind(permission_name)
    .bind(resource_id)
    .bind(detail)
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;

    Ok(())
}

/// Lists authorization decisions for administrators, with optional exact-match investigation filters.
pub async fn list_authorization_audit_logs(
    pool: &PgPool,
    principal_id: Option<&str>,
    decision: Option<&str>,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<AuthorizationAuditLog>> {
    list_authorization_audit_logs_in_organization(
        pool,
        None,
        principal_id,
        decision,
        permission_name,
        resource_id,
        limit,
        offset,
    )
    .await
}

/// Lists decision audits with an optional exact organization filter for
/// tenant-scoped investigations. Omitting the filter preserves platform admin
/// visibility across all scopes. The independent filters intentionally mirror
/// the public list query, so callers can keep every database predicate exact.
#[allow(clippy::too_many_arguments)]
pub async fn list_authorization_audit_logs_in_organization(
    pool: &PgPool,
    organization_id: Option<&str>,
    principal_id: Option<&str>,
    decision: Option<&str>,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<AuthorizationAuditLog>> {
    Ok(list_authorization_audit_logs_in_organization_page(
        pool,
        organization_id,
        principal_id,
        decision,
        permission_name,
        resource_id,
        limit,
        offset,
    )
    .await?
    .0)
}

/// Lists one bounded authorization-audit page and reports whether another page exists.
///
/// The extra row is read only to calculate `has_more`; it is removed before the
/// caller receives the page, so existing result ordering and row shapes remain stable.
#[allow(clippy::too_many_arguments)]
pub async fn list_authorization_audit_logs_in_organization_page(
    pool: &PgPool,
    organization_id: Option<&str>,
    principal_id: Option<&str>,
    decision: Option<&str>,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuthorizationAuditLog>, bool)> {
    // This compatibility list is used by platform administration and support
    // routes. Keep the exact organization filter in SQL while selecting an
    // explicit Global scope for the cross-organization read.
    let mut transaction = begin_principal_public_scope_transaction(pool, None).await?;
    let limit = limit.max(0);
    let logs = sqlx::query_as::<_, AuthorizationAuditLog>(
        r#"
        SELECT id, organization_id, principal_id, decision, permission_name, resource_id, detail, created_at
        FROM authorization_audit_logs
        WHERE ($1::TEXT IS NULL OR organization_id = $1)
          AND ($2::TEXT IS NULL OR principal_id = $2)
          AND ($3::TEXT IS NULL OR decision = $3)
          AND ($4::TEXT IS NULL OR permission_name = $4)
          AND ($5::TEXT IS NULL OR resource_id = $5)
        ORDER BY created_at DESC, id DESC
        LIMIT $6 OFFSET $7
        "#,
    )
    .bind(organization_id)
    .bind(principal_id)
    .bind(decision)
    .bind(permission_name)
    .bind(resource_id)
    .bind(limit.saturating_add(1))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;

    let has_more = logs.len() > limit as usize;
    let mut logs = logs;
    logs.truncate(limit as usize);
    transaction.commit().await?;
    Ok((logs, has_more))
}

/// List authorization audits in one verified Tenant or explicit Global scope.
#[allow(clippy::too_many_arguments)]
pub async fn list_authorization_audit_logs_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    principal_id: Option<&str>,
    decision: Option<&str>,
    permission_name: Option<&str>,
    resource_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuthorizationAuditLog>, bool)> {
    // A platform administrator may apply an organization filter while staying
    // in explicit Global scope. A Tenant administrator must provide the actor
    // principal so the organization is verified from active membership.
    let mut transaction = pool.begin().await?;
    if let Some(actor_principal_id) = actor_principal_id {
        let organization_id = organization_id
            .ok_or_else(|| anyhow::anyhow!("principal_tenant_scope_requires_organization"))?;
        crate::db::set_tenant_context_for_organization(
            &mut transaction,
            actor_principal_id,
            organization_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let limit = limit.max(0);
    let logs = sqlx::query_as::<_, AuthorizationAuditLog>(
        r#"
        SELECT id, organization_id, principal_id, decision, permission_name,
               resource_id, detail, created_at
        FROM authorization_audit_logs
        WHERE ($1::text IS NULL OR organization_id = $1)
          AND ($2::text IS NULL OR principal_id = $2)
          AND ($3::text IS NULL OR decision = $3)
          AND ($4::text IS NULL OR permission_name = $4)
          AND ($5::text IS NULL OR resource_id = $5)
        ORDER BY created_at DESC, id DESC
        LIMIT $6 OFFSET $7
        "#,
    )
    .bind(organization_id)
    .bind(principal_id)
    .bind(decision)
    .bind(permission_name)
    .bind(resource_id)
    .bind(limit.saturating_add(1))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = logs.len() > limit as usize;
    let mut logs = logs;
    logs.truncate(limit as usize);
    transaction.commit().await?;
    Ok((logs, has_more))
}

/// Deletes authorization decisions older than the configured retention window.
pub async fn cleanup_old_authorization_audit_logs(
    pool: &PgPool,
    retention_days: i64,
) -> Result<u64> {
    let mut transaction = pool.begin().await?;
    // Authorization-audit retention is a platform maintenance task and must
    // use explicit Global scope before deleting Tenant and platform rows.
    crate::db::set_global_scope(&mut transaction).await?;
    let result = sqlx::query(
        "DELETE FROM authorization_audit_logs
         WHERE created_at < NOW() - ($1::text || ' days')::interval",
    )
    .bind(retention_days)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(result.rows_affected())
}

/// Delete authorization audits only inside one verified scope.
pub async fn cleanup_old_authorization_audit_logs_in_verified_scope(
    pool: &PgPool,
    actor_principal_id: Option<&str>,
    organization_id: Option<&str>,
    retention_days: i64,
) -> Result<u64> {
    let mut transaction =
        begin_principal_scope_transaction(pool, actor_principal_id, organization_id).await?;
    let result = sqlx::query(
        "DELETE FROM authorization_audit_logs
         WHERE created_at < NOW() - ($1::text || ' days')::interval
           AND ($2::text IS NULL OR organization_id = $2)",
    )
    .bind(retention_days)
    .bind(organization_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected())
}
