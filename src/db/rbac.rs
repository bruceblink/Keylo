use anyhow::Result;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use uuid::Uuid;

use crate::models::*;

/// Start a transaction for platform role and permission metadata.
///
/// Role definitions, permission definitions, role-permission bindings, and
/// their history are platform records. Their writers must select Global
/// explicitly before reading or changing the compatibility tables.
async fn begin_platform_scope_transaction<'a>(
    pool: &'a PgPool,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

pub fn valid_role_assignable_to(assignable_to: &str) -> bool {
    matches!(
        assignable_to,
        "user" | "service" | "device" | "client" | "all"
    )
}

pub fn ensure_role_assignable_to_principal_type(
    role_id: &str,
    assignable_to: &str,
    principal_type: &str,
) -> Result<()> {
    if !valid_role_assignable_to(assignable_to) {
        anyhow::bail!("invalid_role_assignable_to: role={}", role_id);
    }

    if assignable_to != "all" && assignable_to != principal_type {
        anyhow::bail!(
            "role_not_assignable_to_principal_type: role={}, principal_type={}",
            role_id,
            principal_type
        );
    }

    Ok(())
}

/// Validates the platform-only storage used by `principal_roles`.
/// Organization roles deliberately use `organization_role_bindings` so they never
/// become global permissions by accident.
pub fn ensure_platform_role_assignment(
    role_id: &str,
    assignable_to: &str,
    scope: &str,
    principal_type: &str,
) -> Result<()> {
    if scope != ROLE_SCOPE_PLATFORM {
        anyhow::bail!(
            "organization_role_requires_organization_binding: role={}",
            role_id
        );
    }

    ensure_role_assignable_to_principal_type(role_id, assignable_to, principal_type)
}

/// Prevents customer accounts from receiving platform-wide permissions.
/// Human organization roles are intentionally assigned through memberships instead.
pub fn ensure_user_can_receive_platform_role(
    role_id: &str,
    role_name: &str,
    assignable_to: &str,
    scope: &str,
    user_class: &str,
) -> Result<()> {
    ensure_platform_role_assignment(role_id, assignable_to, scope, "user")?;

    // 客户托管账号的只读默认角色不适用于个人账号或未知类型。
    if !is_managed_user_class(user_class) {
        anyhow::bail!("platform_role_requires_managed_account: role={}", role_id);
    }
    if user_class != USER_CLASS_INTERNAL_EMPLOYEE && role_name != ORDINARY_USER_ROLE_NAME {
        anyhow::bail!(
            "external_customer_cannot_receive_platform_role: role={}",
            role_id
        );
    }

    Ok(())
}

/// Adds a platform-only parent -> child inheritance edge. The database trigger
/// remains the final cycle guard for concurrent writers.
pub async fn add_platform_role_inheritance(
    pool: &PgPool,
    parent_role_id: &str,
    child_role_id: &str,
) -> Result<()> {
    if parent_role_id == child_role_id {
        anyhow::bail!("role_inheritance_cycle");
    }
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let rows =
        sqlx::query("SELECT id, scope FROM roles WHERE id = $1 OR id = $2 ORDER BY id FOR UPDATE")
            .bind(parent_role_id)
            .bind(child_role_id)
            .fetch_all(&mut *transaction)
            .await?;
    let scopes = rows
        .into_iter()
        .map(|row| (row.get::<String, _>("id"), row.get::<String, _>("scope")))
        .collect::<HashMap<_, _>>();
    if scopes.len() != 2 {
        anyhow::bail!("role_not_found");
    }
    if scopes.get(parent_role_id).map(String::as_str) != Some(ROLE_SCOPE_PLATFORM)
        || scopes.get(child_role_id).map(String::as_str) != Some(ROLE_SCOPE_PLATFORM)
    {
        anyhow::bail!("role_inheritance_scope_mismatch");
    }
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_inheritances WHERE parent_role_id = $1 AND child_role_id = $2 AND scope = $3)",
    )
    .bind(parent_role_id)
    .bind(child_role_id)
    .bind(ROLE_SCOPE_PLATFORM)
    .fetch_one(&mut *transaction)
    .await?;
    if duplicate {
        anyhow::bail!("role_inheritance_duplicate");
    }
    sqlx::query(
        "INSERT INTO role_inheritances (parent_role_id, child_role_id, scope) VALUES ($1, $2, $3)",
    )
    .bind(parent_role_id)
    .bind(child_role_id)
    .bind(ROLE_SCOPE_PLATFORM)
    .execute(&mut *transaction)
    .await
    .map_err(|error| anyhow::anyhow!("role_inheritance_insert_failed: {error}"))?;
    transaction.commit().await?;
    Ok(())
}

/// Removes one platform inheritance edge.
pub async fn revoke_platform_role_inheritance(
    pool: &PgPool,
    parent_role_id: &str,
    child_role_id: &str,
) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let result = sqlx::query(
        "DELETE FROM role_inheritances WHERE parent_role_id = $1 AND child_role_id = $2 AND scope = $3",
    )
    .bind(parent_role_id)
    .bind(child_role_id)
    .bind(ROLE_SCOPE_PLATFORM)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() == 1)
}

/// Lists platform inheritance edges in deterministic order.
pub async fn list_platform_role_inheritances(pool: &PgPool) -> Result<Vec<RoleInheritance>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let edges = sqlx::query_as::<_, RoleInheritance>(
        "SELECT parent_role_id, child_role_id, scope, created_at FROM role_inheritances WHERE scope = $1 ORDER BY parent_role_id, child_role_id",
    )
    .bind(ROLE_SCOPE_PLATFORM)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(edges)
}

/// Role writers take an exclusive row lock before checking existing bindings.
/// Every grant holds a conflicting role lock until its binding transaction commits.
async fn lock_role_for_update(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    role_id: &str,
) -> Result<bool> {
    Ok(sqlx::query("SELECT 1 FROM roles WHERE id = $1 FOR UPDATE")
        .bind(role_id)
        .fetch_optional(&mut **transaction)
        .await?
        .is_some())
}

async fn ensure_role_assignable_to_update_is_compatible(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    role_id: &str,
    assignable_to: &str,
) -> Result<()> {
    if !valid_role_assignable_to(assignable_to) {
        anyhow::bail!("invalid_assignable_to");
    }
    if assignable_to == "all" {
        return Ok(());
    }

    // Include inactive memberships: a retained binding must remain compatible
    // if its organization or Principal is reactivated later.
    let conflicting_principal: Option<String> = sqlx::query_scalar(
        r#"
        SELECT principal_type
        FROM (
            SELECT p.principal_type
            FROM principal_roles pr
            INNER JOIN principals p ON p.id = pr.principal_id
            WHERE pr.role_id = $1
            UNION ALL
            SELECT p.principal_type
            FROM organization_role_bindings binding
            INNER JOIN principals p ON p.id = binding.principal_id
            WHERE binding.role_id = $1
        ) AS bindings
        WHERE principal_type <> $2
        LIMIT 1
        "#,
    )
    .bind(role_id)
    .bind(assignable_to)
    .fetch_optional(&mut **transaction)
    .await?;

    if let Some(principal_type) = conflicting_principal {
        anyhow::bail!(
            "role_assignable_to_conflicts_with_existing_assignments: role={}, assignable_to={}, existing_principal_type={}",
            role_id,
            assignable_to,
            principal_type
        );
    }

    Ok(())
}

/// 角色相关数据库操作
/// 创建角色
pub async fn create_role(pool: &PgPool, name: &str, description: Option<&str>) -> Result<Role> {
    create_role_with_options(pool, name, description, "all", false).await
}

pub async fn create_role_with_options(
    pool: &PgPool,
    name: &str,
    description: Option<&str>,
    assignable_to: &str,
    system: bool,
) -> Result<Role> {
    create_role_with_scope(
        pool,
        name,
        description,
        assignable_to,
        system,
        ROLE_SCOPE_PLATFORM,
    )
    .await
}

/// Creates an organization-only role. Its scope is immutable through the
/// existing platform role update API so a tenant role cannot become global.
pub async fn create_organization_role(
    pool: &PgPool,
    name: &str,
    description: Option<&str>,
    assignable_to: &str,
) -> Result<Role> {
    create_role_with_scope(
        pool,
        name,
        description,
        assignable_to,
        false,
        ROLE_SCOPE_ORGANIZATION,
    )
    .await
}

/// Inserts a role with an immutable scope chosen by the caller-facing wrapper.
async fn create_role_with_scope(
    pool: &PgPool,
    name: &str,
    description: Option<&str>,
    assignable_to: &str,
    system: bool,
    scope: &str,
) -> Result<Role> {
    if !valid_role_assignable_to(assignable_to) {
        anyhow::bail!("invalid_assignable_to");
    }
    if !matches!(scope, ROLE_SCOPE_PLATFORM | ROLE_SCOPE_ORGANIZATION) {
        anyhow::bail!("invalid_role_scope");
    }

    let id = Uuid::new_v4().to_string();
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_platform_scope_transaction(pool).await?;

    let role = sqlx::query_as::<_, Role>(
        r#"
        INSERT INTO roles (id, name, description, assignable_to, system, scope, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id, name, description, assignable_to, system, version, created_at, updated_at
        "#,
    )
    .bind(&id)
    .bind(name)
    .bind(description)
    .bind(assignable_to)
    .bind(system)
    .bind(scope)
    .bind(now)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(role)
}

/// 获取所有角色
pub async fn get_all_roles(pool: &PgPool) -> Result<Vec<Role>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let roles = sqlx::query_as::<_, Role>(
        "SELECT id, name, description, assignable_to, system, version, created_at, updated_at FROM roles ORDER BY name",
    )
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(roles)
}

/// Return a bounded role page while preserving the legacy unbounded helper.
pub async fn get_roles_page(pool: &PgPool, limit: i64, offset: i64) -> Result<(Vec<Role>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let mut roles = sqlx::query_as::<_, Role>(
        "SELECT id, name, description, assignable_to, system, version, created_at, updated_at FROM roles ORDER BY name, id LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = roles.len() > limit as usize;
    if has_more {
        roles.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((roles, has_more))
}

/// 根据ID获取角色
pub async fn get_role_by_id(pool: &PgPool, role_id: &str) -> Result<Option<Role>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let role = sqlx::query_as::<_, Role>(
        "SELECT id, name, description, assignable_to, system, version, created_at, updated_at FROM roles WHERE id = $1",
    )
    .bind(role_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(role)
}

/// 根据名称获取角色
pub async fn get_role_by_name(pool: &PgPool, name: &str) -> Result<Option<Role>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let role = sqlx::query_as::<_, Role>(
        "SELECT id, name, description, assignable_to, system, version, created_at, updated_at FROM roles WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(role)
}

/// 更新角色
pub async fn update_role(
    pool: &PgPool,
    role_id: &str,
    name: Option<&str>,
    description: Option<&str>,
    assignable_to: Option<&str>,
    system: Option<bool>,
    expected_version: Option<i64>,
) -> Result<Option<Role>> {
    if assignable_to.is_some_and(|value| !valid_role_assignable_to(value)) {
        anyhow::bail!("invalid_assignable_to");
    }
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    if !lock_role_for_update(&mut transaction, role_id).await? {
        transaction.commit().await?;
        return Ok(None);
    }
    if let Some(assignable_to) = assignable_to {
        ensure_role_assignable_to_update_is_compatible(&mut transaction, role_id, assignable_to)
            .await?;
    }

    let now = chrono::Local::now().naive_utc();

    let role = sqlx::query_as::<_, Role>(
        r#"
        UPDATE roles
        SET name = COALESCE($2, name),
            description = COALESCE($3, description),
            assignable_to = COALESCE($4, assignable_to),
            system = COALESCE($5, system),
            version = version + 1,
            updated_at = $6
        WHERE id = $1 AND ($7::BIGINT IS NULL OR version = $7)
        RETURNING id, name, description, assignable_to, system, version, created_at, updated_at
        "#,
    )
    .bind(role_id)
    .bind(name)
    .bind(description)
    .bind(assignable_to)
    .bind(system)
    .bind(now)
    .bind(expected_version)
    .fetch_optional(&mut *transaction)
    .await?;

    transaction.commit().await?;
    Ok(role)
}

/// Stores immutable before/after role snapshots so administrators can investigate a configuration change.
pub async fn create_role_change_history(
    pool: &PgPool,
    actor: Option<&str>,
    change_reason: Option<&str>,
    before: &Role,
    after: &Role,
) -> Result<()> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    sqlx::query(
        r#"
        INSERT INTO object_change_history
            (object_type, id, object_id, version, actor, change_reason, before_state, after_state)
        VALUES ('role', $1, $2, $3, $4, $5, $6, $7)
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

/// Lists role change snapshots from newest to oldest for a bounded administrator investigation view.
pub async fn list_role_change_history(
    pool: &PgPool,
    role_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<RoleChangeHistory>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let history = sqlx::query_as::<_, RoleChangeHistory>(
        r#"
        SELECT id, object_id AS role_id, version, actor, change_reason, before_state, after_state, created_at
        FROM object_change_history
        WHERE object_type = 'role' AND object_id = $1
        ORDER BY version DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(role_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(history)
}

/// Loads one recorded role change whose before_state is the exact target for a revert operation.
pub async fn get_role_change_history(
    pool: &PgPool,
    role_id: &str,
    version: i64,
) -> Result<Option<RoleChangeHistory>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let history = sqlx::query_as::<_, RoleChangeHistory>(
        r#"
        SELECT id, object_id AS role_id, version, actor, change_reason, before_state, after_state, created_at
        FROM object_change_history
        WHERE object_type = 'role' AND object_id = $1 AND version = $2
        "#,
    )
    .bind(role_id)
    .bind(version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(history)
}

/// Restores every mutable role field from a historical snapshot when the current version still matches.
pub async fn restore_role(
    pool: &PgPool,
    role_id: &str,
    target: &Role,
    expected_version: i64,
) -> Result<Option<Role>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    if !lock_role_for_update(&mut transaction, role_id).await? {
        transaction.commit().await?;
        return Ok(None);
    }
    ensure_role_assignable_to_update_is_compatible(
        &mut transaction,
        role_id,
        &target.assignable_to,
    )
    .await?;

    let role = sqlx::query_as::<_, Role>(
        r#"
        UPDATE roles
        SET name = $2,
            description = $3,
            assignable_to = $4,
            system = $5,
            version = version + 1,
            updated_at = NOW()
        WHERE id = $1 AND version = $6
        RETURNING id, name, description, assignable_to, system, version, created_at, updated_at
        "#,
    )
    .bind(role_id)
    .bind(&target.name)
    .bind(&target.description)
    .bind(&target.assignable_to)
    .bind(target.system)
    .bind(expected_version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(role)
}

/// 删除角色
pub async fn delete_role(pool: &PgPool, role_id: &str) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let result = sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(result.rows_affected() > 0)
}

/// 权限相关数据库操作
/// 创建权限
pub async fn create_permission(
    pool: &PgPool,
    name: &str,
    description: Option<&str>,
) -> Result<Permission> {
    let id = Uuid::new_v4().to_string();
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_platform_scope_transaction(pool).await?;

    let permission = sqlx::query_as::<_, Permission>(
        r#"
        INSERT INTO permissions (id, name, description, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, name, description, version, created_at, updated_at
        "#,
    )
    .bind(&id)
    .bind(name)
    .bind(description)
    .bind(now)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permission)
}

/// 获取所有权限
pub async fn get_all_permissions(pool: &PgPool) -> Result<Vec<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        "SELECT id, name, description, version, created_at, updated_at FROM permissions ORDER BY name",
    )
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permissions)
}

/// Return a bounded permission page, optionally constrained by a name prefix.
pub async fn get_permissions_page(
    pool: &PgPool,
    prefix: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Permission>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let pattern = prefix.map(|value| format!("{value}%"));
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let mut permissions = sqlx::query_as::<_, Permission>(
        "SELECT id, name, description, version, created_at, updated_at FROM permissions WHERE ($1::text IS NULL OR name LIKE $1) ORDER BY name, id LIMIT $2 OFFSET $3",
    )
    .bind(pattern)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = permissions.len() > limit as usize;
    if has_more {
        permissions.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((permissions, has_more))
}

/// 按前缀获取权限
pub async fn get_permissions_by_prefix(pool: &PgPool, prefix: &str) -> Result<Vec<Permission>> {
    let pattern = format!("{}%", prefix);
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        "SELECT id, name, description, version, created_at, updated_at FROM permissions WHERE name LIKE $1 ORDER BY name",
    )
    .bind(pattern)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permissions)
}

/// 根据ID获取权限
pub async fn get_permission_by_id(
    pool: &PgPool,
    permission_id: &str,
) -> Result<Option<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permission = sqlx::query_as::<_, Permission>(
        "SELECT id, name, description, version, created_at, updated_at FROM permissions WHERE id = $1",
    )
    .bind(permission_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permission)
}

/// 根据名称获取权限
pub async fn get_permission_by_name(pool: &PgPool, name: &str) -> Result<Option<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permission = sqlx::query_as::<_, Permission>(
        "SELECT id, name, description, version, created_at, updated_at FROM permissions WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permission)
}

/// 更新权限
pub async fn update_permission(
    pool: &PgPool,
    permission_id: &str,
    name: Option<&str>,
    description: Option<&str>,
    expected_version: Option<i64>,
) -> Result<Option<Permission>> {
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_platform_scope_transaction(pool).await?;

    let permission = sqlx::query_as::<_, Permission>(
        r#"
        UPDATE permissions
        SET name = COALESCE($2, name),
            description = COALESCE($3, description),
            version = version + 1,
            updated_at = $4
        WHERE id = $1 AND ($5::BIGINT IS NULL OR version = $5)
        RETURNING id, name, description, version, created_at, updated_at
        "#,
    )
    .bind(permission_id)
    .bind(name)
    .bind(description)
    .bind(now)
    .bind(expected_version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permission)
}

/// Stores immutable before/after permission snapshots for administrator investigations and rollback planning.
pub async fn create_permission_change_history(
    pool: &PgPool,
    actor: Option<&str>,
    change_reason: Option<&str>,
    before: &Permission,
    after: &Permission,
) -> Result<()> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    sqlx::query(
        r#"
        INSERT INTO object_change_history
            (object_type, id, object_id, version, actor, change_reason, before_state, after_state)
        VALUES ('permission', $1, $2, $3, $4, $5, $6, $7)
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

/// Lists permission snapshots from newest to oldest with bounded pagination.
pub async fn list_permission_change_history(
    pool: &PgPool,
    permission_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<PermissionChangeHistory>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let history = sqlx::query_as::<_, PermissionChangeHistory>(
        r#"
        SELECT id, object_id AS permission_id, version, actor, change_reason, before_state, after_state,
               created_at
        FROM object_change_history
        WHERE object_type = 'permission' AND object_id = $1
        ORDER BY version DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(permission_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(history)
}

/// Loads one recorded permission change whose before_state is the exact target for a revert.
pub async fn get_permission_change_history(
    pool: &PgPool,
    permission_id: &str,
    version: i64,
) -> Result<Option<PermissionChangeHistory>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let history = sqlx::query_as::<_, PermissionChangeHistory>(
        r#"
        SELECT id, object_id AS permission_id, version, actor, change_reason, before_state, after_state,
               created_at
        FROM object_change_history
        WHERE object_type = 'permission' AND object_id = $1 AND version = $2
        "#,
    )
    .bind(permission_id)
    .bind(version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(history)
}

/// Restores every mutable permission field from a snapshot when the caller still has the current version.
pub async fn restore_permission(
    pool: &PgPool,
    permission_id: &str,
    target: &Permission,
    expected_version: i64,
) -> Result<Option<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permission = sqlx::query_as::<_, Permission>(
        r#"
        UPDATE permissions
        SET name = $2,
            description = $3,
            version = version + 1,
            updated_at = NOW()
        WHERE id = $1 AND version = $4
        RETURNING id, name, description, version, created_at, updated_at
        "#,
    )
    .bind(permission_id)
    .bind(&target.name)
    .bind(&target.description)
    .bind(expected_version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(permission)
}

/// 删除权限
pub async fn delete_permission(pool: &PgPool, permission_id: &str) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let result = sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(permission_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(result.rows_affected() > 0)
}

/// 用户角色关系操作
/// 为用户分配角色
pub async fn assign_role_to_user(pool: &PgPool, user_id: &str, role_id: &str) -> Result<()> {
    assign_roles_to_user_batch(pool, user_id, &[role_id.to_string()]).await
}

/// 为用户批量分配角色
pub async fn assign_roles_to_user_batch(
    pool: &PgPool,
    user_id: &str,
    role_ids: &[String],
) -> Result<()> {
    let principal = crate::db::ensure_user_principal(pool, user_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("user_not_found"))?;
    let mut normalized_role_ids: Vec<String> = role_ids
        .iter()
        .map(|role_id| role_id.trim().to_string())
        .filter(|role_id| !role_id.is_empty())
        .collect();
    normalized_role_ids.sort();
    normalized_role_ids.dedup();

    if normalized_role_ids.is_empty() {
        return Ok(());
    }

    let mut transaction = pool.begin().await?;
    // 平台角色写入主体绑定，组织角色由独立入口处理。
    crate::db::set_global_scope(&mut transaction).await?;
    // Lock the user before checking class and writing roles so a concurrent
    // demotion cannot race a platform-role assignment.
    let user_class: String = sqlx::query("SELECT user_class FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *transaction)
        .await?
        .map(|row| row.get("user_class"))
        .ok_or_else(|| anyhow::anyhow!("user_not_found"))?;
    let role_rows = sqlx::query(
        r#"
        SELECT id, name, assignable_to, scope
        FROM roles
        WHERE id = ANY($1)
        ORDER BY id
        FOR SHARE
        "#,
    )
    .bind(&normalized_role_ids)
    .fetch_all(&mut *transaction)
    .await?;
    let mut roles_by_id = std::collections::HashMap::new();
    for row in role_rows {
        let role_id: String = row.get("id");
        let role_name: String = row.get("name");
        let assignable_to: String = row.get("assignable_to");
        let scope: String = row.get("scope");
        roles_by_id.insert(role_id, (role_name, assignable_to, scope));
    }

    for role_id in &normalized_role_ids {
        let Some((role_name, assignable_to, scope)) = roles_by_id.get(role_id) else {
            anyhow::bail!("role_not_found");
        };
        ensure_user_can_receive_platform_role(
            role_id,
            role_name,
            assignable_to,
            scope,
            &user_class,
        )?;
    }

    for role_id in &normalized_role_ids {
        sqlx::query(
            "INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&principal.id)
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
    }

    transaction.commit().await?;
    Ok(())
}

/// 撤销用户的角色
pub async fn revoke_role_from_user(pool: &PgPool, user_id: &str, role_id: &str) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    enforce_last_platform_admin_guard(
        &mut transaction,
        user_id,
        crate::admin_guard::Operation::RevokeRole,
        Some(role_id),
    )
    .await?;
    let user_exists = sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *transaction)
        .await?
        .is_some();
    if !user_exists {
        transaction.commit().await?;
        return Ok(false);
    }

    // 撤销统一主体绑定，数据库同步撤销安装者专属授权。
    let principal_result = sqlx::query(
        "DELETE FROM principal_roles WHERE principal_id IN (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1) AND role_id = $2",
    )
    .bind(user_id)
    .bind(role_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(principal_result.rows_affected() > 0)
}

/// 获取用户的所有角色
pub async fn get_user_roles(pool: &PgPool, user_id: &str) -> Result<Vec<Role>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let roles = sqlx::query_as::<_, Role>(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id
            WHERE principal.principal_type = 'user' AND principal.ref_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT r.id, r.name, r.description, r.assignable_to, r.system, r.version, r.created_at, r.updated_at
        FROM roles r
        INNER JOIN effective_roles effective ON effective.role_id = r.id
        INNER JOIN users u ON u.id = $1
        WHERE u.id = $1
          AND r.scope = 'platform'
          AND (u.user_class = 'internal_employee' OR r.name = 'ordinary_user')
        ORDER BY r.name
        "#,
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(roles)
}

/// 获取角色的所有用户
pub async fn get_role_users(pool: &PgPool, role_id: &str) -> Result<Vec<String>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let rows = sqlx::query("SELECT p.ref_id AS user_id FROM principal_roles pr
        JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user' WHERE pr.role_id = $1")
        .bind(role_id)
        .fetch_all(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(rows.into_iter().map(|r| r.get("user_id")).collect())
}

/// 检查用户是否有特定角色
pub async fn user_has_role(pool: &PgPool, user_id: &str, role_name: &str) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let row = sqlx::query(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id
            WHERE principal.principal_type = 'user' AND principal.ref_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT COUNT(*) as count
        FROM effective_roles effective
        INNER JOIN roles r ON effective.role_id = r.id
        INNER JOIN users u ON u.id = $1
        WHERE u.id = $1
          AND r.name = $2
          AND r.scope = 'platform'
          AND (u.user_class = 'internal_employee' OR r.name = 'ordinary_user')
        "#,
    )
    .bind(user_id)
    .bind(role_name)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let count: i64 = row.get::<Option<i64>, _>("count").unwrap_or(0);
    Ok(count > 0)
}

/// Resolves live platform-admin authority for a human account.
/// This deliberately checks both account class and role scope so old customer
/// bindings cannot mint or keep management access.
pub async fn user_is_platform_admin(pool: &PgPool, user_id: &str) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let row = sqlx::query(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id
            WHERE principal.principal_type = 'user' AND principal.ref_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT COUNT(*) AS count
        FROM users u
        INNER JOIN effective_roles effective ON TRUE
        INNER JOIN roles r ON r.id = effective.role_id
        WHERE u.id = $1
          AND u.active = TRUE
          AND u.user_class = 'internal_employee'
          AND r.scope = 'platform'
          AND r.name IN ('super_admin', 'admin')
        "#,
    )
    .bind(user_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let count: i64 = row.get::<Option<i64>, _>("count").unwrap_or(0);
    Ok(count > 0)
}

/// Re-read the live platform administrator set inside a writer transaction.
///
/// Every active internal employee row is locked in a stable order before the
/// effective role query runs. This serializes administrator removals and
/// deactivations that could otherwise each observe one remaining administrator
/// and commit a state with none. Role grants to an existing employee also wait
/// on the same row lock, while a newly inserted administrator can only increase
/// the count and therefore cannot invalidate this guard.
pub(crate) async fn enforce_last_platform_admin_guard(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
    operation: crate::admin_guard::Operation,
    removed_role_id: Option<&str>,
) -> Result<()> {
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM users WHERE active = TRUE AND user_class = $1 ORDER BY id FOR UPDATE",
    )
    .bind(USER_CLASS_INTERNAL_EMPLOYEE)
    .fetch_all(&mut **transaction)
    .await?;

    let row = sqlx::query(
        r#"
        WITH RECURSIVE effective_roles(user_id, role_id) AS (
            SELECT p.ref_id, pr.role_id FROM principal_roles pr
            JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
            UNION
            SELECT effective.user_id, inheritance.parent_role_id
            FROM effective_roles effective
            INNER JOIN role_inheritances inheritance
                ON inheritance.child_role_id = effective.role_id
               AND inheritance.scope = 'platform'
        ), admins AS (
            SELECT DISTINCT u.id
            FROM users u
            INNER JOIN effective_roles effective ON effective.user_id = u.id
            INNER JOIN roles r ON r.id = effective.role_id
            WHERE u.active = TRUE
              AND u.user_class = $2
              AND r.scope = 'platform'
              AND r.name IN ('super_admin', 'admin')
        )
        SELECT
            (SELECT COUNT(*) FROM admins) AS active_admin_count,
            EXISTS (SELECT 1 FROM admins WHERE id = $1) AS target_is_admin
        "#,
    )
    .bind(user_id)
    .bind(USER_CLASS_INTERNAL_EMPLOYEE)
    .fetch_one(&mut **transaction)
    .await?;
    let active_admin_count = row.get::<Option<i64>, _>("active_admin_count").unwrap_or(0);
    let active_admin_count = u32::try_from(active_admin_count)
        .map_err(|_| anyhow::anyhow!("active_admin_count_out_of_range"))?;
    let target_is_admin = row.get::<bool, _>("target_is_admin");

    // A role writer can remove an unrelated role from an administrator. The
    // guard only applies when the requested binding is the last source of the
    // target's platform-admin authority.
    if !target_is_admin {
        return Ok(());
    }
    if let Some(removed_role_id) = removed_role_id {
        let target_remains_admin = sqlx::query_scalar::<_, bool>(
            r#"
            WITH RECURSIVE effective_roles(role_id) AS (
                SELECT pr.role_id FROM principal_roles pr
                JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
                WHERE p.ref_id = $1 AND pr.role_id <> $2
                UNION
                SELECT inheritance.parent_role_id
                FROM role_inheritances inheritance
                INNER JOIN effective_roles effective
                    ON effective.role_id = inheritance.child_role_id
                   AND inheritance.scope = 'platform'
            )
            SELECT EXISTS (
                SELECT 1
                FROM effective_roles effective
                INNER JOIN roles r ON r.id = effective.role_id
                WHERE r.scope = 'platform'
                  AND r.name IN ('super_admin', 'admin')
            )
            "#,
        )
        .bind(user_id)
        .bind(removed_role_id)
        .fetch_one(&mut **transaction)
        .await?;
        if target_remains_admin {
            return Ok(());
        }
    }

    match crate::admin_guard::evaluate(active_admin_count, target_is_admin, operation) {
        Ok(crate::admin_guard::Decision::Allow) => Ok(()),
        Ok(crate::admin_guard::Decision::Reject { reason }) => anyhow::bail!(reason),
        Err(error) => Err(anyhow::anyhow!(error.to_string())),
    }
}

/// 角色权限关系操作
/// 为角色分配权限
pub async fn assign_permission_to_role(
    pool: &PgPool,
    role_id: &str,
    permission_id: &str,
) -> Result<()> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(role_id)
    .bind(permission_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(())
}

/// 为角色批量分配权限
pub async fn assign_permissions_to_role_batch(
    pool: &PgPool,
    role_id: &str,
    permission_ids: &[String],
) -> Result<()> {
    for permission_id in permission_ids {
        assign_permission_to_role(pool, role_id, permission_id).await?;
    }

    Ok(())
}

/// 撤销角色的权限
pub async fn revoke_permission_from_role(
    pool: &PgPool,
    role_id: &str,
    permission_id: &str,
) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let result =
        sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2")
            .bind(role_id)
            .bind(permission_id)
            .execute(&mut *transaction)
            .await?;
    transaction.commit().await?;

    Ok(result.rows_affected() > 0)
}

/// 获取角色的所有权限
pub async fn get_role_permissions(pool: &PgPool, role_id: &str) -> Result<Vec<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        r#"
        SELECT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM permissions p
        INNER JOIN role_permissions rp ON p.id = rp.permission_id
        WHERE rp.role_id = $1
        ORDER BY p.name
        "#,
    )
    .bind(role_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permissions)
}

/// 获取权限的所有角色
pub async fn get_permission_roles(pool: &PgPool, permission_id: &str) -> Result<Vec<String>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let rows = sqlx::query("SELECT role_id FROM role_permissions WHERE permission_id = $1")
        .bind(permission_id)
        .fetch_all(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(rows.into_iter().map(|r| r.get("role_id")).collect())
}

/// 检查用户是否有特定权限
pub async fn user_has_permission(
    pool: &PgPool,
    user_id: &str,
    permission_name: &str,
) -> Result<bool> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let row = sqlx::query(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id
            WHERE principal.principal_type = 'user' AND principal.ref_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT COUNT(*) as count
        FROM effective_roles effective
        INNER JOIN users u ON u.id = $1
        INNER JOIN roles r ON r.id = effective.role_id
        INNER JOIN role_permissions rp ON effective.role_id = rp.role_id
        INNER JOIN permissions p ON rp.permission_id = p.id
        WHERE u.id = $1
          AND (u.user_class = 'internal_employee' OR r.name = 'ordinary_user')
          AND r.scope = 'platform'
          AND (p.name = $2 OR p.name = '*:*:*')
        "#,
    )
    .bind(user_id)
    .bind(permission_name)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let count: i64 = row.get::<Option<i64>, _>("count").unwrap_or(0);
    Ok(count > 0)
}

/// 获取用户的所有权限（通过角色）
pub async fn get_user_permissions(pool: &PgPool, user_id: &str) -> Result<Vec<Permission>> {
    let mut transaction = begin_platform_scope_transaction(pool).await?;
    let permissions = sqlx::query_as::<_, Permission>(
        r#"
        WITH RECURSIVE effective_roles(role_id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id
            WHERE principal.principal_type = 'user' AND principal.ref_id = $1
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN effective_roles effective ON effective.role_id = inheritance.child_role_id
            WHERE inheritance.scope = 'platform'
        )
        SELECT DISTINCT p.id, p.name, p.description, p.version, p.created_at, p.updated_at
        FROM permissions p
        INNER JOIN role_permissions rp ON p.id = rp.permission_id
        INNER JOIN effective_roles effective ON rp.role_id = effective.role_id
        INNER JOIN users u ON u.id = $1
        INNER JOIN roles r ON r.id = effective.role_id
        WHERE u.id = $1
          AND (u.user_class = 'internal_employee' OR r.name = 'ordinary_user')
          AND r.scope = 'platform'
        ORDER BY p.name
        "#,
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(permissions)
}
