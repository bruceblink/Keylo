//! Check status transitions and binding protection with the restricted runtime role.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};

const ROLE: &str = "owned-test-role-a";
const OPERATION: &str = "role-status-schema-0001";
const UPDATE: &str = "UPDATE roles SET organization_role_status = 'disabled',
    version = version + 1, updated_at = clock_timestamp() WHERE id = 'owned-test-role-a'";

async fn transaction(
    pool: &PgPool,
    role: &str,
    tenant: &str,
) -> Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', 'tenant', true), set_config('keylo.tenant_id', $1, true),
         set_config('keylo.console_role_status_id', $2, true),
         set_config('keylo.console_role_status_operation', $3, true)",
    )
    .bind(tenant)
    .bind(role)
    .bind(OPERATION)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

async fn claim(tx: &mut Transaction<'_, Postgres>, permission: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO console_organization_operations
         (operation_id, tenant_id, organization_id, actor_id, permission, fingerprint)
         VALUES ($1, 'owned-test-tenant', 'owned-test-a', 'owned-test-principal', $2, repeat('a', 64))",
    )
    .bind(OPERATION)
    .bind(permission)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn reject(tx: &mut Transaction<'_, Postgres>, sql: &str) -> Result<()> {
    let error = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut **tx)
        .await
        .expect_err("invalid status operation must fail");
    ensure!(
        error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
        "unexpected SQLSTATE: {error}"
    );
    Ok(())
}

async fn scope_checks(pool: &PgPool) -> Result<()> {
    let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
    reject(&mut tx, UPDATE).await?;
    tx.rollback().await?;
    for (role, tenant, permission) in [
        (
            "other-role",
            "owned-test-tenant",
            "organization.roles.write",
        ),
        (ROLE, "owned-test-other-tenant", "organization.roles.write"),
        (ROLE, "owned-test-tenant", "organization.roles.create"),
    ] {
        let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
        claim(&mut tx, permission).await?;
        sqlx::query(
            "SELECT set_config('keylo.tenant_id', $1, true),
             set_config('keylo.console_role_status_id', $2, true)",
        )
        .bind(tenant)
        .bind(role)
        .execute(&mut *tx)
        .await?;
        reject(&mut tx, UPDATE).await?;
        tx.rollback().await?;
    }
    Ok(())
}

async fn definition_checks(pool: &PgPool) -> Result<()> {
    for sql in [
        "UPDATE roles SET organization_role_status = 'disabled' WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_status = 'disabled', version = version + 2 WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_status = 'disabled', organization_role_name = 'Changed', version = version + 1 WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_status = 'invalid', version = version + 1 WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_status = 'disabled', version = version + 1 WHERE id = 'owned-test-shared'",
    ] {
        let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
        claim(&mut tx, "organization.roles.write").await?;
        reject(&mut tx, sql).await?;
        tx.rollback().await?;
    }
    Ok(())
}

async fn binding_checks(pool: &PgPool) -> Result<()> {
    let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
    claim(&mut tx, "organization.roles.write").await?;
    sqlx::raw_sql(UPDATE).execute(&mut *tx).await?;
    tx.commit().await?;

    // The original binding remains stored, but the role no longer grants permissions.
    check_effective_access(pool, false).await?;
    let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
    sqlx::query("SELECT set_config('keylo.console_role_organization', 'owned-test-a', true)")
        .execute(&mut *tx)
        .await?;
    let error = sqlx::query(
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
        VALUES ('owned-test-a', 'owned-test-principal', 'owned-test-role-a')",
    )
    .execute(&mut *tx)
    .await
    .expect_err("disabled role binding must fail");
    ensure!(
        error
            .as_database_error()
            .is_some_and(|e| e.code().as_deref() == Some("23514")
                && e.message() == "disabled organization role cannot be assigned"),
        "binding was not rejected by role status: {error}"
    );
    tx.rollback().await?;

    let mut tx = transaction(pool, ROLE, "owned-test-tenant").await?;
    sqlx::query(
        "SELECT set_config('keylo.console_role_status_operation', 'role-status-schema-0002', true)",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO console_organization_operations
         (operation_id, tenant_id, organization_id, actor_id, permission, fingerprint)
         VALUES ('role-status-schema-0002', 'owned-test-tenant', 'owned-test-a', 'owned-test-principal',
                 'organization.roles.write', repeat('b', 64))",
    ).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE roles SET organization_role_status = 'active', version = version + 1,
         updated_at = clock_timestamp() WHERE id = 'owned-test-role-a'",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    check_effective_access(pool, true).await
}

async fn check_effective_access(pool: &PgPool, active: bool) -> Result<()> {
    let principal = "owned-test-principal";
    let org = "owned-test-a";
    let permission = "organization.members.read";
    let public = keylo::db::get_principal_organization_permissions(pool, principal, org).await?;
    let scoped = keylo::db::get_principal_permissions_in_verified_scope(
        pool,
        Some(principal),
        Some(org),
        principal,
    )
    .await?;
    let roles = keylo::db::get_principal_roles_in_verified_scope(
        pool,
        Some(principal),
        Some(org),
        principal,
    )
    .await?;
    let public_roles = keylo::db::get_principal_organization_roles(pool, principal, org).await?;
    ensure!(
        public.iter().any(|p| p.name == permission) == active
            && scoped.iter().any(|p| p.name == permission) == active
            && roles.iter().any(|r| r.id == ROLE) == active
            && public_roles.iter().any(|r| r.id == ROLE) == active
            && keylo::db::principal_has_organization_permission(pool, principal, org, permission)
                .await?
                == active,
        "role lifecycle did not update effective access"
    );
    Ok(())
}

pub(super) async fn check(pool: &PgPool) -> Result<()> {
    scope_checks(pool).await?;
    definition_checks(pool).await?;
    binding_checks(pool).await
}
