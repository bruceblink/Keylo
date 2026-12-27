//! Verify the restricted runtime role cannot edit owned roles outside a claimed operation.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};

const ROLE: &str = "keylo-console-org-role-00000000-0000-4000-8000-000000000001";
const OPERATION: &str = "role-edit-schema-0001";

async fn transaction(
    pool: &PgPool,
    scope: &str,
    tenant: &str,
    role: &str,
    operation: &str,
) -> Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', $1, true), set_config('keylo.tenant_id', $2, true),
         set_config('keylo.console_role_replace_id', $3, true),
         set_config('keylo.console_role_replace_operation', $4, true)",
    )
    .bind(scope)
    .bind(tenant)
    .bind(role)
    .bind(operation)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

async fn claim(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query(
        "INSERT INTO console_organization_operations
         (operation_id, tenant_id, organization_id, actor_id, permission, fingerprint)
         VALUES ($1, 'owned-test-tenant', 'owned-test-a', 'owned-test-principal',
                 'organization.roles.write', repeat('a', 64))",
    )
    .bind(OPERATION)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn execute(tx: &mut Transaction<'_, Postgres>, sql: &str) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn rejected(result: Result<(), sqlx::Error>) -> Result<()> {
    let error = result.expect_err("unauthorized role edit must fail");
    ensure!(
        error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
        "unexpected SQLSTATE for rejected role edit: {error}"
    );
    Ok(())
}

const UPDATE: &str = "UPDATE roles SET organization_role_name = 'Edited role',
    version = version + 1, updated_at = clock_timestamp()
    WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'";

async fn check_scope(pool: &PgPool) -> Result<()> {
    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    rejected(execute(&mut tx, UPDATE).await)?;
    tx.rollback().await?;
    for (scope, tenant, role) in [
        ("global", "owned-test-tenant", ROLE),
        ("tenant", "owned-test-other-tenant", ROLE),
        ("tenant", "owned-test-tenant", "other-role"),
    ] {
        let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
        claim(&mut tx).await?;
        sqlx::query(
            "SELECT set_config('keylo.scope', $1, true), set_config('keylo.tenant_id', $2, true),
             set_config('keylo.console_role_replace_id', $3, true)",
        )
        .bind(scope)
        .bind(tenant)
        .bind(role)
        .execute(&mut *tx)
        .await?;
        rejected(execute(&mut tx, UPDATE).await)?;
        tx.rollback().await?;
    }
    Ok(())
}

async fn check_definition(pool: &PgPool) -> Result<()> {
    for sql in [
        "UPDATE roles SET organization_role_name = 'Edited role' WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "UPDATE roles SET version = version + 2 WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "UPDATE roles SET name = 'changed', version = version + 1 WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "UPDATE roles SET owner_organization_id = 'owned-test-b', version = version + 1 WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "UPDATE roles SET system = true, version = version + 1 WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "DELETE FROM roles WHERE id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'",
        "UPDATE roles SET organization_role_name = 'Changed', version = version + 1 WHERE id = 'owned-test-shared'",
    ] {
        let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
        claim(&mut tx).await?;
        rejected(execute(&mut tx, sql).await)?;
        tx.rollback().await?;
    }
    Ok(())
}

async fn check_permissions(pool: &PgPool) -> Result<()> {
    let delete = "DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-role-00000000-0000-4000-8000-000000000001'";
    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    claim(&mut tx).await?;
    rejected(execute(&mut tx, delete).await)?;
    tx.rollback().await?;
    for permission in [
        "organization.roles.write",
        "organization.roles.create",
        "organization.members.roles.write",
        "platform.accounts.read",
    ] {
        let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
        claim(&mut tx).await?;
        execute(&mut tx, UPDATE).await?;
        execute(&mut tx, delete).await?;
        let result = sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id)
             SELECT $1, id FROM permissions WHERE name = $2",
        )
        .bind(ROLE)
        .bind(permission)
        .execute(&mut *tx)
        .await;
        // The new permission may not exist in an older fixture. The migration
        // provides roles.write and roles.create; the other names also exist.
        rejected(result.map(|_| ()))?;
        tx.rollback().await?;
    }
    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    claim(&mut tx).await?;
    execute(&mut tx, UPDATE).await?;
    execute(&mut tx, delete).await?;
    let inserted = sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = 'organization.members.read'",
    )
    .bind(ROLE)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(inserted == 1, "missing test permission");
    tx.rollback().await?;
    Ok(())
}

pub(super) async fn check(pool: &PgPool) -> Result<()> {
    check_scope(pool).await?;
    check_definition(pool).await?;
    check_permissions(pool).await
}
