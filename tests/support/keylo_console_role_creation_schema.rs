//! Check the runtime database boundary for creating organization-owned roles.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};

const ROLE: &str = "keylo-console-org-role-00000000-0000-4000-8000-000000000001";
const OPERATION: &str = "role-create-schema-0001";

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
         set_config('keylo.console_role_create_id', $3, true),
         set_config('keylo.console_role_create_operation', $4, true)",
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
                 'organization.roles.create', repeat('a', 64))",
    )
    .bind(OPERATION)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn insert_role(
    tx: &mut Transaction<'_, Postgres>,
    role: &str,
    org: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name)
         VALUES ($1, $1, 'user', false, 'organization', $2, 'Schema role')",
    )
    .bind(role)
    .bind(org)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn rejected(result: Result<(), sqlx::Error>) -> Result<()> {
    let error = result.expect_err("unauthorized role creation must fail");
    ensure!(
        error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
        "unexpected SQLSTATE for rejected role creation: {error}"
    );
    Ok(())
}

async fn insert_permission(
    tx: &mut Transaction<'_, Postgres>,
    role: &str,
    permission: &str,
) -> Result<(), sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2",
    )
    .bind(role)
    .bind(permission)
    .execute(&mut **tx)
    .await?;
    assert_eq!(result.rows_affected(), 1, "test permission must exist");
    Ok(())
}

pub(super) async fn check(pool: &PgPool) -> Result<()> {
    // A marker without a matching operation cannot create a role.
    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    rejected(insert_role(&mut tx, ROLE, "owned-test-a").await)?;
    tx.rollback().await?;

    // A valid claim cannot authorize another organization, tenant or target.
    for (scope, tenant, marker, org) in [
        ("global", "owned-test-tenant", ROLE, "owned-test-a"),
        ("tenant", "owned-test-other-tenant", ROLE, "owned-test-a"),
        ("tenant", "owned-test-tenant", "other-role", "owned-test-a"),
        ("tenant", "owned-test-tenant", ROLE, "owned-test-b"),
    ] {
        // Claims are inserted in the proper tenant before changing the settings.
        let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
        claim(&mut tx).await?;
        sqlx::query("SELECT set_config('keylo.scope', $1, true), set_config('keylo.tenant_id', $2, true), set_config('keylo.console_role_create_id', $3, true)")
            .bind(scope).bind(tenant).bind(marker).execute(&mut *tx).await?;
        rejected(insert_role(&mut tx, ROLE, org).await)?;
        tx.rollback().await?;
    }

    for permission in [
        "organization.roles.write",
        "organization.roles.create",
        "organization.members.roles.write",
        "platform.accounts.read",
    ] {
        let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
        claim(&mut tx).await?;
        insert_role(&mut tx, ROLE, "owned-test-a").await?;
        rejected(insert_permission(&mut tx, ROLE, permission).await)?;
        tx.rollback().await?;
    }

    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    claim(&mut tx).await?;
    insert_role(&mut tx, ROLE, "owned-test-a").await?;
    insert_permission(&mut tx, ROLE, "organization.roles.read").await?;
    tx.commit().await?;

    // Even an old processing operation cannot extend a previously committed role.
    let mut tx = transaction(pool, "tenant", "owned-test-tenant", ROLE, OPERATION).await?;
    rejected(insert_permission(&mut tx, ROLE, "organization.members.read").await)?;
    tx.rollback().await?;
    Ok(())
}
