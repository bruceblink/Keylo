//! Seed an unassigned organization role for the isolated browser test.

use anyhow::{ensure, Context, Result};
use keylo::db;
use sqlx::PgPool;

const ROLE: &str = "keylo-e2e-owned-parameter-reader";

pub(super) async fn seed(pool: &PgPool, organization: &str) -> Result<()> {
    let mut tx = pool
        .begin()
        .await
        .context("cannot start owned role setup")?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name)
         VALUES ($1, $1, 'user', FALSE, 'organization', $2, '参数查看员')",
    )
    .bind(ROLE)
    .bind(organization)
    .execute(&mut *tx)
    .await
    .context("cannot create owned test role")?;
    let count = sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = 'organization.parameters.read'",
    )
    .bind(ROLE)
    .execute(&mut *tx)
    .await
    .context("cannot assign owned test permission")?
    .rows_affected();
    ensure!(
        count == 1,
        "organization parameter read permission is missing"
    );
    tx.commit().await.context("cannot save owned role setup")?;
    Ok(())
}
