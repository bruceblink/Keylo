//! A creator can delegate only permissions held in the selected organization.

use super::{
    creation::{catalog_path, create, roles_path},
    fixture::{OrganizationFixture, ADMIN_ROLE},
    http,
    support::{audit, create_actor, execute_global, key, receipt},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const LIMITED: &str = "role-create-limited-actor";
const READ: &str = "organization.parameters.read";
const WRITE: &str = "organization.parameters.write";

async fn grant_limited(f: &OrganizationFixture, actor: &str) -> Result<()> {
    execute_global(
        &f.admin,
        "INSERT INTO roles (id, name, assignable_to, system, scope)
         VALUES ($1, $1, 'user', false, 'organization')",
        &[LIMITED],
    )
    .await?;
    let count = execute_global(
        &f.admin,
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name IN (
           'organization.roles.read', 'organization.roles.create',
           'organization.parameters.read', 'organization.audit.read')",
        &[LIMITED],
    )
    .await?;
    ensure!(count == 4, "missing test permissions");
    execute_global(
        &f.admin,
        "DELETE FROM organization_role_bindings
         WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, actor, ADMIN_ROLE],
    )
    .await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, actor, LIMITED, None).await?;
    Ok(())
}

async fn revoke(f: &OrganizationFixture, permission: &str) -> Result<()> {
    let count = execute_global(
        &f.admin,
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)",
        &[LIMITED, permission],
    )
    .await?;
    ensure!(count == 1, "test permission was not revoked");
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let (browser, actor, _) = create_actor(f).await?;
    grant_limited(f, &actor).await?;
    let catalog = browser
        .get(&f.router, &catalog_path(&f.organization))
        .await?;
    http::expect(&catalog, 200, None)?;
    let permissions = catalog.body["permissions"]
        .as_array()
        .context("missing catalog")?;
    ensure!(
        permissions.contains(&json!(READ)) && !permissions.contains(&json!(WRITE)),
        "catalog included a permission the creator does not hold"
    );
    http::expect(
        &create(
            f,
            &browser,
            &key(),
            &json!({"name":"Denied", "permissions":[WRITE]}),
            None,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let operation = key();
    let body = json!({"name":"Limited creator role", "permissions":[READ]});
    let created = create(f, &browser, &operation, &body, None).await?;
    http::expect(&created, 201, None)?;
    let audit_path = format!("{}?operation_id={operation}", audit(f));
    let event = f.browser.get(&f.router, &audit_path).await?;
    http::expect(&event, 200, None)?;
    ensure!(
        event.body["items"]
            .as_array()
            .is_some_and(|items| items.len() == 1
                && items[0]["action"] == "role.create"
                && items[0]["target_id"] == created.body["id"]),
        "authorized audit did not contain the created role"
    );
    for org in [&f.same_tenant, &f.foreign_tenant] {
        let reply = browser
            .write_with_headers(
                &f.router,
                Method::POST,
                &roles_path(org),
                &body,
                &[("idempotency-key", &key())],
            )
            .await?;
        http::expect(&reply, 404, Some("not_found"))?;
    }
    revoke(f, READ).await?;
    http::expect(
        &create(f, &browser, &operation, &body, None).await?,
        403,
        Some("permission_denied"),
    )?;
    revoke(f, "organization.roles.read").await?;
    http::expect(
        &browser.get(&f.router, &receipt(&operation)).await?,
        403,
        Some("permission_denied"),
    )?;
    let event = browser.get(&f.router, &audit_path).await?;
    http::expect(&event, 200, None)?;
    ensure!(
        event.body["items"]
            .as_array()
            .is_some_and(|items| items.is_empty()),
        "audit exposed a role after role read access was revoked"
    );
    Ok(())
}
