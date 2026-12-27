//! Verify live permissions and organization boundaries for department operations.

use super::{
    departments::{body, create, etag, path, update},
    fixture::{OrganizationFixture, ADMIN_ROLE},
    http::{self, Browser},
    support::{create_actor, execute_global, key, receipt},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const ROLE: &str = "department-limited-actor";
const READ: &str = "organization.departments.read";
const WRITE: &str = "organization.departments.write";

async fn permission(f: &OrganizationFixture, name: &str, grant: bool) -> Result<()> {
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1 AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    ensure!(
        execute_global(&f.admin, sql, &[ROLE, name]).await? == 1,
        "missing permission"
    );
    Ok(())
}

async fn scoped_actor(f: &OrganizationFixture) -> Result<Browser> {
    execute_global(
        &f.admin,
        "INSERT INTO roles (id, name, assignable_to, system, scope)
        VALUES ($1, $1, 'user', false, 'organization')",
        &[ROLE],
    )
    .await?;
    permission(f, READ, true).await?;
    permission(f, WRITE, true).await?;
    let (browser, principal, _) = create_actor(f).await?;
    execute_global(
        &f.admin,
        "DELETE FROM organization_role_bindings
        WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &principal, ADMIN_ROLE],
    )
    .await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &principal, ROLE, None).await?;
    Ok(browser)
}

async fn selected_other(f: &OrganizationFixture) -> Result<Browser> {
    let selected = f
        .unselected
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.same_tenant}),
        )
        .await?;
    http::expect(&selected, 200, None)?;
    Browser::from_reply(&selected)
}

async fn check_boundaries(f: &OrganizationFixture) -> Result<()> {
    let other = selected_other(f).await?;
    let other_path = path(&f.same_tenant, None);
    let foreign = other
        .write_with_headers(
            &f.router,
            Method::POST,
            &other_path,
            &body("OTHER", "Other", None, 0),
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&foreign, 201, None)?;
    let foreign_id = foreign.body["id"]
        .as_str()
        .context("missing other organization department")?;
    let local_path = path(&f.organization, Some(foreign_id));
    http::expect(&f.browser.get(&f.router, &local_path).await?, 404, None)?;
    http::expect(&f.browser.get(&f.router, &other_path).await?, 404, None)?;
    http::expect(
        &create(
            f,
            &f.browser,
            &key(),
            &body("LOCAL", "Local", Some(foreign_id), 0),
        )
        .await?,
        404,
        None,
    )?;
    http::expect(
        &update(
            f,
            &f.browser,
            foreign_id,
            &etag(&foreign)?,
            &key(),
            &json!({"status":"disabled"}),
            true,
        )
        .await?,
        404,
        None,
    )?;
    let own = create(f, &f.browser, &key(), &body("OWN", "Own", None, 0)).await?;
    http::expect(&own, 201, None)?;
    let own_id = own.body["id"]
        .as_str()
        .context("missing local department")?;
    http::expect(
        &other
            .get(&f.router, &path(&f.same_tenant, Some(own_id)))
            .await?,
        404,
        None,
    )?;
    http::expect(
        &f.browser
            .get(
                &f.router,
                &format!("{}?parent_id={foreign_id}", path(&f.organization, None)),
            )
            .await?,
        200,
        None,
    )?;
    Ok(())
}

async fn check_revocation(f: &OrganizationFixture) -> Result<()> {
    let browser = scoped_actor(f).await?;
    let list = path(&f.organization, None);
    http::expect(&browser.get(&f.router, &list).await?, 200, None)?;
    let operation = key();
    let input = body("LIMITED", "Limited", None, 0);
    let created = create(f, &browser, &operation, &input).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing limited department")?;
    let version = etag(&created)?;
    permission(f, WRITE, false).await?;
    http::expect(&browser.get(&f.router, &list).await?, 200, None)?;
    http::expect(
        &create(f, &browser, &key(), &input).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser.get(&f.router, &receipt(&operation)).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(f, WRITE, true).await?;
    http::expect(
        &browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )?;
    permission(f, READ, false).await?;
    http::expect(
        &browser.get(&f.router, &list).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &update(
            f,
            &browser,
            id,
            &version,
            &key(),
            &json!({"status":"disabled"}),
            true,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser.get(&f.router, &receipt(&operation)).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(f, READ, true).await?;
    http::expect(
        &update(
            f,
            &browser,
            id,
            &version,
            &key(),
            &json!({"status":"disabled"}),
            true,
        )
        .await?,
        200,
        None,
    )?;
    Ok(())
}

pub(super) async fn check(f: &OrganizationFixture) -> Result<()> {
    check_boundaries(f).await?;
    check_revocation(f).await
}
