//! Check organization selection and current permissions on a live session.

use super::{
    browser::Browser,
    expect,
    fixture::SessionFixture,
    login::{sign_in, SESSION},
};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::json;

const SELECT: &str = "/api/v1/session/organization";

pub(crate) async fn check_organizations(fixture: &SessionFixture) -> Result<()> {
    let browser = sign_in(fixture, &fixture.password).await?;
    let session = browser.get(&fixture.router, SESSION).await?;
    expect(&session, 200, None)?;
    let organizations = session.body["organizations"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing organizations"))?;
    ensure!(
        organizations.len() == 2,
        "session did not list exactly the accessible organizations"
    );
    ensure!(
        session.body["active_organization_id"].is_null(),
        "multiple organizations were selected automatically"
    );
    let foreign = browser
        .write(
            &fixture.router,
            Method::PUT,
            SELECT,
            Some(&json!({"organization_id": fixture.foreign_organization_id})),
        )
        .await?;
    expect(&foreign, 403, Some("permission_denied"))?;
    let selected = select(fixture, &browser, &fixture.second_organization_id).await?;
    ensure!(
        selected.csrf != browser.csrf,
        "organization selection did not rotate CSRF"
    );
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let stale_csrf = selected
        .request(
            &fixture.router,
            Method::PUT,
            SELECT,
            Some(&json!({"organization_id": fixture.organization_id})),
            Some(super::http::ORIGIN),
            Some(&browser.csrf),
        )
        .await?;
    expect(&stale_csrf, 403, Some("permission_denied"))?;
    check_permission_revocation(fixture, &selected).await?;
    let first = select(fixture, &selected, &fixture.organization_id).await?;
    expect(
        &selected.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let first_session = first.get(&fixture.router, SESSION).await?;
    expect(&first_session, 200, None)?;
    ensure!(
        first_session.body["active_organization_id"] == fixture.organization_id,
        "wrong organization selected"
    );
    check_membership_revocation(fixture, &first).await
}

async fn select(
    fixture: &SessionFixture,
    browser: &Browser,
    organization: &str,
) -> Result<Browser> {
    let reply = browser
        .write(
            &fixture.router,
            Method::PUT,
            SELECT,
            Some(&json!({"organization_id": organization})),
        )
        .await?;
    expect(&reply, 200, None)?;
    ensure!(
        reply.body["active_organization_id"] == organization,
        "selection returned the wrong organization"
    );
    Browser::from_reply(&reply)
}

async fn check_permission_revocation(fixture: &SessionFixture, browser: &Browser) -> Result<()> {
    let before = browser.get(&fixture.router, SESSION).await?;
    expect(&before, 200, None)?;
    let permissions = before.body["permissions"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing permissions"))?;
    ensure!(
        permissions
            .iter()
            .any(|p| p == "organization.members.roles.write"),
        "administrator lacks role permission"
    );
    let removed = sqlx::query(
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND role_id = 'keylo-console-org-admin'
         AND principal_id IN (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $2)",
    ).bind(&fixture.second_organization_id).bind(&fixture.user_id).execute(&fixture.admin).await?.rows_affected();
    ensure!(removed == 1, "could not revoke the test role");
    let after = browser.get(&fixture.router, SESSION).await?;
    expect(&after, 200, None)?;
    ensure!(
        after.body["permissions"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "revoked role still grants permissions"
    );
    Ok(())
}

async fn check_membership_revocation(fixture: &SessionFixture, browser: &Browser) -> Result<()> {
    let removed = sqlx::query(
        "UPDATE organization_memberships SET status = 'suspended' WHERE organization_id = $1
         AND principal_id IN (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $2)",
    ).bind(&fixture.organization_id).bind(&fixture.user_id).execute(&fixture.admin).await?.rows_affected();
    ensure!(removed == 1, "could not suspend the test membership");
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    sqlx::query(
        "UPDATE organization_memberships SET status = 'active' WHERE organization_id = $1
         AND principal_id IN (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $2)",
    ).bind(&fixture.organization_id).bind(&fixture.user_id).execute(&fixture.admin).await?;
    Ok(())
}
