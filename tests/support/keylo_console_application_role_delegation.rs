//! Verify application permissions through real organization role changes.

use super::{
    fixture::OrganizationFixture,
    http::{self, Browser, Reply},
    requests::{count, create_body, etag, get, key, path, same_result, update_body, write},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const MEMBER: &str = "keylo-console-org-member";
const READ: &str = "organization.applications.read";
const WRITE: &str = "organization.applications.write";

async fn select(f: &OrganizationFixture, browser: &Browser, org: &str) -> Result<Browser> {
    let reply = browser
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":org}),
        )
        .await?;
    http::expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

async fn create_role(f: &OrganizationFixture, browser: &Browser, org: &str) -> Result<String> {
    let operation = key();
    let reply = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &format!("/api/v1/organizations/{org}/roles"),
            &json!({"name":"Application access", "permissions":[READ, WRITE]}),
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&reply, 201, None)?;
    ensure!(
        reply.body["owner_organization_id"] == org
            && reply.body["permissions"] == json!([READ, WRITE]),
        "incorrect application role"
    );
    unique(f, &operation).await?;
    Ok(reply.body["id"].as_str().context("missing role ID")?.into())
}

async fn unique(f: &OrganizationFixture, operation: &str) -> Result<()> {
    ensure!(
        count(f, false, operation).await? == 1 && count(f, true, operation).await? == 1,
        "successful operation or audit missing or duplicated"
    );
    Ok(())
}

async fn no_change(f: &OrganizationFixture, operation: &str) -> Result<()> {
    ensure!(
        count(f, false, operation).await? == 0 && count(f, true, operation).await? == 0,
        "denied request created an operation or audit"
    );
    Ok(())
}

fn member_path(f: &OrganizationFixture, principal: &str) -> String {
    format!(
        "/api/v1/organizations/{}/members/{principal}/roles",
        f.organization
    )
}

async fn role_change(
    f: &OrganizationFixture,
    browser: &Browser,
    principal: &str,
    roles: &[&str],
    denied: bool,
) -> Result<()> {
    let path = member_path(f, principal);
    let before = browser.get(&f.router, &path).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    let operation = key();
    let reply = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &json!({"role_ids":roles}),
            &[("if-match", &version), ("idempotency-key", &operation)],
        )
        .await?;
    if denied {
        http::expect(&reply, 403, Some("permission_denied"))?;
        let after = browser.get(&f.router, &path).await?;
        http::expect(&after, 200, None)?;
        ensure!(
            before.body == after.body && etag(&after)? == version,
            "denied role change took effect"
        );
        no_change(f, &operation).await?;
    } else {
        http::expect(&reply, 200, None)?;
        let mut expected = roles.to_vec();
        expected.sort_unstable();
        ensure!(
            reply.body["role_ids"] == json!(expected),
            "incorrect role assignment"
        );
        unique(f, &operation).await?;
    }
    Ok(())
}

async fn ordinary_member(f: &OrganizationFixture) -> Result<(Browser, String)> {
    let username = format!("application-member-{}", key());
    let password = format!("Aa1!{}", key());
    let user = keylo::db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "external_customer",
    )
    .await?;
    let principal = super::fixture::principal(&f.admin, &user.id).await?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    role_change(f, &f.browser, &principal, &[MEMBER], false).await?;
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username, "password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    ensure!(
        login.body["active_organization_id"] == f.organization,
        "member organization not selected"
    );
    Ok((Browser::from_reply(&login)?, principal))
}

async fn check_receipt(
    f: &OrganizationFixture,
    member: &Browser,
    operation: &str,
    id: &str,
) -> Result<()> {
    let receipt = member
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["operation_id"] == operation
            && receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == id
            && receipt.body["audit_event_id"].as_str().is_some(),
        "incorrect member operation receipt"
    );
    let audit = f
        .browser
        .get(
            &f.router,
            &format!(
                "/api/v1/organizations/{}/audit-events?operation_id={operation}",
                f.organization
            ),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    let items = audit.body["items"]
        .as_array()
        .context("missing application audit")?;
    ensure!(
        items.len() == 1
            && items[0]["id"] == receipt.body["audit_event_id"]
            && items[0]["action"] == "application.create"
            && items[0]["target_id"] == id,
        "incorrect application audit"
    );
    unique(f, operation).await
}

fn denied(reply: &Reply) -> Result<()> {
    http::expect(reply, 403, Some("permission_denied"))
}

async fn application_access(
    f: &OrganizationFixture,
    member: &Browser,
    principal: &str,
    role: &str,
) -> Result<()> {
    let base = path(&f.organization, None);
    let operation = key();
    let input = create_body("delegated-application");
    denied(&member.get(&f.router, &base).await?)?;
    denied(&write(f, member, &base, &operation, None, &input).await?)?;
    no_change(f, &operation).await?;
    role_change(f, &f.browser, principal, &[MEMBER, role], false).await?;
    http::expect(&member.get(&f.router, &base).await?, 200, None)?;
    let created = write(f, member, &base, &operation, None, &input).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing application ID")?;
    same_result(
        &created,
        &write(f, member, &base, &operation, None, &input).await?,
    )?;
    check_receipt(f, member, &operation, id).await?;
    let target = path(&f.organization, Some(id));
    let edit_operation = key();
    let edited = write(
        f,
        member,
        &target,
        &edit_operation,
        Some(&etag(&created)?),
        &update_body("Delegated edit"),
    )
    .await?;
    http::expect(&edited, 200, None)?;
    unique(f, &edit_operation).await?;

    role_change(f, &f.browser, principal, &[MEMBER], false).await?;
    denied(&member.get(&f.router, &target).await?)?;
    let rejected_edit = key();
    denied(
        &write(
            f,
            member,
            &target,
            &rejected_edit,
            Some(&etag(&edited)?),
            &update_body("Denied"),
        )
        .await?,
    )?;
    denied(&write(f, member, &base, &operation, None, &input).await?)?;
    denied(
        &member
            .get(&f.router, &format!("/api/v1/operations/{operation}"))
            .await?,
    )?;
    no_change(f, &rejected_edit).await?;
    unique(f, &operation).await?;
    unique(f, &edit_operation).await?;
    let current = get(f, id).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        current.body == edited.body && etag(&current)? == etag(&edited)?,
        "denied write changed application"
    );
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let role = create_role(f, &f.browser, &f.organization).await?;
    let (member, principal) = ordinary_member(f).await?;
    application_access(f, &member, &principal, &role).await?;

    // Create valid roles in each other organization through the product API.
    // The administrator session rotates on every selection.
    let same = select(f, &f.browser, &f.same_tenant).await?;
    let same_role = create_role(f, &same, &f.same_tenant).await?;
    let foreign = select(f, &same, &f.foreign_tenant).await?;
    let foreign_role = create_role(f, &foreign, &f.foreign_tenant).await?;
    let primary = select(f, &foreign, &f.organization).await?;
    for other_role in [&same_role, &foreign_role] {
        role_change(f, &primary, &principal, &[MEMBER, other_role], true).await?;
    }
    Ok(())
}
