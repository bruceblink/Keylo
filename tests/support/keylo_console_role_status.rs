//! Exercise role lifecycle changes through the real product router and database.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, MEMBER_ROLE},
    http::{self, Browser, Reply},
    role_edit::{assign_only, context, etag, new_role, replace, role_path},
    support::{
        audit, count, create_actor, etag as member_etag, execute_global, key, receipt,
        replace as replace_member, same_result,
    },
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const READ: &str = "organization.parameters.read";

#[path = "keylo_console_role_status_access.rs"]
mod access;
#[path = "keylo_console_role_status_mfa.rs"]
mod mfa;

pub(super) async fn change(
    f: &OrganizationFixture,
    browser: &Browser,
    role: &str,
    version: &str,
    operation: &str,
    status: &str,
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &format!("{}/status", role_path(&f.organization, role)),
            &json!({"status": status}),
            &headers,
        )
        .await
}

async fn has_permission(f: &OrganizationFixture, browser: &Browser) -> Result<bool> {
    let reply = browser.get(&f.router, "/api/v1/session").await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body["permissions"]
        .as_array()
        .context("missing session permissions")?
        .iter()
        .any(|p| p == READ))
}

async fn resource(f: &OrganizationFixture) -> Result<String> {
    let permission: String = sqlx::query_scalar("SELECT id FROM permissions WHERE name = $1")
        .bind(READ)
        .fetch_one(&f.admin)
        .await?;
    let ids = vec![permission];
    let resource = keylo::db::create_resource_in_organization_global(
        &f.admin,
        &f.organization,
        keylo::db::CreateResourceParams {
            app: "role-status-test",
            resource_type: "menu",
            code: "parameters",
            name: "Parameters",
            parent_id: None,
            display_order: 1,
            description: None,
            metadata: None,
            permission_ids: &ids,
        },
    )
    .await?;
    Ok(resource.id)
}

async fn check_resource(
    f: &OrganizationFixture,
    principal: &str,
    id: &str,
    active: bool,
) -> Result<()> {
    let resources = keylo::db::authorized_resources_for_principal_in_organization(
        &f.admin,
        principal,
        Some(&f.organization),
        "role-status-test",
        "menu",
    )
    .await?;
    ensure!(
        resources.iter().any(|r| r.resource.id == id) == active,
        "resource access differs"
    );
    Ok(())
}

async fn check_protected_binding(
    f: &OrganizationFixture,
    principal: &str,
    role: &str,
) -> Result<()> {
    let path = format!(
        "/api/v1/organizations/{}/members/{principal}/roles",
        f.organization
    );
    let reply = f.browser.get(&f.router, &path).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body["has_protected_roles"] == true
            && reply.body["protected_roles"]
                .as_array()
                .is_some_and(|roles| roles
                    .iter()
                    .any(|r| r["id"] == role && r["status"] == "disabled")),
        "disabled binding was not protected"
    );
    let version = member_etag(f, &path).await?;
    let updated = replace_member(f, &path, &version, &key(), &[MEMBER_ROLE], None).await?;
    http::expect(&updated, 200, None)?;
    ensure!(
        updated.body["protected_roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|r| r["id"] == role)),
        "replacement removed disabled binding"
    );
    let version = member_etag(f, &path).await?;
    http::expect(
        &replace_member(f, &path, &version, &key(), &[role], None).await?,
        403,
        Some("permission_denied"),
    )?;
    let cleared = replace_member(f, &path, &version, &key(), &[], None).await?;
    http::expect(&cleared, 200, None)?;
    ensure!(
        cleared.body["protected_roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|r| r["id"] == role)),
        "clearing roles removed disabled binding"
    );
    Ok(())
}

async fn lifecycle(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Lifecycle role").await?;
    let (member, principal, _) = create_actor(f).await?;
    assign_only(f, &principal, &role).await?;
    let resource = resource(f).await?;
    check_resource(f, &principal, &resource, true).await?;
    ensure!(
        has_permission(f, &member).await?,
        "initial role not effective"
    );
    let before = context(f, &f.browser, &role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    ensure!(
        before.body["role"]["status"] == "active",
        "initial role not active"
    );
    // Changing the direct members invalidates the version even before a status change.
    let (_, second, _) = create_actor(f).await?;
    assign_only(f, &second, &role).await?;
    http::expect(
        &change(f, &f.browser, &role, &version, &key(), "disabled", None).await?,
        412,
        Some("version_conflict"),
    )?;
    execute_global(&f.admin,
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &second, &role]).await?;
    let current = context(f, &f.browser, &role).await?;
    http::expect(&current, 200, None)?;
    let version = etag(&current)?;
    let operation = key();
    let disabled = change(f, &f.browser, &role, &version, &operation, "disabled", None).await?;
    http::expect(&disabled, 200, None)?;
    ensure!(
        disabled.body["status"] == "disabled"
            && disabled.body["grantable"] == false
            && disabled.body["removable"] == false
            && disabled.body["restriction_reason"] == "role_disabled"
            && etag(&disabled)? != version,
        "incorrect disabled role"
    );
    ensure!(
        !has_permission(f, &member).await?,
        "disabled role still grants permission"
    );
    check_resource(f, &principal, &resource, false).await?;
    check_protected_binding(f, &principal, &role).await?;
    let replay = change(f, &f.browser, &role, &version, &operation, "disabled", None).await?;
    http::expect(&replay, 200, None)?;
    same_result(&disabled, &replay)?;
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )?;
    ensure!(
        count(f, "audit", &operation).await? == 1 && count(f, "operations", &operation).await? == 1,
        "duplicate or missing status operation"
    );
    let events = f
        .browser
        .get(&f.router, &format!("{}?operation_id={operation}", audit(f)))
        .await?;
    http::expect(&events, 200, None)?;
    ensure!(
        events.body["items"][0]["action"] == "role.disable"
            && events.body["items"][0]["target_id"] == role,
        "missing disable audit"
    );
    let snapshot = context(f, &f.browser, &role).await?;
    http::expect(&snapshot, 200, None)?;
    ensure!(
        snapshot.body["direct_member_count"] == 1,
        "binding was removed"
    );
    let disabled_version = etag(&snapshot)?;
    check_disabled(f, &role, &version, &disabled_version).await?;
    ensure!(
        has_permission(f, &member).await?,
        "existing session did not regain permission"
    );
    check_resource(f, &principal, &resource, true).await
}

async fn check_disabled(
    f: &OrganizationFixture,
    role: &str,
    version: &str,
    disabled_version: &str,
) -> Result<()> {
    let noop = change(
        f,
        &f.browser,
        role,
        disabled_version,
        &key(),
        "disabled",
        None,
    )
    .await?;
    http::expect(&noop, 200, None)?;
    ensure!(etag(&noop)? == disabled_version, "no-op changed version");
    http::expect(
        &replace(
            f,
            &f.browser,
            role,
            disabled_version,
            &key(),
            &json!({"name":"Edited while disabled","permissions":[READ]}),
            None,
        )
        .await?,
        409,
        Some("invalid_transition"),
    )?;
    http::expect(
        &change(f, &f.browser, role, version, &key(), "active", None).await?,
        412,
        Some("version_conflict"),
    )?;
    let enable_operation = key();
    let enabled = change(
        f,
        &f.browser,
        role,
        disabled_version,
        &enable_operation,
        "active",
        None,
    )
    .await?;
    http::expect(&enabled, 200, None)?;
    ensure!(
        enabled.body["status"] == "active"
            && enabled.body["grantable"] == true
            && etag(&enabled)? != disabled_version,
        "role not restored"
    );
    let events = f
        .browser
        .get(
            &f.router,
            &format!("{}?operation_id={enable_operation}", audit(f)),
        )
        .await?;
    http::expect(&events, 200, None)?;
    ensure!(
        events.body["items"][0]["action"] == "role.enable"
            && events.body["items"][0]["target_id"] == role,
        "missing enable audit"
    );
    Ok(())
}

async fn boundaries(f: &OrganizationFixture) -> Result<()> {
    let version = format!("\"{}\"", "a".repeat(64));
    for role in [ADMIN_ROLE, MEMBER_ROLE, "org-acceptance-custom"] {
        http::expect(
            &change(f, &f.browser, role, &version, &key(), "disabled", None).await?,
            404,
            Some("not_found"),
        )?;
    }
    let role = new_role(f, "Status boundaries").await?;
    for org in [&f.same_tenant, &f.foreign_tenant] {
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                &format!("{}/status", role_path(org, &role)),
                &json!({"status":"disabled"}),
                &[("if-match", &version), ("idempotency-key", &key())],
            )
            .await?;
        http::expect(&reply, 404, Some("not_found"))?;
    }
    let before = context(f, &f.browser, &role).await?;
    let current = etag(&before)?;
    for body in [
        json!({"status":"suspended"}),
        json!({"status":"disabled","extra":true}),
    ] {
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                &format!("{}/status", role_path(&f.organization, &role)),
                &body,
                &[("if-match", &current), ("idempotency-key", &key())],
            )
            .await?;
        http::expect(&reply, 400, None)?;
    }
    let after = context(f, &f.browser, &role).await?;
    ensure!(etag(&after)? == current, "invalid status changed role");
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    lifecycle(f)
        .await
        .context("role status lifecycle and live session")?;
    boundaries(f).await.context("role status boundaries")?;
    access::check(f)
        .await
        .context("role status permissions and rollback")?;
    mfa::check(f).await.context("role status step-up")
}
