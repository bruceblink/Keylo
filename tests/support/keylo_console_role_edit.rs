//! Exercise role editing through the product router and restricted PostgreSQL pool.

use super::{
    creation,
    fixture::{OrganizationFixture, ADMIN_ROLE},
    http::{self, Browser, Reply},
    support::{audit, count, create_actor, execute_global, key, receipt, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

const READ: &str = "organization.parameters.read";
const WRITE: &str = "organization.parameters.write";

pub(super) fn role_path(org: &str, role: &str) -> String {
    format!("/api/v1/organizations/{org}/roles/{role}")
}

pub(super) async fn new_role(f: &OrganizationFixture, name: &str) -> Result<String> {
    let reply = creation::create(
        f,
        &f.browser,
        &key(),
        &json!({"name": name, "permissions": [READ]}),
        None,
    )
    .await?;
    http::expect(&reply, 201, None)?;
    Ok(reply.body["id"].as_str().context("missing role id")?.into())
}

pub(super) fn etag(reply: &Reply) -> Result<String> {
    reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .context("missing edit ETag")
}

pub(super) async fn context(
    f: &OrganizationFixture,
    browser: &Browser,
    role: &str,
) -> Result<Reply> {
    browser
        .get(
            &f.router,
            &format!("{}/edit-context", role_path(&f.organization, role)),
        )
        .await
}

pub(super) async fn replace(
    f: &OrganizationFixture,
    browser: &Browser,
    role: &str,
    version: &str,
    operation: &str,
    body: &Value,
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
            &role_path(&f.organization, role),
            body,
            &headers,
        )
        .await
}

async fn session_has(f: &OrganizationFixture, browser: &Browser, permission: &str) -> Result<bool> {
    let reply = browser.get(&f.router, "/api/v1/session").await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body["permissions"]
        .as_array()
        .context("missing session permissions")?
        .iter()
        .any(|p| p == permission))
}

pub(super) async fn assign_only(f: &OrganizationFixture, actor: &str, role: &str) -> Result<()> {
    execute_global(&f.admin,
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, actor, ADMIN_ROLE]).await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, actor, role, None).await?;
    Ok(())
}

async fn check_preconditions(f: &OrganizationFixture, role: &str) -> Result<()> {
    new_role(f, "Conflicting role name").await?;
    let before = context(f, &f.browser, role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    let body = json!({"name":"Conflicting role name", "permissions":[READ]});
    let missing_version = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &role_path(&f.organization, role),
            &body,
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&missing_version, 428, Some("version_required"))?;
    http::expect(
        &replace(f, &f.browser, role, &version, &key(), &body, None).await?,
        409,
        Some("role_name_conflict"),
    )?;
    let after = context(f, &f.browser, role).await?;
    http::expect(&after, 200, None)?;
    ensure!(
        etag(&after)? == version && after.body == before.body,
        "rejected edit changed role"
    );
    Ok(())
}

async fn check_changes(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Editable role").await?;
    check_preconditions(f, &role).await?;
    let (member, principal, _) = create_actor(f).await?;
    assign_only(f, &principal, &role).await?;
    ensure!(
        session_has(f, &member, READ).await? && !session_has(f, &member, WRITE).await?,
        "initial member permissions differ"
    );
    let (other_admin, replacement, _) = create_actor(f).await?;
    let initial = context(f, &f.browser, &role).await?;
    http::expect(&initial, 200, None)?;
    ensure!(
        initial.body["direct_member_count"] == 1
            && initial.body["role"]["id"] == role
            && initial.body["delegable_permissions"]
                .as_array()
                .is_some_and(|p| p.contains(&json!(WRITE))),
        "incorrect edit context"
    );
    let initial_tag = etag(&initial)?;
    // Replace one direct member with another without changing the count.
    execute_global(&f.admin,
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &principal, &role]).await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &replacement, &role, None)
        .await?;
    let current = context(f, &f.browser, &role).await?;
    http::expect(&current, 200, None)?;
    let current_tag = etag(&current)?;
    ensure!(
        current.body["direct_member_count"] == 1 && current_tag != initial_tag,
        "member replacement did not invalidate edit context"
    );
    let body = json!({"name":"Edited role","permissions":[WRITE]});
    http::expect(
        &replace(f, &f.browser, &role, &initial_tag, &key(), &body, None).await?,
        412,
        Some("version_conflict"),
    )?;
    let other_context = context(f, &other_admin, &role).await?;
    http::expect(&other_context, 200, None)?;
    ensure!(
        etag(&other_context)? == current_tag,
        "administrators saw different versions"
    );
    let operation = key();
    let edited = replace(f, &f.browser, &role, &current_tag, &operation, &body, None).await?;
    http::expect(&edited, 200, None)?;
    ensure!(
        edited.body["name"] == "Edited role"
            && edited.body["permissions"] == json!([WRITE])
            && etag(&edited)? != current_tag,
        "role edit did not update"
    );
    let replay = replace(f, &f.browser, &role, &current_tag, &operation, &body, None).await?;
    http::expect(&replay, 200, None)?;
    same_result(&edited, &replay)?;
    http::expect(
        &replace(f, &other_admin, &role, &current_tag, &key(), &body, None).await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &replace(
            f,
            &f.browser,
            &role,
            &current_tag,
            &operation,
            &json!({"name":"Different","permissions":[READ]}),
            None,
        )
        .await?,
        409,
        Some("idempotency_conflict"),
    )?;
    ensure!(
        count(f, "audit", &operation).await? == 1 && count(f, "operations", &operation).await? == 1,
        "edit duplicated or lost its audit and receipt"
    );
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )?;
    let events = f
        .browser
        .get(&f.router, &format!("{}?operation_id={operation}", audit(f)))
        .await?;
    http::expect(&events, 200, None)?;
    ensure!(
        events.body["items"]
            .as_array()
            .is_some_and(|items| items.len() == 1
                && items[0]["action"] == "role.replace"
                && items[0]["target_id"] == role),
        "missing role edit audit"
    );
    let event = &events.body["items"][0];
    ensure!(
        event["role_definition_change"] == json!({"before": [READ], "after": [WRITE]})
            && event.get("role_change").is_none(),
        "role permission history differs from the committed change"
    );
    Ok(())
}

async fn check_rename_and_unchanged(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Rename history role").await?;
    for name in ["Renamed history role", "Renamed history role"] {
        let current = context(f, &f.browser, &role).await?;
        http::expect(&current, 200, None)?;
        let operation = key();
        let body = json!({"name": name, "permissions": [READ]});
        let version = etag(&current)?;
        http::expect(
            &replace(f, &f.browser, &role, &version, &operation, &body, None).await?,
            200,
            None,
        )?;
        let events = f
            .browser
            .get(&f.router, &format!("{}?operation_id={operation}", audit(f)))
            .await?;
        http::expect(&events, 200, None)?;
        ensure!(
            events.body["items"][0]
                .get("role_definition_change")
                .is_none(),
            "unchanged permissions must not produce a definition change"
        );
    }
    Ok(())
}

async fn check_bound_session(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Session role").await?;
    let (member, principal, _) = create_actor(f).await?;
    assign_only(f, &principal, &role).await?;
    ensure!(
        session_has(f, &member, READ).await? && !session_has(f, &member, WRITE).await?,
        "unexpected initial permissions"
    );
    let before = context(f, &f.browser, &role).await?;
    http::expect(&before, 200, None)?;
    let reply = replace(
        f,
        &f.browser,
        &role,
        &etag(&before)?,
        &key(),
        &json!({"name":"Session role updated","permissions":[WRITE]}),
        None,
    )
    .await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        !session_has(f, &member, READ).await? && session_has(f, &member, WRITE).await?,
        "existing session did not receive updated permissions"
    );
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    check_changes(f)
        .await
        .context("version, replay and audit")?;
    check_bound_session(f)
        .await
        .context("live member permissions")?;
    check_rename_and_unchanged(f)
        .await
        .context("unchanged permissions")?;
    super::edit_access::check(f)
        .await
        .context("edit access and rollback")?;
    super::edit_mfa::check(f).await.context("edit step-up")
}
