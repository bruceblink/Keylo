//! Check owned roles through the product router and the restricted runtime pool.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, MEMBER_ROLE},
    http::{self, Browser, Reply},
    support::{audit, count, create_actor, etag, execute_global, key, replace, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};

const OWNED: &str = "owned-parameter-writer";
const OTHER: &str = "owned-same-tenant";
const FOREIGN: &str = "owned-foreign-tenant";
const EMPTY: &str = "owned-empty";
const UNKNOWN: &str = "owned-unknown";
const RESERVED: &str = "owned-reserved";
const LIMITED: &str = "owned-limited-actor";
const WRITE: &str = "organization.parameters.write";
const ROLE_WRITE: &str = "organization.members.roles.write";
const UNKNOWN_PERMISSION: &str = "organization.unknown.owned-test";

async fn seed_role(
    f: &OrganizationFixture,
    id: &str,
    org: Option<&str>,
    display: &str,
    permissions: &[&str],
) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name)
         VALUES ($1, $1, 'user', FALSE, 'organization', $2, $3)",
    )
    .bind(id)
    .bind(org)
    .bind(org.map(|_| display))
    .execute(&mut *tx)
    .await?;
    for permission in permissions {
        let inserted = sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id)
             SELECT $1, id FROM permissions WHERE name = $2",
        )
        .bind(id)
        .bind(*permission)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        ensure!(inserted == 1, "missing test permission");
    }
    tx.commit().await?;
    Ok(())
}

async fn seed(f: &OrganizationFixture) -> Result<()> {
    execute_global(
        &f.admin,
        "INSERT INTO permissions (id, name) VALUES ($1, $2)",
        &["owned-test-unknown", UNKNOWN_PERMISSION],
    )
    .await?;
    seed_role(
        f,
        OWNED,
        Some(&f.organization),
        "Parameter writer",
        &[WRITE],
    )
    .await?;
    seed_role(f, OTHER, Some(&f.same_tenant), "Parameter writer", &[WRITE]).await?;
    seed_role(
        f,
        FOREIGN,
        Some(&f.foreign_tenant),
        "Parameter writer",
        &[WRITE],
    )
    .await?;
    seed_role(f, EMPTY, Some(&f.organization), "Empty role", &[]).await?;
    seed_role(
        f,
        UNKNOWN,
        Some(&f.organization),
        "Unknown role",
        &[UNKNOWN_PERMISSION],
    )
    .await?;
    seed_role(
        f,
        RESERVED,
        Some(&f.organization),
        "Reserved role",
        &[ROLE_WRITE],
    )
    .await?;
    seed_role(
        f,
        LIMITED,
        None,
        "Limited manager",
        &[
            "organization.roles.read",
            "organization.members.read",
            "organization.members.roles.read",
            ROLE_WRITE,
        ],
    )
    .await
}

fn role_path(org: &str, role: &str) -> String {
    format!("/api/v1/organizations/{org}/roles/{role}")
}

fn member_path(f: &OrganizationFixture, member: &str) -> String {
    format!(
        "/api/v1/organizations/{}/members/{member}/roles",
        f.organization
    )
}

async fn list(browser: &Browser, f: &OrganizationFixture, org: &str) -> Result<Vec<Value>> {
    let response = browser
        .get(
            &f.router,
            &format!("/api/v1/organizations/{org}/roles?page_size=100"),
        )
        .await?;
    http::expect(&response, 200, None)?;
    response.body["items"]
        .as_array()
        .cloned()
        .context("missing roles")
}

async fn select(browser: &Browser, f: &OrganizationFixture, org: &str) -> Result<Browser> {
    let response = browser
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":org}),
        )
        .await?;
    http::expect(&response, 200, None)?;
    Browser::from_reply(&response)
}

async fn check_visibility(f: &OrganizationFixture) -> Result<()> {
    let roles = list(&f.browser, f, &f.organization).await?;
    ensure!(
        roles.iter().any(|r| r["id"] == OWNED),
        "unbound owned role missing"
    );
    ensure!(
        roles.iter().all(|r| r["id"] != OTHER && r["id"] != FOREIGN),
        "foreign role listed"
    );
    let detail = f
        .browser
        .get(&f.router, &role_path(&f.organization, OWNED))
        .await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["name"] == "Parameter writer"
            && detail.body["owner_organization_id"] == f.organization
            && detail.body["permissions"] == json!([WRITE])
            && detail.body["grantable"] == true
            && detail.body["removable"] == true,
        "owned role projection is incorrect"
    );
    let builtin = f
        .browser
        .get(&f.router, &role_path(&f.organization, MEMBER_ROLE))
        .await?;
    http::expect(&builtin, 200, None)?;
    ensure!(
        builtin.body.get("owner_organization_id").is_none(),
        "built-in role was presented as organization-owned"
    );
    for id in [EMPTY, UNKNOWN, RESERVED] {
        let response = f
            .browser
            .get(&f.router, &role_path(&f.organization, id))
            .await?;
        http::expect(&response, 200, None)?;
        ensure!(
            response.body["grantable"] == false && response.body["removable"] == false,
            "protected owned role became manageable"
        );
        if id == UNKNOWN {
            ensure!(
                response.body["permissions"] == json!([]),
                "unknown permission exposed"
            );
        }
    }
    for id in [OTHER, FOREIGN] {
        let path = role_path(&f.organization, id);
        for path in [path.clone(), format!("{path}/members")] {
            http::expect(
                &f.browser.get(&f.router, &path).await?,
                404,
                Some("not_found"),
            )?;
        }
    }
    let mut selected = f.unselected.clone();
    for (org, own) in [(&f.same_tenant, OTHER), (&f.foreign_tenant, FOREIGN)] {
        selected = select(&selected, f, org).await?;
        let roles = list(&selected, f, org).await?;
        ensure!(
            roles.iter().any(|r| r["id"] == own) && roles.iter().all(|r| r["id"] != OWNED),
            "organization role list crossed ownership boundary"
        );
        let detail = selected.get(&f.router, &role_path(org, own)).await?;
        http::expect(&detail, 200, None)?;
        ensure!(
            detail.body["name"] == "Parameter writer",
            "owned display name lost"
        );
        for path in [
            role_path(org, OWNED),
            format!("{}/members", role_path(org, OWNED)),
            role_path(&f.organization, OWNED),
        ] {
            http::expect(
                &selected.get(&f.router, &path).await?,
                404,
                Some("not_found"),
            )?;
        }
    }
    Ok(())
}

async fn session_has(browser: &Browser, f: &OrganizationFixture, permission: &str) -> Result<bool> {
    let response = browser.get(&f.router, "/api/v1/session").await?;
    http::expect(&response, 200, None)?;
    Ok(response.body["permissions"]
        .as_array()
        .context("missing session permissions")?
        .iter()
        .any(|value| value == permission))
}

async fn check_grant_and_revoke(f: &OrganizationFixture) -> Result<()> {
    let (target_browser, target, _) = create_actor(f).await?;
    execute_global(
        &f.admin,
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &target, ADMIN_ROLE],
    )
    .await?;
    db::assign_organization_role(&f.admin, &f.organization, &target, MEMBER_ROLE, None).await?;
    ensure!(
        !session_has(&target_browser, f, WRITE).await?,
        "target already has write permission"
    );
    let path = member_path(f, &target);
    let initial = etag(f, &path).await?;
    for denied in [OTHER, FOREIGN, EMPTY, UNKNOWN, RESERVED] {
        http::expect(
            &replace(f, &path, &initial, &key(), &[MEMBER_ROLE, denied], None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let operation = key();
    let granted = replace(f, &path, &initial, &operation, &[MEMBER_ROLE, OWNED], None).await?;
    http::expect(&granted, 200, None)?;
    let replay = replace(f, &path, &initial, &operation, &[OWNED, MEMBER_ROLE], None).await?;
    http::expect(&replay, 200, None)?;
    same_result(&granted, &replay)?;
    ensure!(
        count(f, "operations", &operation).await? == 1 && count(f, "audit", &operation).await? == 1,
        "duplicate or missing receipt and audit"
    );
    ensure!(
        session_has(&target_browser, f, WRITE).await?,
        "grant did not update session permissions"
    );
    http::expect(
        &replace(f, &path, &initial, &key(), &[MEMBER_ROLE], None).await?,
        412,
        Some("version_conflict"),
    )?;
    let current = etag(f, &path).await?;
    let revoked = replace(f, &path, &current, &key(), &[MEMBER_ROLE], None).await?;
    http::expect(&revoked, 200, None)?;
    ensure!(
        !session_has(&target_browser, f, WRITE).await?,
        "revocation retained session permissions"
    );
    let detail = f
        .browser
        .get(&f.router, &role_path(&f.organization, OWNED))
        .await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["grantable"] == true,
        "unbound owned role became unavailable"
    );
    let members = f
        .browser
        .get(
            &f.router,
            &format!("{}/members", role_path(&f.organization, OWNED)),
        )
        .await?;
    http::expect(&members, 200, None)?;
    ensure!(
        members.body["items"] == json!([]),
        "revoked member remains listed"
    );
    check_audit(f, &operation).await
}

async fn check_audit(f: &OrganizationFixture, operation: &str) -> Result<()> {
    let response = f
        .browser
        .get(&f.router, &format!("{}?operation_id={operation}", audit(f)))
        .await?;
    http::expect(&response, 200, None)?;
    let items = response.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        items.len() == 1
            && items[0]["role_change"]["after"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|id| id == OWNED)),
        "audit lost owned role after removal"
    );
    http::expect(
        &f.browser
            .get(
                &f.router,
                &format!("/api/v1/organizations/{}/audit-events", f.same_tenant),
            )
            .await?,
        404,
        Some("not_found"),
    )?;
    Ok(())
}

async fn actor_with_role(f: &OrganizationFixture, role: &str) -> Result<Browser> {
    let (browser, principal, _) = create_actor(f).await?;
    execute_global(
        &f.admin,
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &principal, ADMIN_ROLE],
    )
    .await?;
    db::assign_organization_role(&f.admin, &f.organization, &principal, role, None).await?;
    Ok(browser)
}

async fn check_delegation_limit(f: &OrganizationFixture) -> Result<()> {
    let browser = actor_with_role(f, LIMITED).await?;
    let detail: Reply = browser
        .get(&f.router, &role_path(&f.organization, OWNED))
        .await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["grantable"] == false && detail.body["removable"] == false,
        "limited actor can manage a role beyond their permissions"
    );
    let path = member_path(f, &f.target);
    let read = browser.get(&f.router, &path).await?;
    http::expect(&read, 200, None)?;
    let tag = read
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    let denied = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &json!({"role_ids":[OWNED]}),
            &[("if-match", tag), ("idempotency-key", &key())],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))
}

async fn check_reserved_session(f: &OrganizationFixture) -> Result<()> {
    let browser = actor_with_role(f, RESERVED).await?;
    ensure!(
        !session_has(&browser, f, ROLE_WRITE).await?,
        "owned role granted reserved role-management permission"
    );
    let path = f.member_roles_path();
    let tag = etag(f, &path).await?;
    let denied = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &json!({"role_ids":[MEMBER_ROLE]}),
            &[("if-match", &tag), ("idempotency-key", &key())],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    seed(f).await?;
    check_visibility(f).await?;
    check_grant_and_revoke(f).await?;
    check_delegation_limit(f).await?;
    check_reserved_session(f).await
}
