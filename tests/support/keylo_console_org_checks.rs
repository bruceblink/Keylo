//! Assertions against the product router and the isolated PostgreSQL data.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, CUSTOM_ROLE, HIDDEN_ROLE, MEMBER_ROLE},
    http::{self, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};

pub(crate) async fn check_shapes_and_pagination(f: &OrganizationFixture) -> Result<()> {
    let members = f.browser.get(&f.router, &f.members_path()).await?;
    http::expect(&members, 200, None)?;
    let items = array(&members.body["items"])?;
    ensure!(items.len() == 3, "unexpected member count");
    for item in items {
        ensure!(
            item["id"].as_str().is_some_and(|s| !s.is_empty())
                && item["user_id"].as_str().is_some_and(|s| !s.is_empty())
                && item["name"].as_str().is_some_and(|s| !s.is_empty())
                && matches!(item["status"].as_str(), Some("active" | "disabled")),
            "invalid member shape"
        );
    }
    let target = item_by_id(items, &f.target)?;
    ensure!(
        target["user_id"] == f.target_user
            && target["name"] == "org-target"
            && target["status"] == "active",
        "member identity mapping is incorrect"
    );
    ensure!(
        item_by_id(items, &f.disabled)?["status"] == "disabled",
        "suspended member is not disabled"
    );
    check_member_detail(f, items).await?;
    let roles = f.browser.get(&f.router, &f.roles_path()).await?;
    http::expect(&roles, 200, None)?;
    let items = array(&roles.body["items"])?;
    ensure!(items.len() == 3, "unexpected visible role count");
    for role in items {
        ensure!(
            role["id"].as_str().is_some_and(|s| !s.is_empty())
                && role["name"].as_str().is_some_and(|s| !s.is_empty())
                && role["grantable"].is_boolean()
                && role["removable"].is_boolean()
                && role["permissions"]
                    .as_array()
                    .is_some_and(|p| p.iter().all(Value::is_string)),
            "invalid role shape"
        );
    }
    for id in [ADMIN_ROLE, MEMBER_ROLE] {
        let role = item_by_id(items, id)?;
        ensure!(
            role["grantable"] == true && role["removable"] == true,
            "preset role is not manageable"
        );
    }
    let admin = item_by_id(items, ADMIN_ROLE)?;
    ensure!(
        array(&admin["permissions"])?
            .iter()
            .any(|p| p == "organization.members.roles.write"),
        "administrator permissions missing from role"
    );
    check_pagination(f, &f.members_path(), &members.body).await?;
    check_pagination(f, &f.roles_path(), &roles.body).await
}

fn array(value: &Value) -> Result<&Vec<Value>> {
    value.as_array().context("expected JSON array")
}

fn item_by_id<'a>(items: &'a [Value], id: &str) -> Result<&'a Value> {
    items
        .iter()
        .find(|item| item["id"] == id)
        .context("expected resource missing")
}

async fn check_pagination(f: &OrganizationFixture, path: &str, full: &Value) -> Result<()> {
    let items = array(&full["items"])?;
    ensure!(
        full["pagination"]
            == json!({"page": 1, "page_size": 20,
        "total": items.len(), "total_pages": usize::from(!items.is_empty())}),
        "incorrect default pagination"
    );
    let mut paged = Vec::new();
    for page in 1..=items.len() {
        let reply = f
            .browser
            .get(&f.router, &format!("{path}?page={page}&page_size=1"))
            .await?;
        http::expect(&reply, 200, None)?;
        ensure!(
            reply.body["pagination"]
                == json!({"page": page, "page_size": 1,
            "total": items.len(), "total_pages": items.len()}),
            "incorrect page metadata"
        );
        let page_items = array(&reply.body["items"])?;
        ensure!(page_items.len() == 1, "incorrect page size");
        paged.extend(page_items.iter().cloned());
    }
    ensure!(paged == *items, "pagination order differs from full list");
    let beyond = f
        .browser
        .get(&f.router, &format!("{path}?page=1000000&page_size=100"))
        .await?;
    http::expect(&beyond, 200, None)?;
    ensure!(
        array(&beyond.body["items"])?.is_empty()
            && beyond.body["pagination"]["total"] == items.len(),
        "out-of-range page has incorrect results"
    );
    for query in [
        "page=0",
        "page=1000001",
        "page=-1",
        "page=abc",
        "page=",
        "page_size=0",
        "page_size=101",
        "page=1&page=2",
        "page_size=1&page_size=1",
        "unknown=1",
    ] {
        let reply = f.browser.get(&f.router, &format!("{path}?{query}")).await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    Ok(())
}

fn member_path(f: &OrganizationFixture) -> String {
    format!("{}/{}", f.members_path(), f.target)
}

/// Detail must be the exact same safe projection and scope as the list.
async fn check_member_detail(f: &OrganizationFixture, items: &[Value]) -> Result<()> {
    for member in [&f.target, &f.disabled] {
        let reply = f
            .browser
            .get(&f.router, &format!("{}/{}", f.members_path(), member))
            .await?;
        http::expect(&reply, 200, None)?;
        ensure!(
            reply.body == *item_by_id(items, member)?,
            "member detail must equal the visible list projection"
        );
        ensure!(
            reply.body.as_object().is_some_and(|o| o.len() == 4),
            "unexpected member fields"
        );
    }
    for member in [
        &f.foreign_member,
        &f.target_user,
        &String::from("no-such-member"),
    ] {
        http::expect(
            &f.browser
                .get(&f.router, &format!("{}/{}", f.members_path(), member))
                .await?,
            404,
            Some("not_found"),
        )?;
    }
    http::expect(
        &f.browser
            .get(&f.router, &format!("{}?unknown=1", member_path(f)))
            .await?,
        400,
        Some("validation_failed"),
    )?;
    sqlx::query("UPDATE organization_memberships SET status = 'removed' WHERE organization_id = $1 AND principal_id = $2")
        .bind(&f.organization).bind(&f.target).execute(&f.admin).await?;
    http::expect(
        &f.browser.get(&f.router, &member_path(f)).await?,
        404,
        Some("not_found"),
    )?;
    let list = f.browser.get(&f.router, &f.members_path()).await?;
    http::expect(&list, 200, None)?;
    ensure!(
        list.body["pagination"]["total"] == 2 && array(&list.body["items"])?.len() == 2,
        "removed member remains in the list or total"
    );
    sqlx::query("UPDATE organization_memberships SET status = 'active' WHERE organization_id = $1 AND principal_id = $2")
        .bind(&f.organization).bind(&f.target).execute(&f.admin).await?;
    Ok(())
}

pub(crate) async fn check_boundaries(f: &OrganizationFixture) -> Result<()> {
    let paths = [
        f.members_path(),
        f.roles_path(),
        f.member_roles_path(),
        member_path(f),
    ];
    for path in &paths {
        http::expect(
            &http::anonymous_get(&f.router, path).await?,
            401,
            Some("unauthenticated"),
        )?;
        http::expect(
            &f.unselected.get(&f.router, path).await?,
            404,
            Some("not_found"),
        )?;
        for headers in [
            vec![("origin", "https://other.example.test")],
            vec![("origin", http::ORIGIN), ("origin", http::ORIGIN)],
            vec![("sec-fetch-site", "cross-site")],
        ] {
            let reply = f
                .browser
                .get_with_headers(&f.router, path, &headers)
                .await?;
            http::expect(&reply, 403, Some("permission_denied"))?;
        }
        http::expect(
            &f.browser
                .get_with_headers(&f.router, path, &[("origin", http::ORIGIN)])
                .await?,
            200,
            None,
        )?;
    }
    for org in [&f.same_tenant, &f.foreign_tenant] {
        for suffix in [
            "members".to_owned(),
            "roles".to_owned(),
            format!("members/{}/roles", f.target),
            format!("members/{}", f.target),
        ] {
            let path = format!("/api/v1/organizations/{org}/{suffix}");
            http::expect(
                &f.browser.get(&f.router, &path).await?,
                404,
                Some("not_found"),
            )?;
        }
    }
    let foreign_target = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.organization, f.foreign_member
    );
    http::expect(
        &f.browser.get(&f.router, &foreign_target).await?,
        404,
        Some("not_found"),
    )?;
    let nonexistent = format!(
        "/api/v1/organizations/{}/members/no-such-member/roles",
        f.organization
    );
    http::expect(
        &f.browser.get(&f.router, &nonexistent).await?,
        404,
        Some("not_found"),
    )?;
    check_other_organization(f).await
}

async fn check_other_organization(f: &OrganizationFixture) -> Result<()> {
    let selection = f
        .unselected
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id": f.foreign_tenant}),
        )
        .await?;
    http::expect(&selection, 200, None)?;
    let browser = http::Browser::from_reply(&selection)?;
    let roles = browser
        .get(
            &f.router,
            &format!("/api/v1/organizations/{}/roles", f.foreign_tenant),
        )
        .await?;
    http::expect(&roles, 200, None)?;
    ensure!(
        !roles.body.to_string().contains(CUSTOM_ROLE),
        "role from another organization leaked"
    );
    let own_member = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.foreign_tenant, f.foreign_member
    );
    http::expect(&browser.get(&f.router, &own_member).await?, 200, None)?;
    let wrong_member = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.foreign_tenant, f.target
    );
    http::expect(
        &browser.get(&f.router, &wrong_member).await?,
        404,
        Some("not_found"),
    )
}

fn etag(reply: &Reply) -> Result<&str> {
    let tag = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    ensure!(
        tag.starts_with('"') && tag.ends_with('"') && tag.len() > 2,
        "ETag is not strong"
    );
    Ok(tag)
}

pub(crate) async fn check_role_visibility(f: &OrganizationFixture) -> Result<()> {
    let path = f.member_roles_path();
    let first = f.browser.get(&f.router, &path).await?;
    http::expect(&first, 200, None)?;
    ensure!(
        first.body["member_id"] == f.target
            && first.body["role_ids"] == json!([MEMBER_ROLE])
            && first.body["has_protected_roles"] == true,
        "incorrect member role shape"
    );
    let protected = array(&first.body["protected_roles"])?;
    ensure!(protected.len() == 1, "unexpected protected role count");
    let custom = item_by_id(protected, CUSTOM_ROLE)?;
    ensure!(
        custom["grantable"] == false
            && custom["removable"] == false
            && custom["restriction_reason"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            && custom["permissions"] == json!(["organization.audit.read"]),
        "incorrect protected role details"
    );
    ensure!(
        !first.body.to_string().contains(HIDDEN_ROLE),
        "hidden role identifier leaked"
    );
    let repeated = f.browser.get(&f.router, &path).await?;
    http::expect(&repeated, 200, None)?;
    ensure!(
        etag(&first)? == etag(&repeated)?,
        "unchanged assignment has unstable ETag"
    );
    let removed = sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.organization).bind(&f.target).bind(HIDDEN_ROLE).execute(&f.admin).await?.rows_affected();
    ensure!(removed == 1, "could not remove hidden test binding");
    let changed = f.browser.get(&f.router, &path).await?;
    http::expect(&changed, 200, None)?;
    ensure!(
        first.body == changed.body && etag(&first)? != etag(&changed)?,
        "hidden assignment change must change ETag without disclosing the role"
    );
    sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3)")
        .bind(&f.organization).bind(&f.target).bind(HIDDEN_ROLE).execute(&f.admin).await?;
    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = 'organization.members.read'")
        .bind(CUSTOM_ROLE).execute(&f.admin).await?;
    let changed_permissions = f.browser.get(&f.router, &path).await?;
    http::expect(&changed_permissions, 200, None)?;
    ensure!(
        etag(&first)? != etag(&changed_permissions)?,
        "role permission change did not update ETag"
    );
    Ok(())
}

const DELEGATED_ROLE: &str = "org-acceptance-delegated";
const READ_PERMISSIONS: [&str; 3] = [
    "organization.members.read",
    "organization.roles.read",
    "organization.members.roles.read",
];

pub(crate) async fn check_permissions(f: &OrganizationFixture) -> Result<()> {
    check_disabled_scope(f).await?;
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, 'acceptance_delegated', 'user', FALSE, 'organization')")
        .bind(DELEGATED_ROLE).execute(&f.admin).await?;
    db::assign_organization_role(&f.admin, &f.organization, &f.actor, DELEGATED_ROLE, None).await?;
    let removed = sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.organization).bind(&f.actor).bind(ADMIN_ROLE).execute(&f.admin).await?.rows_affected();
    ensure!(removed == 1, "could not revoke administrator role");
    let paths = [
        f.members_path(),
        f.roles_path(),
        f.member_roles_path(),
        member_path(f),
    ];
    for (index, permission) in READ_PERMISSIONS.iter().enumerate() {
        set_permissions(f, &[*permission]).await?;
        for (path_index, path) in paths.iter().enumerate() {
            let reply = f.browser.get(&f.router, path).await?;
            if index == path_index || (index == 0 && path_index == 3) {
                http::expect(&reply, 200, None)?;
                if index == 2 {
                    ensure!(
                        reply.body["role_ids"] == json!([])
                            && reply.body["protected_roles"] == json!([])
                            && reply.body["has_protected_roles"] == true
                            && !reply.body.to_string().contains(MEMBER_ROLE),
                        "roles leaked without role read permission"
                    );
                }
            } else {
                http::expect(&reply, 403, Some("permission_denied"))?;
            }
        }
    }
    set_permissions(
        f,
        &[
            "organization.roles.read",
            "organization.members.roles.write",
        ],
    )
    .await?;
    let roles = f.browser.get(&f.router, &f.roles_path()).await?;
    http::expect(&roles, 200, None)?;
    let items = array(&roles.body["items"])?;
    ensure!(
        item_by_id(items, ADMIN_ROLE)?["grantable"] == false
            && item_by_id(items, MEMBER_ROLE)?["grantable"] == true,
        "delegation exceeds actor permissions"
    );
    let dashboard = super::dashboard::path(&f.organization);
    set_permissions(f, &["organization.members.read"]).await?;
    http::expect(
        &f.browser.get(&f.router, &dashboard).await?,
        403,
        Some("permission_denied"),
    )?;
    set_permissions(f, &["organization.audit.read"]).await?;
    http::expect(&f.browser.get(&f.router, &dashboard).await?, 200, None)?;
    set_permissions(f, &[]).await?;
    http::expect(
        &f.browser.get(&f.router, &dashboard).await?,
        403,
        Some("permission_denied"),
    )?;
    for path in &paths {
        http::expect(
            &f.browser.get(&f.router, path).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    sqlx::query("UPDATE organization_memberships SET status = 'suspended' WHERE organization_id = $1 AND principal_id = $2")
        .bind(&f.organization).bind(&f.actor).execute(&f.admin).await?;
    for path in &paths {
        http::expect(
            &f.browser.get(&f.router, path).await?,
            401,
            Some("unauthenticated"),
        )?;
    }
    Ok(())
}

async fn check_disabled_scope(f: &OrganizationFixture) -> Result<()> {
    let path = f.members_path();
    sqlx::query("UPDATE organizations SET status = 'disabled' WHERE id = $1")
        .bind(&f.organization)
        .execute(&f.admin)
        .await?;
    http::expect(
        &f.browser.get(&f.router, &path).await?,
        401,
        Some("unauthenticated"),
    )?;
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(&f.organization)
        .execute(&f.admin)
        .await?;
    sqlx::query("UPDATE tenants SET status = 'disabled' WHERE id = (SELECT tenant_id FROM organizations WHERE id = $1)")
        .bind(&f.organization).execute(&f.admin).await?;
    http::expect(
        &f.browser.get(&f.router, &path).await?,
        401,
        Some("unauthenticated"),
    )?;
    sqlx::query("UPDATE tenants SET status = 'active' WHERE id = (SELECT tenant_id FROM organizations WHERE id = $1)")
        .bind(&f.organization).execute(&f.admin).await?;
    http::expect(&f.browser.get(&f.router, &path).await?, 200, None)
}

async fn set_permissions(f: &OrganizationFixture, permissions: &[&str]) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(DELEGATED_ROLE)
        .execute(&mut *tx)
        .await?;
    for permission in permissions {
        let inserted = sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
            .bind(DELEGATED_ROLE).bind(permission).execute(&mut *tx).await?.rows_affected();
        ensure!(inserted == 1, "missing test permission");
    }
    tx.commit().await?;
    Ok(())
}
