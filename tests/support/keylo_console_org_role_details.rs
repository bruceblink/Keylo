//! Verify role detail and direct membership against the real router and PostgreSQL.

use super::{
    fixture::{self, OrganizationFixture, ADMIN_ROLE, CUSTOM_ROLE, HIDDEN_ROLE, MEMBER_ROLE},
    http::{self, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};

const DELEGATE: &str = "org-role-detail-reader";
const FOREIGN_ROLE: &str = "org-role-detail-foreign";
const UNKNOWN_PERMISSION: &str = "organization.unknown.acceptance";
const READ: [&str; 3] = [
    "organization.roles.read",
    "organization.members.read",
    "organization.members.roles.read",
];

fn role(f: &OrganizationFixture, id: &str) -> String {
    format!("{}/{id}", f.roles_path())
}

fn members(f: &OrganizationFixture, id: &str) -> String {
    format!("{}/members", role(f, id))
}

async fn get(f: &OrganizationFixture, path: &str) -> Result<Reply> {
    f.browser.get(&f.router, path).await
}

fn items(reply: &Reply) -> Result<&Vec<Value>> {
    reply.body["items"].as_array().context("missing items")
}

async fn global(f: &OrganizationFixture) -> Result<Transaction<'_, Postgres>> {
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

/// Compare the detail and member projections with the existing list endpoints.
async fn projections(f: &OrganizationFixture) -> Result<()> {
    let list = get(f, &f.roles_path()).await?;
    http::expect(&list, 200, None)?;
    for expected in items(&list)? {
        let id = expected["id"].as_str().context("missing role id")?;
        let detail = get(f, &role(f, id)).await?;
        http::expect(&detail, 200, None)?;
        ensure!(&detail.body == expected, "role detail differs from list");
        let bound = get(f, &members(f, id)).await?;
        http::expect(&bound, 200, None)?;
        ensure!(
            bound.body["pagination"]["total"] == items(&bound)?.len(),
            "incorrect direct member total"
        );
    }
    let member_list = get(f, &f.members_path()).await?;
    http::expect(&member_list, 200, None)?;
    let target = items(&member_list)?
        .iter()
        .find(|item| item["id"] == f.target)
        .context("missing target member")?;
    let bound = get(f, &members(f, MEMBER_ROLE)).await?;
    http::expect(&bound, 200, None)?;
    ensure!(
        items(&bound)? == std::slice::from_ref(target),
        "incorrect direct binding"
    );
    let admins = get(f, &members(f, ADMIN_ROLE)).await?;
    http::expect(&admins, 200, None)?;
    ensure!(
        items(&admins)?.iter().all(|item| item["id"] != f.target),
        "indirect role membership leaked"
    );
    Ok(())
}

async fn inputs_and_scope(f: &OrganizationFixture) -> Result<()> {
    for path in [role(f, MEMBER_ROLE), members(f, MEMBER_ROLE)] {
        http::expect(
            &http::anonymous_get(&f.router, &path).await?,
            401,
            Some("unauthenticated"),
        )?;
        http::expect(
            &f.unselected.get(&f.router, &path).await?,
            404,
            Some("not_found"),
        )?;
        for headers in [
            vec![("origin", "https://other.example.test")],
            vec![("origin", http::ORIGIN), ("origin", http::ORIGIN)],
            vec![("sec-fetch-site", "cross-site")],
        ] {
            http::expect(
                &f.browser
                    .get_with_headers(&f.router, &path, &headers)
                    .await?,
                403,
                Some("permission_denied"),
            )?;
        }
        for query in ["?unknown=1", "?page=1&page=2", "?page=0", "?page_size=101"] {
            http::expect(
                &get(f, &format!("{path}{query}")).await?,
                400,
                Some("validation_failed"),
            )?;
        }
    }
    http::expect(
        &get(f, &format!("{}?page=1", role(f, MEMBER_ROLE))).await?,
        400,
        Some("validation_failed"),
    )?;
    for id in ["no-such-role", HIDDEN_ROLE, "user%00id"] {
        for path in [role(f, id), members(f, id)] {
            let status = if id.contains('%') { 400 } else { 404 };
            let code = if status == 400 {
                "validation_failed"
            } else {
                "not_found"
            };
            http::expect(&get(f, &path).await?, status, Some(code))?;
        }
    }
    for org in [&f.same_tenant, &f.foreign_tenant] {
        for suffix in ["", "/members"] {
            let path = format!("/api/v1/organizations/{org}/roles/{MEMBER_ROLE}{suffix}");
            http::expect(&get(f, &path).await?, 404, Some("not_found"))?;
        }
    }
    Ok(())
}

/// Bind an additional suspended member and a removed member to check filtering and paging.
async fn pagination(f: &OrganizationFixture) -> Result<()> {
    let removed_user = db::create_user(
        &f.admin,
        "role-detail-removed",
        "role-detail-removed@example.test",
        None,
    )
    .await?;
    let removed = fixture::principal(&f.admin, &removed_user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &removed, "removed", None, None)
        .await?;
    let mut tx = global(f).await?;
    for principal in [&f.disabled, &removed] {
        sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3)")
            .bind(&f.organization).bind(principal).bind(MEMBER_ROLE).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let path = members(f, MEMBER_ROLE);
    let full = get(f, &path).await?;
    http::expect(&full, 200, None)?;
    let all = items(&full)?;
    ensure!(
        all.len() == 2,
        "removed membership was included or suspended membership omitted"
    );
    ensure!(
        all.iter()
            .any(|m| m["id"] == f.disabled && m["status"] == "disabled"),
        "suspended member missing"
    );
    ensure!(
        all.iter().all(|m| m["id"] != removed),
        "removed member leaked"
    );
    for (index, expected) in all.iter().enumerate() {
        let page = get(f, &format!("{path}?page={}&page_size=1", index + 1)).await?;
        http::expect(&page, 200, None)?;
        ensure!(
            items(&page)? == std::slice::from_ref(expected),
            "unstable role membership pagination"
        );
        ensure!(
            page.body["pagination"]
                == json!({"page":index+1,"page_size":1,"total":2,"total_pages":2}),
            "incorrect page metadata"
        );
    }
    let empty = get(f, &format!("{path}?page=3&page_size=1")).await?;
    http::expect(&empty, 200, None)?;
    ensure!(items(&empty)?.is_empty(), "out-of-range page is not empty");
    Ok(())
}

async fn lifecycle(f: &OrganizationFixture) -> Result<()> {
    let binding = get(f, &f.member_roles_path()).await?;
    http::expect(&binding, 200, None)?;
    let tag = binding
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    let operation = uuid::Uuid::new_v4().to_string();
    let update = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &f.member_roles_path(),
            &json!({"role_ids":[]}),
            &[("if-match", tag), ("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&update, 200, None)?;
    let changed = get(f, &members(f, MEMBER_ROLE)).await?;
    http::expect(&changed, 200, None)?;
    ensure!(
        items(&changed)?
            .iter()
            .all(|member| member["id"] != f.target),
        "removed assignment still visible"
    );
    let tag = update
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing updated ETag")?;
    let restored = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &f.member_roles_path(),
            &json!({"role_ids":[MEMBER_ROLE]}),
            &[
                ("if-match", tag),
                ("idempotency-key", &uuid::Uuid::new_v4().to_string()),
            ],
        )
        .await?;
    http::expect(&restored, 200, None)?;
    let restored = get(f, &members(f, MEMBER_ROLE)).await?;
    http::expect(&restored, 200, None)?;
    ensure!(
        items(&restored)?
            .iter()
            .any(|member| member["id"] == f.target),
        "restored assignment missing"
    );
    Ok(())
}

/// A role bound elsewhere is invisible, and unknown permissions are never returned.
async fn visibility(f: &OrganizationFixture) -> Result<()> {
    let mut tx = global(f).await?;
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, 'acceptance_foreign', 'user', false, 'organization')")
        .bind(FOREIGN_ROLE).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3)")
        .bind(&f.same_tenant).bind(&f.actor).bind(FOREIGN_ROLE).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO permissions (id, name, description) VALUES ('role-detail-unknown', $1, 'Test permission')")
        .bind(UNKNOWN_PERMISSION).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'role-detail-unknown')",
    )
    .bind(CUSTOM_ROLE)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for id in [FOREIGN_ROLE, HIDDEN_ROLE, "keylo-console-platform-admin"] {
        for path in [role(f, id), members(f, id)] {
            http::expect(&get(f, &path).await?, 404, Some("not_found"))?;
        }
    }
    let detail = get(f, &role(f, CUSTOM_ROLE)).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["grantable"] == false
            && detail.body["removable"] == false
            && !detail.body.to_string().contains(UNKNOWN_PERMISSION),
        "unknown permission leaked or made a role manageable"
    );
    Ok(())
}

async fn empty_builtin(f: &OrganizationFixture) -> Result<()> {
    let mut tx = global(f).await?;
    sqlx::query(
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND role_id = $2",
    )
    .bind(&f.organization)
    .bind(MEMBER_ROLE)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let empty = get(f, &members(f, MEMBER_ROLE)).await?;
    http::expect(&empty, 200, None)?;
    ensure!(
        items(&empty)?.is_empty()
            && empty.body["pagination"]
                == json!({"page":1,"page_size":20,"total":0,"total_pages":0}),
        "unbound built-in role must have an empty page"
    );
    Ok(())
}

async fn permissions(f: &OrganizationFixture) -> Result<()> {
    let mut tx = global(f).await?;
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, 'acceptance_role_reader', 'user', false, 'organization')")
        .bind(DELEGATE).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3)")
        .bind(&f.organization).bind(&f.actor).bind(DELEGATE).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.organization).bind(&f.actor).bind(ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    for missing in READ {
        set_permissions(
            f,
            &READ
                .iter()
                .copied()
                .filter(|p| *p != missing)
                .collect::<Vec<_>>(),
        )
        .await?;
        http::expect(
            &get(f, &members(f, MEMBER_ROLE)).await?,
            403,
            Some("permission_denied"),
        )?;
        let detail = get(f, &role(f, MEMBER_ROLE)).await?;
        if missing == READ[0] {
            http::expect(&detail, 403, Some("permission_denied"))?;
        } else {
            http::expect(&detail, 200, None)?;
        }
    }
    set_permissions(f, &[READ[0]]).await?;
    http::expect(&get(f, &role(f, MEMBER_ROLE)).await?, 200, None)?;
    http::expect(
        &get(f, &members(f, MEMBER_ROLE)).await?,
        403,
        Some("permission_denied"),
    )?;
    set_permissions(f, &READ).await?;
    http::expect(&get(f, &members(f, MEMBER_ROLE)).await?, 200, None)?;
    set_permissions(f, &[]).await?;
    for path in [role(f, MEMBER_ROLE), members(f, MEMBER_ROLE)] {
        http::expect(&get(f, &path).await?, 403, Some("permission_denied"))?;
    }
    Ok(())
}

async fn set_permissions(f: &OrganizationFixture, permissions: &[&str]) -> Result<()> {
    let mut tx = global(f).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(DELEGATE)
        .execute(&mut *tx)
        .await?;
    for permission in permissions {
        let count = sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
            .bind(DELEGATE).bind(permission).execute(&mut *tx).await?.rows_affected();
        ensure!(count == 1, "missing permission");
    }
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    projections(f)
        .await
        .context("role and member projections")?;
    inputs_and_scope(f).await.context("input and scope")?;
    pagination(f).await.context("direct member pagination")?;
    lifecycle(f).await.context("role changes")?;
    visibility(f).await.context("role visibility")?;
    empty_builtin(f).await.context("empty built-in role")?;
    permissions(f).await.context("current read permissions")
}
