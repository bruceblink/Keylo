//! Check each required permission and reject edits outside the current organization.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, MEMBER_ROLE},
    http,
    role_edit::{assign_only, context, etag, replace, role_path},
    support::{create_actor, execute_global, key, receipt},
};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::json;

const LIMITED: &str = "role-edit-limited-actor";
const REQUIRED: [&str; 5] = [
    "organization.roles.write",
    "organization.roles.read",
    "organization.members.read",
    "organization.members.roles.read",
    "organization.members.roles.write",
];

async fn permission(f: &OrganizationFixture, name: &str, grant: bool) -> Result<()> {
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    ensure!(
        execute_global(&f.admin, sql, &[LIMITED, name]).await? == 1,
        "missing permission in test setup"
    );
    Ok(())
}

async fn limited_actor(f: &OrganizationFixture) -> Result<http::Browser> {
    execute_global(
        &f.admin,
        "INSERT INTO roles (id, name, assignable_to, system, scope)
         VALUES ($1, $1, 'user', false, 'organization')",
        &[LIMITED],
    )
    .await?;
    for name in REQUIRED.into_iter().chain([
        "organization.parameters.read",
        "organization.parameters.write",
    ]) {
        permission(f, name, true).await?;
    }
    let (browser, actor, _) = create_actor(f).await?;
    assign_only(f, &actor, LIMITED).await?;
    Ok(browser)
}

async fn required_permissions(f: &OrganizationFixture, role: &str) -> Result<()> {
    let browser = limited_actor(f).await?;
    let initial = context(f, &browser, role).await?;
    http::expect(&initial, 200, None)?;
    let version = etag(&initial)?;
    let body = json!({"name":"Edited role", "permissions":["organization.parameters.write"]});
    let operation = key();
    let unchanged = json!({"name":"Access role", "permissions":["organization.parameters.read"]});
    http::expect(
        &replace(f, &browser, role, &version, &operation, &unchanged, None).await?,
        200,
        None,
    )?;
    let receipt_path = receipt(&operation);
    http::expect(&browser.get(&f.router, &receipt_path).await?, 200, None)?;
    for name in REQUIRED {
        permission(f, name, false).await?;
        http::expect(
            &context(f, &browser, role).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &replace(f, &browser, role, &version, &key(), &body, None).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &browser.get(&f.router, &receipt_path).await?,
            403,
            Some("permission_denied"),
        )?;
        permission(f, name, true).await?;
        http::expect(&browser.get(&f.router, &receipt_path).await?, 200, None)?;
    }
    // Both the original and proposed permissions must be delegable.
    permission(f, "organization.parameters.write", false).await?;
    http::expect(
        &replace(f, &browser, role, &version, &key(), &body, None).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(f, "organization.parameters.write", true).await?;
    permission(f, "organization.parameters.read", false).await?;
    http::expect(
        &context(f, &browser, role).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &replace(f, &browser, role, &version, &key(), &body, None).await?,
        403,
        Some("permission_denied"),
    )
}

async fn boundaries(f: &OrganizationFixture, role: &str) -> Result<()> {
    let body = json!({"name":"Edited role", "permissions":["organization.parameters.read"]});
    for id in [ADMIN_ROLE, MEMBER_ROLE, "org-acceptance-custom"] {
        http::expect(&context(f, &f.browser, id).await?, 404, Some("not_found"))?;
        http::expect(
            &replace(
                f,
                &f.browser,
                id,
                &format!("\"{}\"", "a".repeat(64)),
                &key(),
                &body,
                None,
            )
            .await?,
            404,
            Some("not_found"),
        )?;
    }
    for org in [&f.same_tenant, &f.foreign_tenant] {
        let path = role_path(org, role);
        http::expect(
            &f.browser
                .get(&f.router, &format!("{path}/edit-context"))
                .await?,
            404,
            Some("not_found"),
        )?;
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                &path,
                &body,
                &[
                    ("if-match", &format!("\"{}\"", "a".repeat(64))),
                    ("idempotency-key", &key()),
                ],
            )
            .await?;
        http::expect(&reply, 404, Some("not_found"))?;
    }
    let path = role_path(&f.organization, role);
    http::expect(
        &f.browser
            .get(&f.router, &format!("{path}/edit-context?extra=1"))
            .await?,
        400,
        None,
    )?;
    let reply = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &format!("{path}?extra=1"),
            &body,
            &[
                ("if-match", &format!("\"{}\"", "a".repeat(64))),
                ("idempotency-key", &key()),
            ],
        )
        .await?;
    http::expect(&reply, 400, None)
}

async fn rollback(f: &OrganizationFixture, role: &str) -> Result<()> {
    let before = context(f, &f.browser, role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    for audit in [true, false] {
        let function = if audit {
            "CREATE FUNCTION public.test_reject_role_edit_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'role.replace' THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$"
        } else {
            "CREATE FUNCTION public.test_reject_role_edit_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.status = 'completed' THEN RAISE EXCEPTION 'test receipt failure'; END IF; RETURN NEW; END $$"
        };
        execute_global(&f.admin, function, &[]).await?;
        let trigger = if audit {
            "CREATE TRIGGER test_reject_role_edit_audit BEFORE INSERT ON console_organization_audit_events FOR EACH ROW EXECUTE FUNCTION public.test_reject_role_edit_audit()"
        } else {
            "CREATE TRIGGER test_reject_role_edit_audit BEFORE UPDATE ON console_organization_operations FOR EACH ROW EXECUTE FUNCTION public.test_reject_role_edit_audit()"
        };
        execute_global(&f.admin, trigger, &[]).await?;
        let operation = key();
        let response = replace(
            f,
            &f.browser,
            role,
            &version,
            &operation,
            &json!({"name":"Rollback edit","permissions":["organization.parameters.write"]}),
            None,
        )
        .await;
        execute_global(
            &f.admin,
            if audit {
                "DROP TRIGGER test_reject_role_edit_audit ON console_organization_audit_events"
            } else {
                "DROP TRIGGER test_reject_role_edit_audit ON console_organization_operations"
            },
            &[],
        )
        .await?;
        execute_global(
            &f.admin,
            "DROP FUNCTION public.test_reject_role_edit_audit()",
            &[],
        )
        .await?;
        http::expect(&response?, 503, None)?;
        let after = context(f, &f.browser, role).await?;
        ensure!(
            etag(&after)? == version && after.body == before.body,
            "failed audit left changed role"
        );
        ensure!(
            super::support::count(f, "operations", &operation).await? == 0
                && super::support::count(f, "audit", &operation).await? == 0,
            "failed edit left a receipt or audit"
        );
    }
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let role = super::role_edit::new_role(f, "Access role").await?;
    audit_read_scope(f).await?;
    boundaries(f, &role).await?;
    rollback(f, &role).await?;
    required_permissions(f, &role).await
}

async fn audit_read_scope(f: &OrganizationFixture) -> Result<()> {
    const READER: &str = "role-definition-audit-reader";
    let role = super::role_edit::new_role(f, "Audit history role").await?;
    execute_global(&f.admin,
        "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', false, 'organization')",
        &[READER]).await?;
    for permission in ["organization.audit.read", "organization.roles.read"] {
        execute_global(&f.admin,
            "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2",
            &[READER, permission]).await?;
    }
    let (browser, actor, _) = create_actor(f).await?;
    assign_only(f, &actor, READER).await?;
    let current = context(f, &f.browser, &role).await?;
    let operation = key();
    http::expect(
        &replace(
            f,
            &f.browser,
            &role,
            &etag(&current)?,
            &operation,
            &json!({"name":"Audit read role", "permissions":["organization.parameters.write"]}),
            None,
        )
        .await?,
        200,
        None,
    )?;
    let path = format!("{}?operation_id={operation}", super::support::audit(f));
    let shown = browser.get(&f.router, &path).await?;
    http::expect(&shown, 200, None)?;
    ensure!(
        shown.body["items"][0]["role_definition_change"]["before"]
            == json!(["organization.parameters.read"])
            && shown.body["items"][0]["role_definition_change"]["after"]
                == json!(["organization.parameters.write"]),
        "read-only actor cannot see role definition history"
    );
    // A historical event cannot disclose details for a currently invisible target.
    execute_global(&f.admin,
        "UPDATE console_organization_audit_events SET target_id = 'missing-role' WHERE operation_id = $1",
        &[&operation]).await?;
    let hidden = browser.get(&f.router, &path).await?;
    http::expect(&hidden, 200, None)?;
    ensure!(
        hidden.body["items"][0]
            .get("role_definition_change")
            .is_none(),
        "invisible role disclosed definition history"
    );
    execute_global(
        &f.admin,
        "UPDATE console_organization_audit_events SET target_id = $2 WHERE operation_id = $1",
        &[&operation, &role],
    )
    .await?;
    check_definition_constraints(f, &operation).await?;
    execute_global(&f.admin,
        "UPDATE console_organization_audit_events SET role_definition_before = ARRAY['retired.permission'], role_definition_after = ARRAY[]::text[] WHERE operation_id = $1",
        &[&operation]).await?;
    let historical = browser.get(&f.router, &path).await?;
    http::expect(&historical, 200, None)?;
    ensure!(
        historical.body["items"][0]["role_definition_change"]
            == json!({"before":["retired.permission"],"after":[]}),
        "historical permission names or empty sets were changed"
    );
    execute_global(&f.admin,
        "UPDATE console_organization_audit_events SET role_definition_before = NULL, role_definition_after = NULL WHERE operation_id = $1",
        &[&operation]).await?;
    let legacy = browser.get(&f.router, &path).await?;
    http::expect(&legacy, 200, None)?;
    ensure!(
        legacy.body["items"][0]
            .get("role_definition_change")
            .is_none(),
        "legacy event acquired definition history"
    );
    for permission in ["organization.roles.read", "organization.audit.read"] {
        let sql = "DELETE FROM role_permissions WHERE role_id = $1 AND permission_id IN (SELECT id FROM permissions WHERE name = $2)";
        execute_global(&f.admin, sql, &[READER, permission]).await?;
        let reply = browser.get(&f.router, &path).await?;
        if permission == "organization.audit.read" {
            http::expect(&reply, 403, Some("permission_denied"))?;
        } else {
            http::expect(&reply, 200, None)?;
            ensure!(
                reply.body["items"].as_array().is_some_and(Vec::is_empty),
                "role audit remained visible after revocation"
            );
        }
        execute_global(&f.admin,
            "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2",
            &[READER, permission]).await?;
    }
    for org in [&f.same_tenant, &f.foreign_tenant] {
        let other = format!("/api/v1/organizations/{org}/audit-events?operation_id={operation}");
        http::expect(
            &browser.get(&f.router, &other).await?,
            404,
            Some("not_found"),
        )?;
    }
    Ok(())
}

async fn check_definition_constraints(f: &OrganizationFixture, operation: &str) -> Result<()> {
    for change in [
        "role_definition_before = NULL",
        "action = 'role.create'",
        "result = 'failed'",
    ] {
        let mut tx = f.admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let query = format!(
            "UPDATE console_organization_audit_events SET {change} WHERE operation_id = $1"
        );
        let error = sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(operation)
            .execute(&mut *tx)
            .await
            .expect_err("invalid definition history was accepted");
        ensure!(
            error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
            "unexpected definition constraint error"
        );
        tx.rollback().await?;
    }
    Ok(())
}
