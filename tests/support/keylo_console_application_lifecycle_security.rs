//! Verify live permissions, organization isolation and atomic failure handling.

use super::{
    fixture::{self, OrganizationFixture},
    http::{self, Browser},
    requests::{count, create_body, etag, get, key, path, update_body, write},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const ROLE: &str = "application-lifecycle-limited";
const READ: &str = "organization.applications.read";
const WRITE: &str = "organization.applications.write";

async fn execute(f: &OrganizationFixture, sql: &'static str, args: &[&str]) -> Result<u64> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let rows = query.execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(rows)
}

async fn permission(f: &OrganizationFixture, name: &str, grant: bool) -> Result<()> {
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    ensure!(
        execute(f, sql, &[ROLE, name]).await? == 1,
        "missing permission"
    );
    Ok(())
}

async fn limited_browser(f: &OrganizationFixture) -> Result<Browser> {
    execute(
        f,
        "INSERT INTO roles (id, name, assignable_to, system, scope)
        VALUES ($1, $1, 'user', false, 'organization')",
        &[ROLE],
    )
    .await?;
    let username = format!("application-actor-{}", key());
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
    let principal = fixture::principal(&f.admin, &user.id).await?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &principal, ROLE, None).await?;
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    Browser::from_reply(&login)
}

async fn permissions(f: &OrganizationFixture) -> Result<()> {
    let browser = limited_browser(f).await?;
    let base = path(&f.organization, None);
    let operation = key();
    let input = create_body("permission-test");
    let denied = |reply: &http::Reply| http::expect(reply, 403, Some("permission_denied"));
    denied(&write(f, &browser, &base, &operation, None, &input).await?)?;
    permission(f, READ, true).await?;
    http::expect(&browser.get(&f.router, &base).await?, 200, None)?;
    denied(&write(f, &browser, &base, &operation, None, &input).await?)?;
    permission(f, READ, false).await?;
    permission(f, WRITE, true).await?;
    denied(&write(f, &browser, &base, &operation, None, &input).await?)?;
    ensure!(
        count(f, false, &operation).await? == 0,
        "denied write claimed operation"
    );
    permission(f, READ, true).await?;
    let created = write(f, &browser, &base, &operation, None, &input).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing application ID")?;
    let target = path(&f.organization, Some(id));
    http::expect(&browser.get(&f.router, &target).await?, 200, None)?;
    let receipt = format!("/api/v1/operations/{operation}");
    http::expect(&browser.get(&f.router, &receipt).await?, 200, None)?;
    http::expect(&f.browser.get(&f.router, &receipt).await?, 404, None)?;
    permission(f, WRITE, false).await?;
    denied(&browser.get(&f.router, &target).await?)?;
    denied(&browser.get(&f.router, &receipt).await?)?;
    denied(&write(f, &browser, &base, &operation, None, &input).await?)?;
    denied(
        &write(
            f,
            &browser,
            &target,
            &key(),
            Some(&etag(&created)?),
            &update_body("Denied"),
        )
        .await?,
    )?;
    permission(f, WRITE, true).await?;
    permission(f, READ, false).await?;
    denied(&browser.get(&f.router, &target).await?)?;
    denied(&browser.get(&f.router, &receipt).await?)?;
    permission(f, READ, true).await
}

pub(crate) async fn boundaries(f: &OrganizationFixture) -> Result<()> {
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
    let other = Browser::from_reply(&selected)?;
    let created = write(
        f,
        &other,
        &path(&f.same_tenant, None),
        &key(),
        None,
        &create_body("other"),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing other application ID")?;
    let local = path(&f.organization, Some(id));
    http::expect(
        &http::anonymous_get(&f.router, &local).await?,
        401,
        Some("unauthenticated"),
    )?;
    for org in [&f.same_tenant, &f.foreign_tenant] {
        http::expect(
            &f.browser.get(&f.router, &path(org, None)).await?,
            404,
            None,
        )?;
        http::expect(
            &write(
                f,
                &f.browser,
                &path(org, None),
                &key(),
                None,
                &create_body("blocked"),
            )
            .await?,
            404,
            None,
        )?;
    }
    http::expect(&f.browser.get(&f.router, &local).await?, 404, None)?;
    http::expect(
        &write(
            f,
            &f.browser,
            &local,
            &key(),
            Some(&etag(&created)?),
            &update_body("Blocked"),
        )
        .await?,
        404,
        None,
    )?;
    let denied = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &local,
            &update_body("Blocked"),
            &[
                ("if-match", &etag(&created)?),
                ("idempotency-key", &key()),
                ("x-csrf-token", "invalid"),
            ],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))?;
    permissions(f).await
}

pub(crate) async fn rollback(f: &OrganizationFixture) -> Result<()> {
    let created = write(
        f,
        &f.browser,
        &path(&f.organization, None),
        &key(),
        None,
        &create_body("rollback"),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing application ID")?;
    let target = path(&f.organization, Some(id));
    let version = etag(&created)?;
    for audit in [true, false] {
        let sql = if audit {
            "CREATE FUNCTION public.reject_app_test() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.action = 'application.replace' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$"
        } else {
            "CREATE FUNCTION public.reject_app_test() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.status = 'completed' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$"
        };
        execute(f, sql, &[]).await?;
        let trigger = if audit {
            "CREATE TRIGGER reject_app_test BEFORE INSERT ON console_organization_audit_events
             FOR EACH ROW EXECUTE FUNCTION public.reject_app_test()"
        } else {
            "CREATE TRIGGER reject_app_test BEFORE UPDATE ON console_organization_operations
             FOR EACH ROW EXECUTE FUNCTION public.reject_app_test()"
        };
        execute(f, trigger, &[]).await?;
        let op = key();
        let result = write(
            f,
            &f.browser,
            &target,
            &op,
            Some(&version),
            &update_body("Rollback"),
        )
        .await;
        let drop_trigger = if audit {
            "DROP TRIGGER reject_app_test ON console_organization_audit_events"
        } else {
            "DROP TRIGGER reject_app_test ON console_organization_operations"
        };
        execute(f, drop_trigger, &[]).await?;
        execute(f, "DROP FUNCTION public.reject_app_test()", &[]).await?;
        http::expect(&result?, 503, None)?;
        let current = get(f, id).await?;
        http::expect(&current, 200, None)?;
        ensure!(
            current.body == created.body
                && etag(&current)? == version
                && count(f, false, &op).await? == 0
                && count(f, true, &op).await? == 0,
            "failed transaction left changes"
        );
    }
    Ok(())
}
