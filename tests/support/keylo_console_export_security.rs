//! Verify live permissions, ownership and source version before exporting.

use super::{business::BusinessFixture, http, jobs as j};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{db, keylo_console::dictionary_job_worker};
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check_catalog(f: &BusinessFixture) -> Result<()> {
    let path = format!("{}/catalog", j::base(f));
    let response = j::read(f, &f.org.browser, &path).await?;
    http::expect(&response, 200, None)?;
    ensure!(response.headers["cache-control"] == "no-store");
    ensure!(
        response.body
            == json!({
                "dictionary_csv_export": {
                    "can_create": true, "can_delete_result": true, "result_retention": "manual_cleanup"
                },
                "dictionary_csv_import": {"can_create": true, "result_retention": "no_export_result"}
            })
    );
    http::expect(
        &http::anonymous_get(&f.org.router, &path).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [&f.foreign, &f.org.unselected] {
        http::expect(&j::read(f, browser, &path).await?, 404, Some("not_found"))?;
    }
    http::expect(
        &j::read(
            f,
            &f.org.browser,
            &format!("{path}?kind=dictionary_csv_export"),
        )
        .await?,
        400,
        Some("validation_failed"),
    )?;
    http::expect(
        &j::read(f, &f.member, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    let export = "organization.dictionaries.export";
    let role = super::fixture::MEMBER_ROLE;
    set_permission(f, role, export, true).await?;
    let response = j::read(f, &f.member, &path).await?;
    http::expect(&response, 200, None)?;
    ensure!(
        response.body
            == json!({"dictionary_csv_export": {
                "can_create": false, "can_delete_result": false, "result_retention": "manual_cleanup"
            }})
    );
    set_permission(f, role, export, false).await?;
    http::expect(
        &j::read(f, &f.member, &path).await?,
        403,
        Some("permission_denied"),
    )
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let version = j::create_dictionary(f, "export_security").await?;
    let body = j::request("export_security");
    let created = j::submit(f, &f.org.browser, &body, &j::key(), &version).await?;
    http::expect(&created, 202, None)?;
    let id = j::id(&created)?;
    let path = format!("{}/{id}", j::base(f));
    http::expect(
        &j::read(f, &f.member, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    for browser in [
        &f.foreign,
        &f.platform,
        &f.internal_without_role,
        &f.org.unselected,
    ] {
        http::expect(&j::read(f, browser, &path).await?, 404, Some("not_found"))?;
    }
    let platform_session = j::read(f, &f.platform, "/api/v1/session").await?;
    http::expect(&platform_session, 200, None)?;
    ensure!(
        platform_session.body["user"]["id"] == f.platform_user,
        "incorrect platform actor"
    );
    http::expect(
        &http::anonymous_get(&f.org.router, &path).await?,
        401,
        Some("unauthenticated"),
    )?;
    check_members(f).await?;
    check_owner(f, &path).await?;
    check_rls(f, runtime).await?;
    check_revocation(f, &path)
        .await
        .context("verify revoked export permissions")?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "no job to recover"
    );
    let failed = j::read(f, &f.org.browser, &path).await?;
    http::expect(&failed, 200, None).context("read failed job after worker revocation")?;
    ensure!(
        failed.body["status"] == "failed" && failed.body["error_code"] == "permission_denied",
        "revoked worker published"
    );
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        403,
        Some("permission_denied"),
    )
    .context("download must require current dictionary read permission")?;
    set_permission(
        f,
        super::fixture::ADMIN_ROLE,
        "organization.dictionaries.read",
        true,
    )
    .await
    .context("restore dictionary read permission")?;
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        409,
        Some("job_result_unavailable"),
    )
    .context("failed job must not have a result after permission restoration")?;
    check_source_change(f, &version, runtime)
        .await
        .context("verify changed source version")
}

async fn check_members(f: &BusinessFixture) -> Result<()> {
    let members = j::read(f, &f.org.browser, &f.org.members_path()).await?;
    http::expect(&members, 200, None)?;
    let items = members.body["items"]
        .as_array()
        .context("missing members")?;
    ensure!(
        items
            .iter()
            .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && items
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !items.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect member scope"
    );
    http::expect(
        &j::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &j::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )
}

async fn set_permission(
    f: &BusinessFixture,
    role: &str,
    permission: &str,
    enabled: bool,
) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let sql = if enabled {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2 ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    sqlx::query(sql)
        .bind(role)
        .bind(permission)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn check_owner(f: &BusinessFixture, path: &str) -> Result<()> {
    for permission in [
        "organization.dictionaries.export",
        "organization.dictionaries.read",
    ] {
        set_permission(f, super::fixture::MEMBER_ROLE, permission, true).await?;
    }
    let page = j::read(f, &f.member, &j::base(f)).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["pagination"]["total"] == 0,
        "another actor's jobs appeared"
    );
    http::expect(&j::read(f, &f.member, path).await?, 404, Some("not_found"))?;
    http::expect(
        &j::read(f, &f.member, &format!("{path}/result")).await?,
        404,
        Some("not_found"),
    )?;
    let id = path.rsplit('/').next().context("missing job ID")?;
    http::expect(
        &j::cancel(f, &f.member, id, &j::key()).await?,
        404,
        Some("not_found"),
    )?;
    for permission in [
        "organization.dictionaries.export",
        "organization.dictionaries.read",
    ] {
        set_permission(f, super::fixture::MEMBER_ROLE, permission, false).await?;
    }
    Ok(())
}

async fn check_rls(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_jobs")
        .fetch_one(&mut *tx)
        .await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.same_tenant).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.same_tenant)
        .execute(&mut *tx)
        .await?;
    let other: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_jobs")
        .fetch_one(&mut *tx)
        .await?;
    tx.rollback().await?;
    ensure!(count == 0 && other == 0, "job RLS exposed another scope");
    Ok(())
}

async fn check_revocation(f: &BusinessFixture, path: &str) -> Result<()> {
    let role = super::fixture::ADMIN_ROLE;
    set_permission(f, role, "organization.dictionaries.read", false).await?;
    http::expect(&j::read(f, &f.org.browser, path).await?, 200, None)
        .context("job metadata remains readable with export permission")?;
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        403,
        Some("permission_denied"),
    )
    .context("download requires dictionary read permission")?;
    set_permission(f, role, "organization.dictionaries.export", false).await?;
    http::expect(
        &j::read(f, &f.org.browser, path).await?,
        404,
        Some("not_found"),
    )
    .context("export job is invisible with import permission only")?;
    let id = path.rsplit('/').next().context("missing job ID")?;
    http::expect(
        &j::cancel(f, &f.org.browser, id, &j::key()).await?,
        404,
        Some("not_found"),
    )
    .context("cannot cancel an invisible export job")?;
    let page = j::read(f, &f.org.browser, &j::base(f)).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        !page.body["items"]
            .as_array()
            .context("missing job items")?
            .iter()
            .any(|job| job["id"] == id),
        "unauthorized export job was listed"
    );
    set_permission(f, role, "organization.dictionaries.import", false).await?;
    http::expect(
        &j::read(f, &f.org.browser, path).await?,
        403,
        Some("permission_denied"),
    )
    .context("job metadata requires at least one job permission")?;
    http::expect(
        &j::cancel(f, &f.org.browser, id, &j::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    set_permission(f, role, "organization.dictionaries.import", true).await?;
    set_permission(f, role, "organization.dictionaries.export", true).await?;
    // Leave read revoked until after the worker has observed the new permission state.
    Ok(())
}

async fn check_source_change(f: &BusinessFixture, old: &str, runtime: &PgPool) -> Result<()> {
    let body = j::request("export_security");
    let created = j::submit(f, &f.org.browser, &body, &j::key(), old).await?;
    http::expect(&created, 202, None)?;
    let path = format!("{}/{}", j::base(f), j::id(&created)?);
    let dictionary = format!(
        "/api/v1/organizations/{}/dictionaries/export_security",
        f.org.organization
    );
    let mut updated = j::dictionary("export_security");
    updated["name"] = json!("Changed");
    let response = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &dictionary,
            &updated,
            &[("idempotency-key", &j::key()), ("if-match", old)],
        )
        .await?;
    http::expect(&response, 200, None)?;
    let stale = j::submit(f, &f.org.browser, &body, &j::key(), old).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "no changed-source job"
    );
    let failed = j::read(f, &f.org.browser, &path).await?;
    http::expect(&failed, 200, None)?;
    ensure!(
        failed.body["status"] == "failed" && failed.body["error_code"] == "source_changed",
        "changed source was exported"
    );
    Ok(())
}
