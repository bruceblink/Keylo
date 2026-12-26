//! Check import authorization, stale versions and transaction rollback.

use super::{
    business::BusinessFixture,
    business_mfa,
    http::{self, Browser},
    imports as i, jobs as j,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{db, keylo_console::dictionary_job_worker};
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    check_actors(f).await?;
    let code = "import_security";
    let version = j::create_dictionary(f, code).await?;
    let csv = i::export(f, runtime, code, &version).await?;
    let file = i::upload(f, &f.org.browser, &f.org.organization, &csv).await?;
    let invalid = i::upload(f, &f.org.browser, &f.org.organization, b"invalid,csv\n").await?;
    let before = i::dictionary(f, code).await?;
    http::expect(
        &i::preview(f, &f.org.browser, &invalid, code, &version).await?,
        422,
        Some("invalid_import_file"),
    )?;
    http::expect(
        &j::submit(
            f,
            &f.org.browser,
            &i::request(&invalid, code),
            &j::key(),
            &version,
        )
        .await?,
        422,
        Some("invalid_import_file"),
    )?;
    http::expect(
        &i::preview(
            f,
            &f.org.browser,
            &file,
            code,
            "\"0000000000000000000000000000000000000000000000000000000000000000\"",
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    let after = i::dictionary(f, code).await?;
    ensure!(before == after, "invalid preview wrote dictionary");
    let selection = f
        .org
        .unselected
        .write(
            &f.org.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.org.same_tenant}),
        )
        .await?;
    http::expect(&selection, 200, None)?;
    let other = Browser::from_reply(&selection)?;
    let foreign_file = i::upload(f, &other, &f.org.same_tenant, &csv).await?;
    http::expect(
        &i::preview(f, &f.org.browser, &foreign_file, code, &version).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &i::preview(f, &f.member, &file, code, &version).await?,
        403,
        Some("permission_denied"),
    )?;
    check_revocation(f, admin, runtime, &file, code, &version).await?;
    step_up(f, &file, &csv, code, &version).await?;
    source_change(f, runtime, &file, code, &version).await
}

async fn check_actors(f: &BusinessFixture) -> Result<()> {
    for browser in [&f.platform, &f.internal_without_role, &f.foreign] {
        http::expect(
            &j::read(f, browser, &j::base(f)).await?,
            404,
            Some("not_found"),
        )?;
    }
    let session = j::read(f, &f.platform, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(
        session.body["user"]["id"] == f.platform_user,
        "unexpected platform account"
    );
    http::expect(
        &http::anonymous_get(&f.org.router, &j::base(f)).await?,
        401,
        Some("unauthenticated"),
    )?;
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

async fn check_rls(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let global: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_jobs")
        .fetch_one(&mut *tx)
        .await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.organization)
        .execute(&mut *tx)
        .await?;
    let own: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_jobs")
        .fetch_one(&mut *tx)
        .await?;
    let other: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_dictionary_jobs WHERE organization_id = $1",
    )
    .bind(&f.org.same_tenant)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(
        global == 0 && own > 0 && other == 0,
        "job RLS crossed organization scope"
    );
    Ok(())
}

async fn set_import_permission(admin: &PgPool, permission: &str, enabled: bool) -> Result<()> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let sql = if enabled {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'keylo-console-org-admin', id FROM permissions
         WHERE name = $1 ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-admin'
         AND permission_id IN (SELECT id FROM permissions WHERE name = $1)"
    };
    sqlx::query(sql).bind(permission).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn check_revocation(
    f: &BusinessFixture,
    admin: &PgPool,
    runtime: &PgPool,
    file: &str,
    code: &str,
    version: &str,
) -> Result<()> {
    let before = i::dictionary(f, code).await?;
    for permission in [
        "organization.dictionaries.import",
        "organization.dictionaries.read",
        "organization.dictionaries.write",
        "organization.files.read",
        "organization.files.download",
    ] {
        let job = j::submit(
            f,
            &f.org.browser,
            &i::request(file, code),
            &j::key(),
            version,
        )
        .await?;
        http::expect(&job, 202, None)?;
        let id = j::id(&job)?;
        check_rls(f, runtime).await?;
        set_import_permission(admin, permission, false).await?;
        if permission == "organization.dictionaries.import" {
            check_hidden_import(f, admin, id).await?;
        }
        http::expect(
            &i::preview(f, &f.org.browser, file, code, version).await?,
            403,
            Some("permission_denied"),
        )?;
        ensure!(
            dictionary_job_worker::run_once(runtime).await?,
            "revoked job not processed"
        );
        set_import_permission(admin, permission, true).await?;
        let status = j::read(f, &f.org.browser, &format!("{}/{id}", j::base(f))).await?;
        http::expect(&status, 200, None)?;
        ensure!(
            status.body["status"] == "failed"
                && status.body["error_code"] == "permission_denied"
                && status.body.get("applied_version").is_none(),
            "revoked import wrote a result"
        );
    }
    ensure!(
        i::dictionary(f, code).await? == before,
        "revoked import changed dictionary"
    );
    Ok(())
}

async fn check_hidden_import(f: &BusinessFixture, admin: &PgPool, id: &str) -> Result<()> {
    let path = format!("{}/{id}", j::base(f));
    http::expect(
        &j::read(f, &f.org.browser, &path).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &j::cancel(f, &f.org.browser, id, &j::key()).await?,
        404,
        Some("not_found"),
    )?;
    let page = j::read(f, &f.org.browser, &j::base(f)).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        !page.body["items"]
            .as_array()
            .context("missing job items")?
            .iter()
            .any(|job| job["id"] == id),
        "unauthorized import was listed"
    );
    set_import_permission(admin, "organization.dictionaries.export", false).await?;
    http::expect(
        &j::read(f, &f.org.browser, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    set_import_permission(admin, "organization.dictionaries.export", true).await
}

async fn step_up(
    f: &BusinessFixture,
    file: &str,
    csv: &[u8],
    code: &str,
    version: &str,
) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let key = j::key();
    let body = i::request(file, code);
    let required = j::submit(f, &browser, &body, &key, version).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code_value = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code_value}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing verification proof")?;
    let other_file = i::upload(f, &f.org.browser, &f.org.organization, csv).await?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", version),
        ("x-step-up-proof", proof),
    ];
    let changed = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &j::base(f),
            &i::request(&other_file, code),
            &headers,
        )
        .await?;
    http::expect(&changed, 403, Some("permission_denied"))?;
    let submitted = browser
        .write_with_headers(&f.org.router, Method::POST, &j::base(f), &body, &headers)
        .await?;
    http::expect(&submitted, 202, None)?;
    let cancelled = j::cancel(f, &browser, j::id(&submitted)?, &j::key()).await?;
    http::expect(&cancelled, 200, None)
}

async fn source_change(
    f: &BusinessFixture,
    runtime: &PgPool,
    file: &str,
    code: &str,
    version: &str,
) -> Result<()> {
    let job = j::submit(
        f,
        &f.org.browser,
        &i::request(file, code),
        &j::key(),
        version,
    )
    .await?;
    http::expect(&job, 202, None)?;
    let id = j::id(&job)?;
    let (mut changed, _) = i::dictionary(f, code).await?;
    changed["name"] = json!("Updated after submission");
    let updated = i::replace(f, code, &changed, version).await?;
    http::expect(
        &i::preview(f, &f.org.browser, file, code, version).await?,
        412,
        Some("version_conflict"),
    )?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "stale import not processed"
    );
    let status = j::read(f, &f.org.browser, &format!("{}/{id}", j::base(f))).await?;
    http::expect(&status, 200, None)?;
    ensure!(
        status.body["status"] == "failed" && status.body["error_code"] == "source_changed",
        "stale import did not report source change"
    );
    ensure!(
        i::dictionary(f, code).await? == (changed, updated),
        "stale import changed dictionary"
    );
    Ok(())
}

/// Force audit insertion to fail after the dictionary replacement in the worker transaction.
pub(crate) async fn rollback(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let code = "import_rollback";
    let version = j::create_dictionary(f, code).await?;
    let csv = i::export(f, runtime, code, &version).await?;
    let file = i::upload(f, &f.org.browser, &f.org.organization, &csv).await?;
    let (original, _) = i::dictionary(f, code).await?;
    let mut changed = original.clone();
    changed["name"] = json!("Changed before import");
    let version = i::replace(f, code, &changed, &version).await?;
    let job = j::submit(
        f,
        &f.org.browser,
        &i::request(&file, code),
        &j::key(),
        &version,
    )
    .await?;
    http::expect(&job, 202, None)?;
    let id = j::id(&job)?;
    sqlx::raw_sql("CREATE FUNCTION test_reject_dictionary_import() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.action = 'dictionary.import' THEN RAISE EXCEPTION 'test audit failure'; END IF;
        RETURN NEW; END $$;
        CREATE TRIGGER test_reject_dictionary_import BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_reject_dictionary_import();")
        .execute(admin).await?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await.is_err(),
        "audit failure was not propagated"
    );
    let (after, after_version) = i::dictionary(f, code).await?;
    ensure!(
        after == changed && after_version == version,
        "failed audit left a dictionary write"
    );
    let state: (String, Option<i64>) =
        sqlx::query_as("SELECT status, applied_version FROM console_dictionary_jobs WHERE id = $1")
            .bind(id)
            .fetch_one(admin)
            .await?;
    ensure!(
        state == ("running".into(), None),
        "failed import published a result"
    );
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_dictionary_import ON console_organization_audit_events;
        DROP FUNCTION test_reject_dictionary_import();",
    )
    .execute(admin)
    .await?;
    sqlx::query("UPDATE console_dictionary_jobs SET processing_until = clock_timestamp() - interval '1 second'
        WHERE id = $1").bind(id).execute(admin).await?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "recovered import did not finish"
    );
    let (after, _) = i::dictionary(f, code).await?;
    ensure!(
        after == original,
        "recovered import did not restore dictionary"
    );
    Ok(())
}
