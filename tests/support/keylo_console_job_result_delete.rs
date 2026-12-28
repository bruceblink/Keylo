//! Exercise export result removal, permissions, receipts and rollback on PostgreSQL.

use super::{business::BusinessFixture, business_mfa, fixture, http, jobs as j};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{db, keylo_console::dictionary_job_worker};
use serde_json::json;
use sqlx::PgPool;

const DELETE: &str = "organization.dictionary_job_results.delete";
const READ: &str = "organization.dictionaries.read";
const EXPORT: &str = "organization.dictionaries.export";

async fn remove(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<http::Reply> {
    let (status, headers, bytes) = browser
        .write_raw(
            &f.org.router,
            Method::DELETE,
            &format!("{path}/result"),
            String::new(),
            "application/json",
            headers,
        )
        .await?;
    Ok(http::Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes)?,
    })
}

async fn detail(f: &BusinessFixture, path: &str) -> Result<http::Reply> {
    j::read(f, &f.org.browser, path).await
}

fn etag(reply: &http::Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|h| h.to_str().ok())
        .filter(|v| v.len() == 66)
        .context("missing strong job ETag")
}

async fn export(
    f: &BusinessFixture,
    runtime: &PgPool,
    code: &str,
    version: &str,
) -> Result<String> {
    let reply = j::submit(f, &f.org.browser, &j::request(code), &j::key(), version).await?;
    http::expect(&reply, 202, None)?;
    let id = j::id(&reply)?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "export was not processed"
    );
    let path = format!("{}/{id}", j::base(f));
    let view = detail(f, &path).await?;
    http::expect(&view, 200, None)?;
    ensure!(
        view.body["status"] == "succeeded" && view.body.get("result_deleted_at").is_none(),
        "unexpected export state"
    );
    Ok(path)
}

async fn permission(admin: &PgPool, role: &str, name: &str, enable: bool) -> Result<()> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let sql = if enable {
        "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2 ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1 AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    sqlx::query(sql)
        .bind(role)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn stored(
    admin: &PgPool,
    id: &str,
) -> Result<(String, i32, bool, bool, chrono::DateTime<chrono::Utc>)> {
    Ok(sqlx::query_as("SELECT status, attempt_count, content IS NOT NULL, result_deleted_at IS NOT NULL, updated_at FROM console_dictionary_jobs WHERE id = $1")
        .bind(id).fetch_one(admin).await?)
}

async fn health(f: &BusinessFixture) -> Result<serde_json::Value> {
    let path = format!(
        "/api/v1/organizations/{}/dashboard/dictionary-job-health",
        f.org.organization
    );
    let reply = j::read(f, &f.org.browser, &path).await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body["current"].clone())
}

pub(crate) async fn lifecycle(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let migration = include_str!(
        "../../migrations/20261228090000_add_console_dictionary_job_result_deletion.sql"
    );
    sqlx::raw_sql(migration).execute(admin).await?;
    sqlx::raw_sql(migration).execute(admin).await?;
    let version = j::create_dictionary(f, "retained_result").await?;
    let path = export(f, runtime, "retained_result", &version).await?;
    let id = path.rsplit('/').next().context("missing job ID")?;
    let view = detail(f, &path).await?;
    let version_tag = etag(&view)?;
    let operation = j::key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", version_tag),
    ];
    let before = stored(admin, id).await?;
    ensure!(before.2 && !before.3, "export payload missing");
    let initial_health = health(f).await?;
    check_preconditions(f, admin, &path, &headers).await?;
    check_atomicity(f, admin, &path, &headers, id, &before).await?;
    check_owner(f, admin, &path, &headers).await?;
    check_completion(f, admin, &path, &headers, id, &before).await?;
    ensure!(
        health(f).await? == initial_health,
        "removal changed job health counts"
    );
    check_receipt(f, admin, &operation, id, &path, &headers).await?;
    check_not_ready(f, runtime, &version).await?;
    check_race(f, runtime, &version).await
}

async fn check_preconditions(
    f: &BusinessFixture,
    admin: &PgPool,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<()> {
    http::expect(
        &remove(f, &f.org.browser, path, &[("idempotency-key", &j::key())]).await?,
        428,
        Some("version_required"),
    )?;
    http::expect(
        &remove(
            f,
            &f.org.browser,
            path,
            &[
                ("idempotency-key", &j::key()),
                ("if-match", &format!("\"{}\"", "0".repeat(64))),
            ],
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    let body = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::DELETE,
            &format!("{path}/result"),
            &json!({}),
            headers,
        )
        .await?;
    http::expect(&body, 400, Some("validation_failed"))?;
    http::expect(
        &remove(f, &f.member, path, headers).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &remove(f, &f.foreign, path, headers).await?,
        404,
        Some("not_found"),
    )?;
    for p in [DELETE, READ, EXPORT] {
        permission(admin, fixture::ADMIN_ROLE, p, false).await?;
        http::expect(
            &remove(f, &f.org.browser, path, headers).await?,
            403,
            Some("permission_denied"),
        )?;
        permission(admin, fixture::ADMIN_ROLE, p, true).await?;
    }
    Ok(())
}

async fn check_completion(
    f: &BusinessFixture,
    admin: &PgPool,
    path: &str,
    headers: &[(&str, &str)],
    id: &str,
    before: &(String, i32, bool, bool, chrono::DateTime<chrono::Utc>),
) -> Result<()> {
    let version_tag = headers
        .iter()
        .find(|(key, _)| *key == "if-match")
        .unwrap()
        .1;
    let (first, replay) = tokio::join!(
        remove(f, &f.org.browser, path, headers),
        remove(f, &f.org.browser, path, headers)
    );
    let (first, replay) = (first?, replay?);
    http::expect(&first, 200, None)?;
    http::expect(&replay, 200, None)?;
    ensure!(
        first.body == replay.body
            && first.body["id"] == id
            && first.body["result_deleted_at"]
                .as_str()
                .is_some_and(|v| v.ends_with('Z')),
        "incorrect deletion replay"
    );
    let after = stored(admin, id).await?;
    ensure!(
        after.0 == before.0 && after.1 == before.1 && !after.2 && after.3 && after.4 == before.4,
        "job history changed or content retained"
    );
    let removed = detail(f, path).await?;
    http::expect(&removed, 200, None)?;
    ensure!(
        etag(&removed)? != version_tag
            && removed.body["result_deleted_at"] == first.body["result_deleted_at"]
            && removed.body["status"] == "succeeded",
        "incorrect removed job view"
    );
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        410,
        Some("job_result_removed"),
    )?;
    let page = j::read(f, &f.org.browser, &j::base(f)).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|job| job["id"] == id
                && job["result_deleted_at"] == first.body["result_deleted_at"])),
        "removed result missing from job list"
    );
    http::expect(
        &remove(
            f,
            &f.org.browser,
            path,
            &[("idempotency-key", &j::key()), ("if-match", version_tag)],
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &remove(
            f,
            &f.org.browser,
            path,
            &[
                ("idempotency-key", &j::key()),
                ("if-match", etag(&removed)?),
            ],
        )
        .await?,
        410,
        Some("job_result_removed"),
    )?;
    Ok(())
}

async fn check_atomicity(
    f: &BusinessFixture,
    admin: &PgPool,
    path: &str,
    headers: &[(&str, &str)],
    id: &str,
    before: &(String, i32, bool, bool, chrono::DateTime<chrono::Utc>),
) -> Result<()> {
    sqlx::raw_sql("CREATE FUNCTION test_job_result_delete_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_job_result_delete_failure BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW WHEN (NEW.action = 'job.result.delete') EXECUTE FUNCTION test_job_result_delete_failure();")
        .execute(admin).await?;
    http::expect(
        &remove(f, &f.org.browser, path, headers).await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(
        &stored(admin, id).await? == before,
        "failed audit removed or changed export"
    );
    let operation = headers
        .iter()
        .find(|(name, _)| *name == "idempotency-key")
        .unwrap()
        .1;
    http::expect(
        &j::read(
            f,
            &f.org.browser,
            &format!("/api/v1/operations/{operation}"),
        )
        .await?,
        404,
        Some("not_found"),
    )?;
    let (_, _, bytes) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{path}/result"), &[])
        .await?;
    ensure!(!bytes.is_empty(), "failed audit removed export");
    sqlx::raw_sql(
        "DROP TRIGGER test_job_result_delete_failure ON console_organization_audit_events;
        DROP FUNCTION test_job_result_delete_failure();",
    )
    .execute(admin)
    .await?;
    Ok(())
}

async fn check_owner(
    f: &BusinessFixture,
    admin: &PgPool,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<()> {
    for p in [DELETE, READ, EXPORT] {
        permission(admin, fixture::MEMBER_ROLE, p, true).await?;
    }
    http::expect(
        &remove(f, &f.member, path, headers).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &j::read(f, &f.member, &format!("{path}/result")).await?,
        404,
        Some("not_found"),
    )?;
    for p in [DELETE, READ, EXPORT] {
        permission(admin, fixture::MEMBER_ROLE, p, false).await?;
    }
    Ok(())
}

async fn check_receipt(
    f: &BusinessFixture,
    admin: &PgPool,
    operation: &str,
    id: &str,
    job: &str,
    headers: &[(&str, &str)],
) -> Result<()> {
    let path = format!("/api/v1/operations/{operation}");
    let receipt = j::read(f, &f.org.browser, &path).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed" && receipt.body["resource_id"] == id,
        "incorrect receipt"
    );
    let audit = j::read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?operation_id={operation}",
            f.org.organization
        ),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "job.result.delete"
            && events[0]["target_id"] == id
            && events[0]["target_type"] == "job",
        "incorrect deletion audit"
    );
    for p in [DELETE, READ, EXPORT] {
        permission(admin, fixture::ADMIN_ROLE, p, false).await?;
        http::expect(
            &j::read(f, &f.org.browser, &path).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &remove(f, &f.org.browser, job, headers).await?,
            403,
            Some("permission_denied"),
        )?;
        permission(admin, fixture::ADMIN_ROLE, p, true).await?;
    }
    Ok(())
}

#[path = "keylo_console_job_result_delete_mfa.rs"]
mod mfa;
pub(crate) use mfa::step_up;

async fn check_not_ready(f: &BusinessFixture, _runtime: &PgPool, version: &str) -> Result<()> {
    let submitted = j::submit(
        f,
        &f.org.browser,
        &j::request("retained_result"),
        &j::key(),
        version,
    )
    .await?;
    http::expect(&submitted, 202, None)?;
    let id = j::id(&submitted)?;
    let path = format!("{}/{id}", j::base(f));
    let view = detail(f, &path).await?;
    http::expect(&view, 200, None)?;
    http::expect(
        &remove(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &j::key()), ("if-match", etag(&view)?)],
        )
        .await?,
        409,
        Some("job_result_unavailable"),
    )?;
    http::expect(
        &j::cancel(f, &f.org.browser, id, &j::key()).await?,
        200,
        None,
    )?;
    let cancelled = detail(f, &path).await?;
    http::expect(
        &remove(
            f,
            &f.org.browser,
            &path,
            &[
                ("idempotency-key", &j::key()),
                ("if-match", etag(&cancelled)?),
            ],
        )
        .await?,
        409,
        Some("job_result_unavailable"),
    )?;

    // An import has a separate file reference and can never be cleared by this endpoint.
    let csv = b"dictionary_code,dictionary_name,dictionary_enabled,dictionary_public,position,value,label,enabled,is_public\r\n\"retained_result\",\"Example\",true,false,,,,,\r\n";
    let upload = f.org.browser.write_with_headers(&f.org.router, Method::POST,
        &format!("/api/v1/organizations/{}/files", f.org.organization),
        &json!({"name":"dictionary.csv","media_type":"text/csv","content_base64":STANDARD.encode(csv)}),
        &[("idempotency-key", &j::key())]).await?;
    http::expect(&upload, 201, None)?;
    let file = upload.body["id"]
        .as_str()
        .context("missing uploaded file")?
        .to_owned();
    let reply = j::submit(
        f,
        &f.org.browser,
        &json!({"kind":"dictionary_csv_import","dictionary_code":"retained_result","file_id":file,"confirmed":true}),
        &j::key(),
        version,
    )
    .await?;
    http::expect(&reply, 202, None)?;
    let import_id = j::id(&reply)?;
    let path = format!("{}/{import_id}", j::base(f));
    let view = detail(f, &path).await?;
    http::expect(&view, 200, None)?;
    http::expect(
        &remove(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &j::key()), ("if-match", etag(&view)?)],
        )
        .await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &j::cancel(f, &f.org.browser, import_id, &j::key()).await?,
        200,
        None,
    )?;
    ensure!(
        view.body["file_id"] == file,
        "import file reference changed"
    );
    Ok(())
}

async fn check_race(f: &BusinessFixture, runtime: &PgPool, version: &str) -> Result<()> {
    let path = export(f, runtime, "retained_result", version).await?;
    let view = detail(f, &path).await?;
    let a = j::key();
    let b = j::key();
    let h1 = [("idempotency-key", a.as_str()), ("if-match", etag(&view)?)];
    let h2 = [("idempotency-key", b.as_str()), ("if-match", etag(&view)?)];
    let (one, two) = tokio::join!(
        remove(f, &f.org.browser, &path, &h1),
        remove(f, &f.org.browser, &path, &h2)
    );
    let (one, two) = (one?, two?);
    let (success, stale) = if one.status.as_u16() == 200 {
        (one, two)
    } else {
        (two, one)
    };
    http::expect(&success, 200, None)?;
    http::expect(&stale, 412, Some("version_conflict"))
}
