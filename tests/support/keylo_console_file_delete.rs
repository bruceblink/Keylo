//! Exercise file deletion through the product router and a restricted database role.

use super::{business::BusinessFixture, business_mfa, http};
use anyhow::{ensure, Context, Result};
use axum::http::{header, Method};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

async fn upload(
    f: &BusinessFixture,
    browser: &http::Browser,
    csv: &str,
) -> Result<(String, String)> {
    let path = format!("/api/v1/organizations/{}/files", f.org.organization);
    let reply = browser.write_with_headers(
        &f.org.router, Method::POST, &path,
        &json!({"name":"test.csv","media_type":"text/csv","content_base64":STANDARD.encode(csv)}),
        &[("idempotency-key", &key())],
    ).await?;
    http::expect(&reply, 201, None)?;
    let id = reply.body["id"].as_str().context("missing file ID")?;
    let path = format!("{path}/{id}");
    let detail = browser.get(&f.org.router, &path).await?;
    http::expect(&detail, 200, None)?;
    let etag = detail
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .context("missing file ETag")?;
    ensure!(etag.len() == 66, "invalid file ETag");
    Ok((path, etag.to_owned()))
}

async fn delete(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<http::Reply> {
    let (status, headers, bytes) = browser
        .write_raw(
            &f.org.router,
            Method::DELETE,
            path,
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

async fn permission(pool: &PgPool, enabled: bool) -> Result<()> {
    let sql = if enabled {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'keylo-console-org-admin', id FROM permissions
         WHERE name = 'organization.files.delete' ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-admin'
         AND permission_id IN (SELECT id FROM permissions WHERE name = 'organization.files.delete')"
    };
    sqlx::query(sql).execute(pool).await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, admin: &PgPool) -> Result<()> {
    // Reapplying the migration must preserve the permission and audit constraints.
    let migration = include_str!("../../migrations/20261228070000_add_console_file_deletion.sql");
    sqlx::raw_sql(migration).execute(admin).await?;
    sqlx::raw_sql(migration).execute(admin).await?;
    let (path, etag) = upload(f, &f.org.browser, "synthetic").await?;
    let operation = key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", etag.as_str()),
    ];
    http::expect(
        &delete(f, &f.org.browser, &path, &[("idempotency-key", &operation)]).await?,
        428,
        Some("version_required"),
    )?;
    let stale = format!("\"{}\"", "0".repeat(64));
    http::expect(
        &delete(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &key()), ("if-match", &stale)],
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &delete(f, &f.member, &path, &headers).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &delete(f, &f.foreign, &path, &headers).await?,
        404,
        Some("not_found"),
    )?;
    permission(admin, false).await?;
    http::expect(
        &delete(f, &f.org.browser, &path, &headers).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(admin, true).await?;
    let (first, replay) = tokio::join!(
        delete(f, &f.org.browser, &path, &headers),
        delete(f, &f.org.browser, &path, &headers)
    );
    let (first, replay) = (first?, replay?);
    http::expect(&first, 200, None)?;
    http::expect(&replay, 200, None)?;
    let id = path.rsplit('/').next().context("missing file ID")?;
    ensure!(
        first.body == json!({"id":id,"deleted":true}) && first.body == replay.body,
        "incorrect deletion or replay"
    );
    http::expect(
        &f.org.browser.get(&f.org.router, &path).await?,
        404,
        Some("not_found"),
    )?;
    let (status, _, _) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{path}/content"), &[])
        .await?;
    ensure!(status.as_u16() == 404, "deleted file is downloadable");
    let receipt = f
        .org
        .browser
        .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == id
            && !receipt.body.to_string().contains("synthetic"),
        "incorrect delete receipt"
    );
    let audit = f
        .org
        .browser
        .get(
            &f.org.router,
            &format!(
                "/api/v1/organizations/{}/audit-events?operation_id={operation}",
                f.org.organization
            ),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing delete audit")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "file.delete"
            && events[0]["target_id"] == id
            && events[0]["target_type"] == "file",
        "incorrect delete audit"
    );
    permission(admin, false).await?;
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    permission(admin, true).await?;
    referenced(f).await?;
    step_up(f).await
}

async fn referenced(f: &BusinessFixture) -> Result<()> {
    let code = "delete_reference";
    let dictionaries = format!("/api/v1/organizations/{}/dictionaries", f.org.organization);
    let dict = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &dictionaries,
            &json!({"code":code,"name":"Example","enabled":true,"is_public":false,"items":[]}),
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&dict, 201, None)?;
    let version = dict
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .context("missing dictionary ETag")?;
    let csv = format!("dictionary_code,dictionary_name,dictionary_enabled,dictionary_public,position,value,label,enabled,is_public\r\n\"{code}\",\"Example\",true,false,,,,,\r\n");
    let (path, etag) = upload(f, &f.org.browser, &csv).await?;
    let file = path.rsplit('/').next().context("missing file ID")?;
    let jobs = format!("/api/v1/organizations/{}/jobs", f.org.organization);
    let input = json!({"kind":"dictionary_csv_import","dictionary_code":code,"file_id":file,"confirmed":true});
    let job_key = key();
    let job = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &jobs,
            &input,
            &[("idempotency-key", &job_key), ("if-match", version)],
        )
        .await?;
    http::expect(&job, 202, None)?;
    let delete_key = key();
    let headers = [
        ("idempotency-key", delete_key.as_str()),
        ("if-match", etag.as_str()),
    ];
    http::expect(
        &delete(f, &f.org.browser, &path, &headers).await?,
        409,
        Some("file_in_use"),
    )?;
    let job_id = job.body["id"].as_str().context("missing job ID")?;
    let cancelled = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &format!("{jobs}/{job_id}/cancellation"),
            &json!({}),
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&cancelled, 200, None)?;
    http::expect(
        &delete(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &key()), ("if-match", &etag)],
        )
        .await?,
        409,
        Some("file_in_use"),
    )?;

    // The same valid import and deletion may race. Exactly one may acquire the file.
    let (race_path, race_etag) = upload(f, &f.org.browser, &csv).await?;
    let race_file = race_path.rsplit('/').next().context("missing file ID")?;
    let race_input = json!({"kind":"dictionary_csv_import","dictionary_code":code,"file_id":race_file,"confirmed":true});
    let submit_key = key();
    let delete_key = key();
    let submit_headers = [
        ("idempotency-key", submit_key.as_str()),
        ("if-match", version),
    ];
    let delete_headers = [
        ("idempotency-key", delete_key.as_str()),
        ("if-match", race_etag.as_str()),
    ];
    let (submitted, removed) = tokio::join!(
        f.org.browser.write_with_headers(
            &f.org.router,
            Method::POST,
            &jobs,
            &race_input,
            &submit_headers
        ),
        delete(f, &f.org.browser, &race_path, &delete_headers)
    );
    let (submitted, removed) = (submitted?, removed?);
    match submitted.status.as_u16() {
        202 => http::expect(&removed, 409, Some("file_in_use"))?,
        404 => http::expect(&removed, 200, None)?,
        status => anyhow::bail!("unexpected import race status {status}"),
    }
    Ok(())
}

async fn step_up(f: &BusinessFixture) -> Result<()> {
    let (path, etag) = upload(f, &f.org.browser, "verified").await?;
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let operation = key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", etag.as_str()),
    ];
    let required = delete(f, &browser, &path, &headers).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let verification = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"].as_str().context("missing proof")?;
    let other_key = key();
    http::expect(
        &delete(
            f,
            &browser,
            &path,
            &[
                ("idempotency-key", &other_key),
                ("if-match", &etag),
                ("x-step-up-proof", proof),
            ],
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", etag.as_str()),
        ("x-step-up-proof", proof),
    ];
    let deleted = delete(f, &browser, &path, &headers).await?;
    http::expect(&deleted, 200, None)?;
    let replay = delete(f, &browser, &path, &headers).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        deleted.body == replay.body,
        "verified deletion replay changed"
    );
    Ok(())
}
