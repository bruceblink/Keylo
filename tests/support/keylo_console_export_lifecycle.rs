//! Verify submission, cancellation, receipts and the exported CSV over the product API.

use super::{business::BusinessFixture, business_mfa, http, jobs as j};
use anyhow::{ensure, Context, Result};
use axum::http::{header, Method};
use keylo::keylo_console::dictionary_job_worker;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let version = j::create_dictionary(f, "export_lifecycle").await?;
    let body = j::request("export_lifecycle");
    check_create_inputs(f, &body).await?;
    let key = j::key();
    let (created, replay) = tokio::join!(
        j::submit(f, &f.org.browser, &body, &key, &version),
        j::submit(f, &f.org.browser, &body, &key, &version),
    );
    let (created, replay) = (created?, replay?);
    http::expect(&created, 202, None)?;
    http::expect(&replay, 202, None)?;
    ensure!(
        created.body == replay.body && created.body["status"] == "queued",
        "submission replay changed"
    );
    let id = j::id(&created)?;
    let path = format!("{}/{id}", j::base(f));
    check_cancel_inputs(f, id, &key).await?;
    http::expect(
        &j::read(f, &f.org.browser, &format!("{path}/result")).await?,
        409,
        Some("job_result_unavailable"),
    )?;
    let cancel_key = j::key();
    let cancelled = j::cancel(f, &f.org.browser, id, &cancel_key).await?;
    http::expect(&cancelled, 200, None)?;
    ensure!(
        cancelled.body["status"] == "cancelled",
        "job did not cancel"
    );
    let replay = j::cancel(f, &f.org.browser, id, &cancel_key).await?;
    http::expect(&replay, 200, None)?;
    ensure!(replay.body == cancelled.body, "cancellation replay changed");
    http::expect(
        &j::cancel(f, &f.org.browser, id, &j::key()).await?,
        409,
        Some("job_not_cancellable"),
    )?;
    let receipt = j::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["resource_id"] == id && !receipt.body.to_string().contains("SUM"),
        "receipt contains unexpected data"
    );
    let audit = j::read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?operation_id={cancel_key}",
            f.org.organization
        ),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    ensure!(
        audit.body["items"][0]["action"] == "job.cancel"
            && audit.body["items"][0]["target_id"] == id,
        "missing cancellation audit"
    );

    let key = j::key();
    let created = j::submit(f, &f.org.browser, &body, &key, &version).await?;
    http::expect(&created, 202, None)?;
    let id = j::id(&created)?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "worker did not claim job"
    );
    let path = format!("{}/{id}", j::base(f));
    let finished = j::read(f, &f.org.browser, &path).await?;
    http::expect(&finished, 200, None)?;
    ensure!(
        finished.body["status"] == "succeeded" && finished.body["attempt_count"] == 1,
        "job did not finish"
    );
    let replay = j::submit(f, &f.org.browser, &body, &key, &version).await?;
    http::expect(&replay, 202, None)?;
    ensure!(
        replay.body == created.body,
        "submission replay must return original snapshot"
    );
    check_result(f, &path).await?;
    let page = j::read(
        f,
        &f.org.browser,
        &format!("{}?page=1&page_size=1", j::base(f)),
    )
    .await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["items"]
            .as_array()
            .is_some_and(|items| items.len() == 1)
            && page.body["pagination"]["total"] == 2,
        "incorrect job page"
    );
    let files = j::read(
        f,
        &f.org.browser,
        &format!("/api/v1/organizations/{}/files", f.org.organization),
    )
    .await?;
    http::expect(&files, 200, None)?;
    ensure!(
        files.body["pagination"]["total"] == 0,
        "export leaked into organization files"
    );
    Ok(())
}

async fn check_create_inputs(f: &BusinessFixture, body: &serde_json::Value) -> Result<()> {
    let missing_version = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &j::base(f),
            body,
            &[("idempotency-key", &j::key())],
        )
        .await?;
    http::expect(&missing_version, 428, Some("version_required"))
}

async fn check_cancel_inputs(f: &BusinessFixture, id: &str, create_key: &str) -> Result<()> {
    let path = format!("{}/{id}/cancellation", j::base(f));
    for body in [json!(null), json!([]), json!({"extra":true})] {
        let response = f
            .org
            .browser
            .write_with_headers(
                &f.org.router,
                Method::POST,
                &path,
                &body,
                &[("idempotency-key", &j::key())],
            )
            .await?;
        http::expect(&response, 400, Some("validation_failed"))?;
    }
    let conflict = j::cancel(f, &f.org.browser, id, create_key).await?;
    http::expect(&conflict, 409, Some("idempotency_conflict"))
}

async fn check_result(f: &BusinessFixture, path: &str) -> Result<()> {
    let (status, headers, bytes) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{path}/result"), &[])
        .await?;
    let header_value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let csv = std::str::from_utf8(&bytes).context("CSV is not UTF-8")?;
    let expected = concat!(
        "dictionary_code,dictionary_name,dictionary_enabled,dictionary_public,position,value,label,enabled,is_public\r\n",
        "\"export_lifecycle\",\"Example\",true,false,1,\"text:=SUM(1,2)\",\"text:+example\",true,false\r\n",
        "\"export_lifecycle\",\"Example\",true,false,2,\"text:text:原值\",\"普通\",false,true\r\n",
        "\"export_lifecycle\",\"Example\",true,false,3,\"b\",\"\"\"quoted\"\"\",true,true\r\n"
    );
    ensure!(
        status.as_u16() == 200 && csv == expected,
        "incorrect CSV result"
    );
    ensure!(
        header_value(header::CONTENT_TYPE) == Some("application/octet-stream")
            && header_value(header::CACHE_CONTROL) == Some("no-store")
            && header_value(header::CONTENT_DISPOSITION)
                .is_some_and(|v| v.contains("dictionary-export_lifecycle.csv"))
            && headers
                .get("x-content-type-options")
                .is_some_and(|v| v == "nosniff")
            && header_value(header::CONTENT_LENGTH).is_some_and(|v| v == bytes.len().to_string()),
        "incorrect result headers"
    );
    Ok(())
}

pub(crate) async fn step_up(f: &BusinessFixture) -> Result<()> {
    let version = j::create_dictionary(f, "export_mfa").await?;
    let other_version = j::create_dictionary(f, "export_mfa_other").await?;
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let body = j::request("export_mfa");
    let key = j::key();
    let required = j::submit(f, &browser, &body, &key, &version).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing export verification")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing export proof")?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", version.as_str()),
        ("x-step-up-proof", proof),
    ];
    let changed_headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", other_version.as_str()),
        ("x-step-up-proof", proof),
    ];
    let changed = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &j::base(f),
            &j::request("export_mfa_other"),
            &changed_headers,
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
