//! Submit import previews and confirmations through the product router.

use super::{
    business::BusinessFixture,
    http::{self, Browser},
    jobs as j,
};
use anyhow::{Context, Result};
use axum::http::Method;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

pub(crate) fn dictionary_path(f: &BusinessFixture, code: &str) -> String {
    format!(
        "/api/v1/organizations/{}/dictionaries/{code}",
        f.org.organization
    )
}

pub(crate) async fn dictionary(f: &BusinessFixture, code: &str) -> Result<(Value, String)> {
    let response = j::read(f, &f.org.browser, &dictionary_path(f, code)).await?;
    http::expect(&response, 200, None)?;
    let etag = response
        .headers
        .get("etag")
        .and_then(|h| h.to_str().ok())
        .context("missing dictionary ETag")?
        .to_owned();
    Ok((response.body, etag))
}

pub(crate) async fn replace(
    f: &BusinessFixture,
    code: &str,
    body: &Value,
    version: &str,
) -> Result<String> {
    let response = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &dictionary_path(f, code),
            body,
            &[("idempotency-key", &j::key()), ("if-match", version)],
        )
        .await?;
    http::expect(&response, 200, None)?;
    response
        .headers
        .get("etag")
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .context("missing updated dictionary ETag")
}

pub(crate) async fn upload(
    f: &BusinessFixture,
    browser: &Browser,
    org: &str,
    content: &[u8],
) -> Result<String> {
    let response = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &format!("/api/v1/organizations/{org}/files"),
            &json!({"name":"dictionary.csv","media_type":"text/csv",
            "content_base64":STANDARD.encode(content)}),
            &[("idempotency-key", &j::key())],
        )
        .await?;
    http::expect(&response, 201, None)?;
    response.body["id"]
        .as_str()
        .map(str::to_owned)
        .context("missing uploaded file")
}

/// Obtain bytes from the actual export API before uploading the import source.
pub(crate) async fn export(
    f: &BusinessFixture,
    runtime: &sqlx::PgPool,
    code: &str,
    version: &str,
) -> Result<Vec<u8>> {
    let submitted = j::submit(f, &f.org.browser, &j::request(code), &j::key(), version).await?;
    http::expect(&submitted, 202, None)?;
    let id = j::id(&submitted)?;
    anyhow::ensure!(
        keylo::keylo_console::dictionary_job_worker::run_once(runtime).await?,
        "export worker did not finish"
    );
    let (status, _, bytes) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{}/{id}/result", j::base(f)), &[])
        .await?;
    anyhow::ensure!(status.as_u16() == 200, "export result unavailable");
    Ok(bytes.to_vec())
}

pub(crate) async fn preview(
    f: &BusinessFixture,
    browser: &Browser,
    file: &str,
    code: &str,
    version: &str,
) -> Result<http::Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &format!("{}/import-preview", j::base(f)),
            &json!({"file_id":file,"dictionary_code":code}),
            &[("if-match", version)],
        )
        .await
}

pub(crate) fn request(file: &str, code: &str) -> Value {
    json!({"kind":"dictionary_csv_import","dictionary_code":code,"file_id":file,"confirmed":true})
}
