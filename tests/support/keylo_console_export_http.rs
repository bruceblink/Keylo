//! Submit and read export jobs through the actual browser API.

use super::{
    business::BusinessFixture,
    http::{self, Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::{json, Value};
use uuid::Uuid;

pub(crate) fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) fn base(f: &BusinessFixture) -> String {
    format!("/api/v1/organizations/{}/jobs", f.org.organization)
}

pub(crate) fn request(code: &str) -> Value {
    json!({"kind":"dictionary_csv_export","dictionary_code":code})
}

pub(crate) fn dictionary(code: &str) -> Value {
    json!({"code":code,"name":"Example","enabled":true,"is_public":false,"items":[
        {"value":"=SUM(1,2)","label":"+example","enabled":true,"is_public":false},
        {"value":"text:原值","label":"普通","enabled":false,"is_public":true},
        {"value":"b","label":"\"quoted\"","enabled":true,"is_public":true}
    ]})
}

pub(crate) async fn create_dictionary(f: &BusinessFixture, code: &str) -> Result<String> {
    let path = format!("/api/v1/organizations/{}/dictionaries", f.org.organization);
    let response = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &dictionary(code),
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&response, 201, None)?;
    response
        .headers
        .get("etag")
        .and_then(|h| h.to_str().ok())
        .filter(|tag| tag.len() == 66)
        .map(str::to_owned)
        .context("missing dictionary version")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}

pub(crate) async fn submit(
    f: &BusinessFixture,
    browser: &Browser,
    body: &Value,
    key: &str,
    version: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &base(f),
            body,
            &[("idempotency-key", key), ("if-match", version)],
        )
        .await
}

pub(crate) async fn cancel(
    f: &BusinessFixture,
    browser: &Browser,
    id: &str,
    key: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &format!("{}/{id}/cancellation", base(f)),
            &json!({}),
            &[("idempotency-key", key)],
        )
        .await
}

pub(crate) fn id(reply: &Reply) -> Result<&str> {
    let id = reply.body["id"].as_str().context("missing job ID")?;
    anyhow::ensure!(
        Uuid::parse_str(id)?.hyphenated().to_string() == id,
        "invalid job ID"
    );
    Ok(id)
}
