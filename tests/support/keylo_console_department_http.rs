//! Send department requests with real browser cookies and operation headers.

use super::{
    fixture::OrganizationFixture,
    http::{Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

pub(crate) fn path(org: &str, id: Option<&str>) -> String {
    let base = format!("/api/v1/organizations/{org}/departments");
    id.map_or(base.clone(), |id| format!("{base}/{id}"))
}

pub(crate) fn etag(reply: &Reply) -> Result<String> {
    let tag = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing department ETag")?;
    anyhow::ensure!(
        tag.len() == 66
            && tag.starts_with('"')
            && tag.ends_with('"')
            && tag[1..65].bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid strong ETag"
    );
    Ok(tag.into())
}

pub(crate) fn body(code: &str, name: &str, parent: Option<&str>, order: i32) -> Value {
    json!({"code":code,"name":name,"parent_id":parent,"sort_order":order})
}

pub(crate) async fn create(
    f: &OrganizationFixture,
    browser: &Browser,
    operation: &str,
    body: &Value,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &path(&f.organization, None),
            body,
            &[("idempotency-key", operation)],
        )
        .await
}

pub(crate) async fn update(
    f: &OrganizationFixture,
    browser: &Browser,
    id: &str,
    tag: &str,
    operation: &str,
    body: &Value,
    status: bool,
) -> Result<Reply> {
    let mut path = path(&f.organization, Some(id));
    if status {
        path.push_str("/status");
    }
    browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            body,
            &[("if-match", tag), ("idempotency-key", operation)],
        )
        .await
}
