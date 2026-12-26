//! Browser requests and safe response checks for the workbench.

use super::{
    business::BusinessFixture,
    http::{Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::json;
use serde_json::Value;

pub(crate) fn key() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub(crate) fn path(org: Option<&str>) -> String {
    match org {
        Some(org) => format!("/api/v1/organizations/{org}/workbench"),
        None => "/api/v1/workbench".into(),
    }
}
pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}
pub(crate) async fn write(
    f: &BusinessFixture,
    browser: &Browser,
    method: Method,
    path: &str,
    body: &Value,
    version: Option<&str>,
    key: &str,
) -> Result<Reply> {
    let mut headers = vec![("idempotency-key", key)];
    if let Some(version) = version {
        headers.push(("if-match", version));
    }
    browser
        .write_with_headers(&f.org.router, method, path, body, &headers)
        .await
}
pub(crate) fn etag(reply: &Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() == 66 && v.starts_with('"') && v.ends_with('"'))
        .context("missing strong resource ETag")
}
pub(crate) fn id(reply: &Reply) -> Result<&str> {
    reply.body["id"].as_str().context("missing resource ID")
}

pub(crate) async fn create(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    body: &Value,
    key: &str,
) -> Result<Reply> {
    write(f, browser, Method::POST, path, body, None, key).await
}

pub(crate) async fn replace_parameter(
    f: &BusinessFixture,
    browser: &Browser,
    collection: &str,
    name: &str,
    body: &Value,
) -> Result<Reply> {
    let path = format!("{collection}/{name}");
    let read = read(f, browser, &path).await?;
    super::http::expect(&read, 200, None)?;
    write(
        f,
        browser,
        Method::PUT,
        &path,
        body,
        Some(etag(&read)?),
        &key(),
    )
    .await
}

pub(crate) async fn announce(
    f: &BusinessFixture,
    browser: &Browser,
    collection: &str,
    title: &str,
    audience: &str,
) -> Result<Reply> {
    let body = json!({"title":title,"body":"Workbench test body","audience":audience,"starts_at":null,"ends_at":null});
    let draft = create(f, browser, collection, &body, &key()).await?;
    super::http::expect(&draft, 201, None)?;
    let path = format!("{collection}/{}/status", id(&draft)?);
    let published = write(
        f,
        browser,
        Method::PUT,
        &path,
        &json!({"status":"published"}),
        Some(etag(&draft)?),
        &key(),
    )
    .await?;
    super::http::expect(&published, 200, None)?;
    Ok(published)
}

pub(crate) fn dictionary(code: &str, enabled: bool) -> Value {
    json!({"code":code,"name":"Workbench dictionary","enabled":enabled,"is_public":false,"items":[]})
}

pub(crate) fn announcement() -> Value {
    json!({"title":"Activity draft","body":"Workbench private content","audience":"all","starts_at":null,"ends_at":null})
}
