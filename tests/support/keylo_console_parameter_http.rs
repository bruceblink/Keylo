//! Requests use product browser sessions and keep credentials out of errors.

use super::{
    business::BusinessFixture,
    http::{Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::Value;

pub(crate) const WELCOME: &str = "workbench.welcome_message";
pub(crate) const LIMIT: &str = "workbench.announcement_limit";
pub(crate) const ACTIVITY: &str = "workbench.show_activity";

pub(crate) fn key() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub(crate) fn platform() -> String {
    "/api/v1/platform/parameters".into()
}
pub(crate) fn organization(id: &str) -> String {
    format!("/api/v1/organizations/{id}/parameters")
}
pub(crate) fn item(collection: &str, key: &str) -> String {
    format!("{collection}/{key}")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}

pub(crate) async fn replace(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    body: &Value,
    version: &str,
    key: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            path,
            body,
            &[("if-match", version), ("idempotency-key", key)],
        )
        .await
}

pub(crate) fn etag(reply: &Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() == 66 && value.starts_with('"') && value.ends_with('"'))
        .context("missing strong parameter ETag")
}

pub(crate) async fn replay(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    body: &Value,
    version: &str,
    key: &str,
    original: &Reply,
) -> Result<()> {
    let result = replace(f, browser, path, body, version, key).await?;
    super::http::expect(&result, original.status.as_u16(), None)?;
    anyhow::ensure!(
        result.body == original.body && etag(&result)? == etag(original)?,
        "parameter replay changed result"
    );
    Ok(())
}
