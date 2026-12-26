//! Request helpers for announcement management and reader endpoints.

use super::{
    business::BusinessFixture,
    http::{Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

pub(crate) fn key() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub(crate) fn platform() -> String {
    "/api/v1/platform/announcements".into()
}
pub(crate) fn organization(id: &str) -> String {
    format!("/api/v1/organizations/{id}/announcements")
}
pub(crate) fn published(id: Option<&str>) -> String {
    match id {
        Some(id) => format!("/api/v1/organizations/{id}/published-announcements"),
        None => "/api/v1/published-announcements".into(),
    }
}
pub(crate) fn item(collection: &str, id: &str) -> String {
    format!("{collection}/{id}")
}
pub(crate) fn body(title: &str, audience: &str) -> Value {
    json!({"title":title,"body":"Private test text\nSecond line","audience":audience,"starts_at":null,"ends_at":null})
}
pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}
pub(crate) async fn create(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    body: &Value,
    key: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            path,
            body,
            &[("idempotency-key", key)],
        )
        .await
}
pub(crate) async fn put(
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
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() == 66 && v.starts_with('"') && v.ends_with('"'))
        .context("missing strong announcement ETag")
}
pub(crate) fn id(reply: &Reply) -> Result<&str> {
    reply.body["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .context("missing announcement ID")
}
pub(crate) fn same(first: &Reply, replay: &Reply) -> Result<()> {
    anyhow::ensure!(
        first.status == replay.status && first.body == replay.body && etag(first)? == etag(replay)?,
        "announcement replay changed result"
    );
    super::http::expect(replay, first.status.as_u16(), None)
}
