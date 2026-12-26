//! Request helpers keep operation IDs and browser credentials out of diagnostics.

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

pub(crate) fn platform() -> String {
    "/api/v1/platform/dictionaries".into()
}

pub(crate) fn organization(id: &str) -> String {
    format!("/api/v1/organizations/{id}/dictionaries")
}

pub(crate) fn public(code: &str) -> String {
    format!("/api/v1/public/dictionaries/{code}")
}

pub(crate) fn published(id: &str, code: &str) -> String {
    format!("/api/v1/organizations/{id}/published-dictionaries/{code}")
}

pub(crate) fn body(code: &str) -> Value {
    json!({"code": code, "name": "Example", "enabled": true, "is_public": true,
    "items": [
        {"value":"b", "label":"Second", "enabled":true, "is_public":true},
        {"value":"a", "label":"First", "enabled":true, "is_public":false},
        {"value":"c", "label":"Hidden", "enabled":false, "is_public":true}
    ]})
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
            &[("idempotency-key", key), ("if-match", version)],
        )
        .await
}

pub(crate) fn etag(reply: &Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() == 66 && v.starts_with('"') && v.ends_with('"'))
        .context("missing strong dictionary ETag")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}

pub(crate) fn expect_replay(first: &Reply, replay: &Reply) -> Result<()> {
    anyhow::ensure!(
        first.status == replay.status && first.body == replay.body && etag(first)? == etag(replay)?,
        "dictionary replay changed result"
    );
    http::expect(replay, first.status.as_u16(), None)
}
