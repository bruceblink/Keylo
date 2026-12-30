//! Send browser requests with operation IDs and strong resource versions.

use super::{
    fixture::OrganizationFixture,
    http::{Browser, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};
use uuid::Uuid;

pub(crate) fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) fn path(org: &str, id: Option<&str>) -> String {
    let base = format!("/api/v1/organizations/{org}/applications");
    id.map_or(base.clone(), |id| format!("{base}/{id}"))
}

pub(crate) fn create_body(slug: &str) -> Value {
    json!({"slug":slug,"name":"Portal","kind":"web","description":"Description",
        "contact_email":"owner@example.test","api_base_url":"https://example.test/api"})
}

pub(crate) fn update_body(name: &str) -> Value {
    json!({"name":name,"kind":"api","description":null,"contact_email":null,"api_base_url":null})
}

pub(crate) fn etag(reply: &Reply) -> Result<String> {
    let tag = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing application ETag")?;
    ensure!(
        tag.len() == 66
            && tag.starts_with('"')
            && tag.ends_with('"')
            && tag[1..65]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid strong ETag"
    );
    Ok(tag.into())
}

pub(crate) async fn write(
    f: &OrganizationFixture,
    browser: &Browser,
    path: &str,
    operation: &str,
    version: Option<&str>,
    body: &Value,
) -> Result<Reply> {
    let mut headers = vec![("idempotency-key", operation)];
    if let Some(version) = version {
        headers.push(("if-match", version));
    }
    let method = if path.ends_with("/applications") {
        Method::POST
    } else {
        Method::PUT
    };
    browser
        .write_with_headers(&f.router, method, path, body, &headers)
        .await
}

pub(crate) async fn get(f: &OrganizationFixture, id: &str) -> Result<Reply> {
    f.browser
        .get(&f.router, &path(&f.organization, Some(id)))
        .await
}

pub(crate) async fn count(f: &OrganizationFixture, audit: bool, operation: &str) -> Result<i64> {
    let sql = if audit {
        "SELECT count(*) FROM console_organization_audit_events WHERE operation_id = $1"
    } else {
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1"
    };
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let result = sqlx::query_scalar(sql)
        .bind(operation)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result)
}

pub(crate) fn same_result(first: &Reply, replay: &Reply) -> Result<()> {
    ensure!(
        first.status == replay.status
            && first.body == replay.body
            && first.headers.get("etag") == replay.headers.get("etag"),
        "replay changed the original result"
    );
    Ok(())
}
