//! Safely observe the isolated account status API and its persisted results.

use super::{
    business::BusinessFixture,
    http::{self, Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};

pub(crate) fn key() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub(crate) fn path(user: &str) -> String {
    format!("/api/v1/platform/accounts/{user}")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, user: &str) -> Result<Reply> {
    browser.get(&f.org.router, &path(user)).await
}

pub(crate) fn etag(reply: &Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.len() == 66
                && v.starts_with('"')
                && v.ends_with('"')
                && v[1..65].bytes().all(|b| b.is_ascii_hexdigit())
        })
        .context("missing strong account ETag")
}

pub(crate) async fn version(f: &BusinessFixture, user: &str) -> Result<String> {
    let reply = read(f, &f.platform, user).await?;
    http::expect(&reply, 200, None)?;
    Ok(etag(&reply)?.to_owned())
}

pub(crate) async fn update(
    f: &BusinessFixture,
    browser: &Browser,
    user: &str,
    status: &str,
    version: &str,
    operation: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{}/status", path(user)),
            &json!({"status":status}),
            &[("if-match", version), ("idempotency-key", operation)],
        )
        .await
}

pub(crate) async fn global(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

pub(crate) async fn count(pool: &PgPool, operation: &str, audit: bool) -> Result<i64> {
    let mut tx = global(pool).await?;
    let sql = if audit {
        "SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $1"
    } else {
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1"
    };
    let count = sqlx::query_scalar(sql)
        .bind(operation)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(count)
}

pub(crate) async fn execute(pool: &PgPool, sql: &'static str, args: &[&str]) -> Result<u64> {
    let mut tx = global(pool).await?;
    let mut query = sqlx::query(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let rows = query.execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(rows)
}

pub(crate) async fn user_for_principal(pool: &PgPool, principal: &str) -> Result<String> {
    let mut tx = global(pool).await?;
    let user = sqlx::query_scalar(
        "SELECT ref_id FROM principals WHERE id = $1 AND principal_type = 'user'",
    )
    .bind(principal)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(user)
}

pub(crate) fn receipt(operation: &str) -> String {
    format!("/api/v1/operations/{operation}")
}
