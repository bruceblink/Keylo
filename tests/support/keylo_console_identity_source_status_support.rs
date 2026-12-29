//! Helpers for requests and stored results in the identity-source acceptance test.

use super::{
    business::BusinessFixture,
    http::{self, Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};

pub(crate) const SOURCE: &str = "status-source";
pub(crate) const OIDC: &str = "status-oidc";
pub(crate) const WRITE_ID: &str = "keylo-console-platform-identity-sources-write";

pub(crate) fn key() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub(crate) fn path(source: &str) -> String {
    format!("/api/v1/platform/identity-sources/{source}")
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
        .context("missing strong identity source ETag")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, source: &str) -> Result<Reply> {
    browser.get(&f.org.router, &path(source)).await
}

pub(crate) async fn version(f: &BusinessFixture, source: &str) -> Result<String> {
    let reply = read(f, &f.platform, source).await?;
    http::expect(&reply, 200, None)?;
    Ok(etag(&reply)?.to_owned())
}

pub(crate) async fn update(
    f: &BusinessFixture,
    browser: &Browser,
    source: &str,
    active: bool,
    version: &str,
    operation: &str,
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{}/status", path(source)),
            &json!({"active":active}),
            &headers,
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
    let query = if audit {
        "SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $1"
    } else {
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1"
    };
    let n = sqlx::query_scalar(query)
        .bind(operation)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(n)
}

pub(crate) async fn seed(f: &BusinessFixture) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("INSERT INTO identity_sources (id, name, display_name, source_type, active, config, organization_strategy, organization_id)
        VALUES ($1, 'status-source', 'Status source', 'local_password', true, '{\"secret\":\"private\"}', 'none', NULL),
        ($2, 'status-oidc', 'OIDC source', 'oidc_upstream', true, '{\"secret\":\"private\"}', 'none', NULL),
        ('status-org', 'status-org', 'Organization source', 'oidc_upstream', true, '{}', 'fixed', $3)")
        .bind(SOURCE).bind(OIDC).bind(&f.org.organization).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
