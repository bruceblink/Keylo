//! Helpers for product requests and database observations in the isolated test.

use super::{
    fixture::{self, OrganizationFixture, ADMIN_ROLE},
    http::{self, Browser, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;
use uuid::Uuid;

/// Observe or change synthetic rows with a transaction-local global scope.
pub(crate) async fn execute_global(
    pool: &sqlx::PgPool,
    sql: &'static str,
    args: &[&str],
) -> Result<u64> {
    let mut tx = pool.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let rows = query.execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(rows)
}

pub(crate) async fn number_global(
    pool: &sqlx::PgPool,
    sql: &'static str,
    args: &[&str],
) -> Result<i64> {
    let mut tx = pool.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query_scalar(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let value = query.fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(value)
}

pub(crate) async fn text_global(
    pool: &sqlx::PgPool,
    sql: &'static str,
    args: &[&str],
) -> Result<String> {
    let mut tx = pool.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query_scalar(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let value = query.fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(value)
}

pub(crate) fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) async fn etag(f: &OrganizationFixture, path: &str) -> Result<String> {
    let reply = f.browser.get(&f.router, path).await?;
    http::expect(&reply, 200, None)?;
    reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .context("missing role ETag")
}

pub(crate) async fn replace(
    f: &OrganizationFixture,
    path: &str,
    version: &str,
    operation: &str,
    role_ids: &[&str],
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    f.browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            path,
            &json!({"role_ids":role_ids}),
            &headers,
        )
        .await
}

pub(crate) async fn count(f: &OrganizationFixture, table: &str, operation: &str) -> Result<i64> {
    let sql = match table {
        "operations" => {
            "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1"
        }
        "audit" => "SELECT count(*) FROM console_organization_audit_events WHERE operation_id = $1",
        _ => anyhow::bail!("unknown test count"),
    };
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let count = sqlx::query_scalar(sql)
        .bind(operation)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(count)
}

pub(crate) fn same_result(first: &Reply, replay: &Reply) -> Result<()> {
    ensure!(
        first.status == replay.status
            && first.body == replay.body
            && first.headers.get("etag") == replay.headers.get("etag"),
        "replay did not preserve the original status, body and ETag"
    );
    Ok(())
}

pub(crate) fn receipt(operation: &str) -> String {
    format!("/api/v1/operations/{operation}")
}

pub(crate) fn audit(f: &OrganizationFixture) -> String {
    format!("/api/v1/organizations/{}/audit-events", f.organization)
}

pub(crate) async fn create_actor(f: &OrganizationFixture) -> Result<(Browser, String, String)> {
    let username = format!("actor-{}", key());
    let password = format!("Aa1!{}", key());
    let user = keylo::db::create_user(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
    )
    .await?;
    let principal = fixture::principal(&f.admin, &user.id).await?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &principal, ADMIN_ROLE, None)
        .await?;
    let browser = http::bootstrap(&f.router).await?;
    let login = browser
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    Ok((Browser::from_reply(&login)?, principal, user.id))
}
