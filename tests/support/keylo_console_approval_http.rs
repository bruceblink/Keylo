//! Browser requests for organization announcement approvals.

use super::{
    announcements as a,
    business::BusinessFixture,
    fixture,
    http::{self, Browser, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};

pub(crate) fn workflow(f: &BusinessFixture) -> String {
    format!(
        "/api/v1/organizations/{}/approval-workflows/announcement-publication",
        f.org.organization
    )
}

pub(crate) fn collection(f: &BusinessFixture) -> String {
    format!("/api/v1/organizations/{}/approvals", f.org.organization)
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
    version: &str,
    key: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            method,
            path,
            body,
            &[("if-match", version), ("idempotency-key", key)],
        )
        .await
}

pub(crate) async fn reviewer(f: &BusinessFixture) -> Result<String> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    for permission in [
        "organization.approvals.review",
        "organization.announcements.read",
    ] {
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id)
            SELECT $1, id FROM permissions WHERE name = $2 ON CONFLICT DO NOTHING",
        )
        .bind(fixture::MEMBER_ROLE)
        .bind(permission)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let session = read(f, &f.member, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    let user = session.body["user"]["id"]
        .as_str()
        .context("missing reviewer user")?;
    fixture::principal(&f.org.admin, user).await
}

pub(crate) async fn configure(f: &BusinessFixture, reviewer: &str) -> Result<()> {
    configure_workflow(f, reviewer, &workflow(f)).await
}

pub(crate) async fn configure_workflow(
    f: &BusinessFixture,
    reviewer: &str,
    base: &str,
) -> Result<()> {
    let current = read(f, &f.org.browser, base).await?;
    http::expect(&current, 200, None)?;
    let draft = write(
        f,
        &f.org.browser,
        Method::PUT,
        &format!("{base}/draft"),
        &json!({"reviewer_member_id": reviewer}),
        a::etag(&current)?,
        &a::key(),
    )
    .await?;
    http::expect(&draft, 200, None)?;
    let active = write(
        f,
        &f.org.browser,
        Method::POST,
        &format!("{base}/publication"),
        &json!({}),
        a::etag(&draft)?,
        &a::key(),
    )
    .await?;
    http::expect(&active, 200, None)?;
    ensure!(
        active.body["active"]["reviewer_member_id"] == reviewer,
        "wrong workflow reviewer"
    );
    Ok(())
}

pub(crate) async fn announcement(f: &BusinessFixture, title: &str) -> Result<Reply> {
    let result = a::create(
        f,
        &f.org.browser,
        &a::organization(&f.org.organization),
        &a::body(title, "all"),
        &a::key(),
    )
    .await?;
    http::expect(&result, 201, None)?;
    Ok(result)
}

pub(crate) async fn submit(
    f: &BusinessFixture,
    browser: &Browser,
    announcement: &Reply,
    key: &str,
) -> Result<Reply> {
    submit_kind(f, browser, announcement, "announcement_publish", key).await
}

pub(crate) async fn submit_kind(
    f: &BusinessFixture,
    browser: &Browser,
    announcement: &Reply,
    kind: &str,
    key: &str,
) -> Result<Reply> {
    write(
        f,
        browser,
        Method::POST,
        &collection(f),
        &json!({"kind":kind,"announcement_id":a::id(announcement)?}),
        a::etag(announcement)?,
        key,
    )
    .await
}

pub(crate) async fn change(
    f: &BusinessFixture,
    browser: &Browser,
    approval: &Reply,
    action: &str,
    body: &Value,
    key: &str,
) -> Result<Reply> {
    let path = format!("{}/{}/{action}", collection(f), a::id(approval)?);
    write(
        f,
        browser,
        Method::POST,
        &path,
        body,
        a::etag(approval)?,
        key,
    )
    .await
}

pub(crate) async fn direct(f: &BusinessFixture, announcement: &Reply) -> Result<Reply> {
    let path = format!(
        "{}/{}/status",
        a::organization(&f.org.organization),
        a::id(announcement)?
    );
    write(
        f,
        &f.org.browser,
        Method::PUT,
        &path,
        &json!({"status":"published"}),
        a::etag(announcement)?,
        &a::key(),
    )
    .await
}

pub(crate) async fn detail(
    f: &BusinessFixture,
    browser: &Browser,
    approval: &Reply,
) -> Result<Reply> {
    read(
        f,
        browser,
        &format!("{}/{}", collection(f), a::id(approval)?),
    )
    .await
}
