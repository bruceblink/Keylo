//! Exercise self-service profile versions and receipts through the product router.

use super::{
    fixture::OrganizationFixture,
    http::{self, Browser, Reply},
    mfa,
    support::{key, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

pub(crate) const PATH: &str = "/api/v1/account/profile";

pub(crate) fn tag(reply: &Reply) -> Result<String> {
    let value = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing profile ETag")?;
    ensure!(
        value.len() == 66
            && value.starts_with('"')
            && value.ends_with('"')
            && value[1..65].bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid profile ETag"
    );
    Ok(value.into())
}

pub(crate) async fn read(f: &OrganizationFixture, browser: &Browser) -> Result<Reply> {
    let reply = browser.get(&f.router, PATH).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply
            .headers
            .get("cache-control")
            .is_some_and(|v| v == "no-store"),
        "profile must not be cached"
    );
    tag(&reply)?;
    Ok(reply)
}

pub(crate) async fn write(
    f: &OrganizationFixture,
    browser: &Browser,
    version: &str,
    operation: &str,
    body: &Value,
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(&f.router, Method::PUT, PATH, body, &headers)
        .await
}

pub(crate) fn receipt(operation: &str) -> String {
    format!("/api/v1/operations/{operation}")
}

async fn check_storage(f: &OrganizationFixture, operation: &str, user: &str) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let row: (String, Value, String, String, String) = sqlx::query_as(
        "SELECT o.status, o.response_body, a.action, a.target_type, a.target_id
         FROM console_organization_operations o JOIN console_platform_audit_events a
          ON a.operation_id = o.operation_id WHERE o.operation_id = $1 AND o.actor_id = $2",
    )
    .bind(operation)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        row.0 == "completed"
            && row.1 == json!({"user_id":user})
            && row.2 == "account.profile.replace"
            && row.3 == "account"
            && row.4 == user,
        "profile receipt or audit contains unexpected data"
    );
    Ok(())
}

async fn check_lifecycle(f: &OrganizationFixture, other: &Browser) -> Result<()> {
    let original = read(f, &f.browser).await?;
    let user = original.body["user_id"]
        .as_str()
        .context("missing user ID")?;
    let initial = tag(&original)?;
    ensure!(
        original.body["display_name"].is_null(),
        "unexpected initial display name"
    );
    ensure!(
        original.body.as_object().is_some_and(|o| o.len() == 7),
        "unexpected profile fields"
    );
    let unselected = read(f, &f.unselected).await?;
    ensure!(
        unselected.body == original.body && tag(&unselected)? == initial,
        "unselected session differs"
    );
    let other_before = read(f, other).await?;
    ensure!(
        other_before.body["user_id"] != user,
        "test accounts must differ"
    );
    let operation = key();
    let body = json!({"display_name":"  个人显示  "});
    let changed = write(f, &f.browser, &initial, &operation, &body, None).await?;
    http::expect(&changed, 200, None)?;
    ensure!(
        changed.body == json!({"user_id":user}),
        "write leaked profile data"
    );
    let changed_tag = tag(&changed)?;
    ensure!(
        changed_tag != initial,
        "changed profile retained old version"
    );
    let replay = write(f, &f.browser, &initial, &operation, &body, None).await?;
    same_result(&changed, &replay)?;
    check_storage(f, &operation, user).await?;
    let visible = read(f, &f.unselected).await?;
    ensure!(
        visible.body["display_name"] == "个人显示",
        "updated display name missing"
    );
    let session = f.unselected.get(&f.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(
        session.body["user"]["display_name"] == "个人显示"
            && session.body["user"]["name"] == original.body["username"],
        "session identity changed"
    );
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )?;
    http::expect(
        &other.get(&f.router, &receipt(&operation)).await?,
        404,
        Some("not_found"),
    )?;
    ensure!(
        read(f, other).await?.body == other_before.body,
        "another profile changed"
    );
    let noop = write(
        f,
        &f.browser,
        &changed_tag,
        &key(),
        &json!({"display_name":"个人显示"}),
        None,
    )
    .await?;
    http::expect(&noop, 200, None)?;
    ensure!(tag(&noop)? == changed_tag, "same value advanced version");
    let reset = write(
        f,
        &f.browser,
        &changed_tag,
        &key(),
        &json!({"display_name":null}),
        None,
    )
    .await?;
    http::expect(&reset, 200, None)?;
    let reset_tag = tag(&reset)?;
    ensure!(
        reset_tag != initial && reset_tag != changed_tag,
        "profile version suffered ABA"
    );
    let stale = write(
        f,
        &f.browser,
        &initial,
        &key(),
        &json!({"display_name":"旧版本"}),
        None,
    )
    .await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let restored = read(f, &f.browser).await?;
    ensure!(restored.body["display_name"].is_null(), "reset failed");
    Ok(())
}

async fn check_concurrent(f: &OrganizationFixture) -> Result<()> {
    let version = tag(&read(f, &f.browser).await?)?;
    let first = key();
    let second = key();
    let one = json!({"display_name":"并发一"});
    let two = json!({"display_name":"并发二"});
    let (a, b) = tokio::join!(
        write(f, &f.browser, &version, &first, &one, None),
        write(f, &f.unselected, &version, &second, &two, None),
    );
    let (a, b) = (a?, b?);
    let mut statuses = [a.status.as_u16(), b.status.as_u16()];
    statuses.sort_unstable();
    ensure!(
        statuses == [200, 412],
        "concurrent writes must have one winner"
    );
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let (other, _, _) = mfa::sign_in(f).await?;
    check_lifecycle(f, &other).await?;
    check_concurrent(f).await
}
