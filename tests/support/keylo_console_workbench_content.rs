//! Verify effective parameters and reader-visible announcements in the workbench.

use super::{business::BusinessFixture, http, requests as w};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) fn defaults(reply: &http::Reply) -> Result<()> {
    ensure!(
        reply.body["welcome_message"] == ""
            && reply.body["announcement_limit"] == 5
            && reply.body["show_activity"] == true
            && reply.body["announcements"] == json!([]),
        "incorrect default workbench content"
    );
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let platform = "/api/v1/platform";
    let org = format!("/api/v1/organizations/{}", f.org.organization);
    let pd = w::create(
        f,
        &f.platform,
        &format!("{platform}/dictionaries"),
        &w::dictionary("platform_data", false),
        &w::key(),
    )
    .await?;
    http::expect(&pd, 201, None)?;
    let od = w::create(
        f,
        &f.org.browser,
        &format!("{org}/dictionaries"),
        &w::dictionary("org_data", false),
        &w::key(),
    )
    .await?;
    http::expect(&od, 201, None)?;
    let global = w::announce(
        f,
        &f.platform,
        &format!("{platform}/announcements"),
        "Global",
        "all",
    )
    .await?;
    w::announce(
        f,
        &f.platform,
        &format!("{platform}/announcements"),
        "Platform managers",
        "managers",
    )
    .await?;
    let local = w::announce(
        f,
        &f.org.browser,
        &format!("{org}/announcements"),
        "Local",
        "all",
    )
    .await?;
    w::announce(
        f,
        &f.org.browser,
        &format!("{org}/announcements"),
        "Organization managers",
        "managers",
    )
    .await?;
    let draft = w::create(
        f,
        &f.org.browser,
        &format!("{org}/announcements"),
        &w::announcement(),
        &w::key(),
    )
    .await?;
    http::expect(&draft, 201, None)?;
    check_parameters(f, platform, &org).await?;
    let member = w::read(f, &f.member, &w::path(Some(&f.org.organization))).await?;
    http::expect(&member, 200, None)?;
    let items = member.body["announcements"]
        .as_array()
        .context("missing workbench announcements")?;
    ensure!(
        items.len() == 1 && items[0]["id"] == w::id(&local)?,
        "workbench did not limit visible announcements"
    );
    ensure!(
        member.body["welcome_message"] == "Local welcome"
            && member.body["announcement_limit"] == 1
            && member.body["show_activity"] == false
            && member.body["recent_activity"] == json!([])
            && member.body["counts"] == json!({}),
        "incorrect effective member settings"
    );
    let platform_view = w::read(f, &f.platform, &w::path(None)).await?;
    http::expect(&platform_view, 200, None)?;
    ensure!(
        platform_view.body["counts"] == json!({"dictionaries":1,"parameters":3,"announcements":2})
            && platform_view.body["welcome_message"] == "Global welcome"
            && platform_view.body["show_activity"] == true,
        "incorrect platform workbench counts or settings"
    );
    let visible = platform_view.body["announcements"]
        .as_array()
        .context("missing platform announcements")?;
    ensure!(
        visible
            .iter()
            .any(|item| item["id"] == w::id(&global).unwrap_or_default())
            && visible.len() == 2,
        "incorrect platform announcement audience"
    );
    let admin = w::read(f, &f.org.browser, &w::path(Some(&f.org.organization))).await?;
    http::expect(&admin, 200, None)?;
    ensure!(
        admin.body["counts"]["dictionaries"] == 1
            && admin.body["counts"]["parameters"] == 3
            && admin.body["counts"]["announcements"] == 3
            && admin.body["counts"]["members"].is_number(),
        "management counts omitted disabled or draft resources"
    );
    withdraw(f, &org, &local).await?;
    let after = w::read(f, &f.member, &w::path(Some(&f.org.organization))).await?;
    http::expect(&after, 200, None)?;
    let items = after.body["announcements"]
        .as_array()
        .context("missing announcements after withdrawal")?;
    ensure!(
        items.len() == 1 && items[0]["id"] == w::id(&global)?,
        "withdrawn announcement remained visible"
    );
    Ok(())
}

async fn check_parameters(f: &BusinessFixture, platform: &str, org: &str) -> Result<()> {
    let pp = format!("{platform}/parameters");
    let op = format!("{org}/parameters");
    for (key, value) in [
        ("workbench.welcome_message", json!("Global welcome")),
        ("workbench.announcement_limit", json!(2)),
    ] {
        let reply = w::replace_parameter(
            f,
            &f.platform,
            &pp,
            key,
            &json!({"value":value,"overridable":true}),
        )
        .await?;
        http::expect(&reply, 200, None)?;
    }
    for (key, value) in [
        ("workbench.welcome_message", json!("Local welcome")),
        ("workbench.announcement_limit", json!(1)),
        ("workbench.show_activity", json!(false)),
    ] {
        let reply =
            w::replace_parameter(f, &f.org.browser, &op, key, &json!({"value":value})).await?;
        http::expect(&reply, 200, None)?;
    }
    let disabled = w::replace_parameter(
        f,
        &f.platform,
        &pp,
        "workbench.welcome_message",
        &json!({"value":"Global welcome","overridable":false}),
    )
    .await?;
    http::expect(&disabled, 200, None)?;
    let effective = w::read(f, &f.member, &w::path(Some(&f.org.organization))).await?;
    http::expect(&effective, 200, None)?;
    ensure!(
        effective.body["welcome_message"] == "Global welcome",
        "disabled override remained effective"
    );
    let enabled = w::replace_parameter(
        f,
        &f.platform,
        &pp,
        "workbench.welcome_message",
        &json!({"value":"Global welcome","overridable":true}),
    )
    .await?;
    http::expect(&enabled, 200, None)
}

async fn withdraw(f: &BusinessFixture, org: &str, published: &http::Reply) -> Result<()> {
    let path = format!("{org}/announcements/{}/status", w::id(published)?);
    let reply = w::write(
        f,
        &f.org.browser,
        axum::http::Method::PUT,
        &path,
        &json!({"status":"withdrawn"}),
        Some(w::etag(published)?),
        &w::key(),
    )
    .await?;
    http::expect(&reply, 200, None)
}
