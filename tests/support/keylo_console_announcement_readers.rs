//! Readers see only published announcements within their time and audience.

use super::{announcements as a, business::BusinessFixture, http, lifecycle};
use anyhow::{ensure, Context, Result};
use chrono::{Duration, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn time(offset: Duration) -> String {
    (Utc::now() + offset).to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn publish(
    f: &BusinessFixture,
    browser: &http::Browser,
    collection: &str,
    body: Value,
) -> Result<http::Reply> {
    let draft = a::create(f, browser, collection, &body, &a::key()).await?;
    http::expect(&draft, 201, None)?;
    let path = a::item(collection, a::id(&draft)?);
    let published = lifecycle::status(f, browser, &path, &draft, "published", &a::key()).await?;
    http::expect(&published, 200, None)?;
    Ok(published)
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let platform = a::platform();
    let org = a::organization(&f.org.organization);
    let global = publish(f, &f.platform, &platform, a::body("Global", "all")).await?;
    let managers = publish(
        f,
        &f.platform,
        &platform,
        a::body("Platform managers", "managers"),
    )
    .await?;
    let local = publish(f, &f.org.browser, &org, a::body("Local", "all")).await?;
    let local_managers = publish(
        f,
        &f.org.browser,
        &org,
        a::body("Organization managers", "managers"),
    )
    .await?;
    let mut future = a::body("Future", "all");
    future["starts_at"] = json!(time(Duration::days(1)));
    future["ends_at"] = json!(time(Duration::days(2)));
    publish(f, &f.platform, &platform, future.clone()).await?;
    publish(f, &f.org.browser, &org, future).await?;
    check_expired(f).await?;
    check_elapsed(f).await?;
    let global_id = a::id(&global)?;
    let local_id = a::id(&local)?;
    check_ids(
        f,
        &f.member,
        &a::published(Some(&f.org.organization)),
        &[global_id, local_id],
    )
    .await?;
    check_ids(
        f,
        &f.org.browser,
        &a::published(Some(&f.org.organization)),
        &[global_id, local_id, a::id(&local_managers)?],
    )
    .await?;
    check_ids(
        f,
        &f.platform,
        &a::published(None),
        &[global_id, a::id(&managers)?],
    )
    .await?;
    check_ids(f, &f.member, &a::published(None), &[global_id]).await?;
    let path = a::item(&org, local_id);
    let withdrawn =
        lifecycle::status(f, &f.org.browser, &path, &local, "withdrawn", &a::key()).await?;
    http::expect(&withdrawn, 200, None)?;
    check_ids(
        f,
        &f.member,
        &a::published(Some(&f.org.organization)),
        &[global_id],
    )
    .await?;
    check_pagination(f, &platform, &org).await
}

async fn check_expired(f: &BusinessFixture) -> Result<()> {
    let mut expired = a::body("Expired", "all");
    expired["starts_at"] = json!(time(Duration::days(-2)));
    expired["ends_at"] = json!(time(Duration::seconds(-1)));
    let draft = a::create(f, &f.platform, &a::platform(), &expired, &a::key()).await?;
    http::expect(&draft, 201, None)?;
    let path = a::item(&a::platform(), a::id(&draft)?);
    let key = a::key();
    http::expect(
        &lifecycle::status(f, &f.platform, &path, &draft, "published", &key).await?,
        409,
        Some("announcement_expired"),
    )?;
    lifecycle::check_failure(
        f,
        &f.platform,
        &a::platform(),
        &key,
        a::id(&draft)?,
        "announcement.publish",
        "announcement_expired",
    )
    .await?;
    Ok(())
}

async fn check_elapsed(f: &BusinessFixture) -> Result<()> {
    let mut body = a::body("Elapsed", "all");
    body["starts_at"] = json!(time(Duration::seconds(0)));
    let published = publish(f, &f.platform, &a::platform(), body).await?;
    let id = a::id(&published)?;
    let visible = a::read(f, &f.member, &a::published(None)).await?;
    http::expect(&visible, 200, None)?;
    ensure!(
        visible.body["items"]
            .as_array()
            .context("missing reader items")?
            .iter()
            .any(|item| item["id"] == id),
        "announcement did not become visible at its start"
    );
    let mut tx = f.org.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    sqlx::query("UPDATE console_platform_announcements SET starts_at = NULL, ends_at = NOW() - INTERVAL '1 second', version = version + 1 WHERE id = $1")
        .bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let after = a::read(f, &f.member, &a::published(None)).await?;
    http::expect(&after, 200, None)?;
    ensure!(
        !after.body["items"]
            .as_array()
            .context("missing reader items")?
            .iter()
            .any(|item| item["id"] == id),
        "expired publication remained visible"
    );
    Ok(())
}

async fn check_ids(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    ids: &[&str],
) -> Result<()> {
    let reply = a::read(f, browser, path).await?;
    http::expect(&reply, 200, None)?;
    let items = reply.body["items"]
        .as_array()
        .context("missing published announcements")?;
    let mut actual = BTreeSet::new();
    let mut last_time: Option<chrono::DateTime<chrono::FixedOffset>> = None;
    for item in items {
        let fields = item.as_object().context("invalid published announcement")?;
        ensure!(
            fields.len() == 7
                && [
                    "id",
                    "scope",
                    "title",
                    "body",
                    "published_at",
                    "starts_at",
                    "ends_at"
                ]
                .iter()
                .all(|key| fields.contains_key(*key)),
            "reader exposed management fields"
        );
        let timestamp = item["published_at"]
            .as_str()
            .context("missing publication time")?;
        let timestamp = chrono::DateTime::parse_from_rfc3339(timestamp)?;
        ensure!(
            last_time.is_none_or(|last| last >= timestamp),
            "reader ordering changed"
        );
        last_time = Some(timestamp);
        actual.insert(item["id"].as_str().context("missing published ID")?);
    }
    let expected: BTreeSet<_> = ids.iter().copied().collect();
    ensure!(
        actual == expected && reply.body["pagination"]["total"] == ids.len(),
        "incorrect reader audience or time filtering"
    );
    Ok(())
}

async fn check_pagination(f: &BusinessFixture, platform: &str, org: &str) -> Result<()> {
    for (browser, path) in [(&f.platform, platform), (&f.org.browser, org)] {
        let all = a::read(f, browser, path).await?;
        http::expect(&all, 200, None)?;
        let items = all.body["items"]
            .as_array()
            .context("missing managed announcements")?;
        let total = all.body["pagination"]["total"]
            .as_u64()
            .context("missing total")?;
        ensure!(
            items.len() as u64 == total && total > 1,
            "incorrect management total"
        );
        let page = a::read(f, browser, &format!("{path}?page=2&page_size=1")).await?;
        http::expect(&page, 200, None)?;
        ensure!(
            page.body["items"] == json!([items[1]]) && page.body["pagination"]["total"] == total,
            "unstable management pagination"
        );
    }
    Ok(())
}
