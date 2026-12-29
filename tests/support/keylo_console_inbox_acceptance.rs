//! Exercise personal inbox visibility and state against the product router.

use super::{
    announcements as a,
    business::{self, BusinessFixture},
    fixture, http,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use chrono::{Duration, SecondsFormat, Utc};
use serde_json::json;

async fn publish(
    f: &BusinessFixture,
    browser: &http::Browser,
    collection: &str,
    body: &serde_json::Value,
) -> Result<http::Reply> {
    let draft = a::create(f, browser, collection, body, &a::key()).await?;
    http::expect(&draft, 201, None)?;
    a::put(
        f,
        browser,
        &format!("{}/{}/status", collection, a::id(&draft)?),
        &json!({"status":"published"}),
        a::etag(&draft)?,
        &a::key(),
    )
    .await
}

async fn page(f: &BusinessFixture, browser: &http::Browser, query: &str) -> Result<http::Reply> {
    let reply = browser
        .get(&f.org.router, &format!("/api/v1/inbox/messages?{query}"))
        .await?;
    http::expect(&reply, 200, None)?;
    Ok(reply)
}

fn count(page: &http::Reply) -> Result<usize> {
    Ok(page.body["items"]
        .as_array()
        .context("missing inbox items")?
        .len())
}

async fn check_delivery_metrics(f: &BusinessFixture) -> Result<()> {
    let foreign = publish(
        f,
        &f.foreign,
        &a::organization(&f.org.foreign_tenant),
        &a::body("Foreign delivery", "all"),
    )
    .await?;
    http::expect(&foreign, 200, None)?;
    for (scope, path, browser, publications) in [
        (
            None,
            "/api/v1/platform/dashboard/health".into(),
            &f.platform,
            2,
        ),
        (
            Some(f.org.organization.as_str()),
            format!(
                "/api/v1/organizations/{}/dashboard/health",
                f.org.organization
            ),
            &f.org.browser,
            3,
        ),
    ] {
        let expected: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM console_inbox_messages WHERE organization_id IS NOT DISTINCT FROM $1",
        )
        .bind(scope)
        .fetch_one(&f.org.admin)
        .await?;
        let reply = browser.get(&f.org.router, &path).await?;
        http::expect(&reply, 200, None)?;
        let data = &reply.body["notification_reach"];
        ensure!(
            expected > 0
                && data["recorded_publications"] == publications
                && data["recipient_records"] == expected
                && data["basis"] == "inbox_recipient_records"
        );
        ensure!(data.as_object().is_some_and(|fields| fields.len() == 4));
        let observed = chrono::DateTime::parse_from_rfc3339(
            reply.body["observed_at"].as_str().context("missing time")?,
        )?;
        let start = chrono::DateTime::parse_from_rfc3339(
            data["window_start"].as_str().context("missing start")?,
        )?;
        ensure!(
            observed - start == Duration::days(7)
                && reply.body["webhook_delivery"] == "unavailable"
        );
    }
    // Old rows still exist, but are excluded by the reporting window.
    sqlx::query(
        "UPDATE console_inbox_delivery_observations
        SET recorded_at = clock_timestamp() - interval '8 days' WHERE organization_id IS NULL",
    )
    .execute(&f.org.admin)
    .await?;
    let old = f
        .platform
        .get(&f.org.router, "/api/v1/platform/dashboard/health")
        .await?;
    http::expect(&old, 200, None)?;
    ensure!(
        old.body["notification_reach"]["recorded_publications"] == 0
            && old.body["notification_reach"]["recipient_records"] == 0
    );
    Ok(())
}

fn message(page: &http::Reply, title: &str) -> Result<String> {
    page.body["items"]
        .as_array()
        .context("missing inbox items")?
        .iter()
        .find(|item| item["title"] == title)
        .and_then(|item| item["id"].as_str())
        .map(str::to_owned)
        .context("missing expected inbox message")
}

async fn update(
    f: &BusinessFixture,
    browser: &http::Browser,
    id: &str,
    etag: &str,
    key: &str,
    read: bool,
    starred: bool,
) -> Result<http::Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("/api/v1/inbox/messages/{id}/state"),
            &json!({"read":read,"starred":starred}),
            &[("if-match", etag), ("idempotency-key", key)],
        )
        .await
}

async fn detail(f: &BusinessFixture, browser: &http::Browser, id: &str) -> Result<http::Reply> {
    browser
        .get(&f.org.router, &format!("/api/v1/inbox/messages/{id}"))
        .await
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &sqlx::PgPool) -> Result<()> {
    let platform = publish(
        f,
        &f.platform,
        &a::platform(),
        &a::body("Inbox global", "all"),
    )
    .await?;
    http::expect(&platform, 200, None)?;
    let managers = publish(
        f,
        &f.platform,
        &a::platform(),
        &a::body("Inbox managers", "managers"),
    )
    .await?;
    http::expect(&managers, 200, None)?;
    let org = a::organization(&f.org.organization);
    let local = publish(f, &f.org.browser, &org, &a::body("Inbox local", "all")).await?;
    http::expect(&local, 200, None)?;
    let local_managers = publish(
        f,
        &f.org.browser,
        &org,
        &a::body("Inbox local managers", "managers"),
    )
    .await?;
    http::expect(&local_managers, 200, None)?;
    let mut future = a::body("Inbox future", "all");
    future["starts_at"] =
        json!((Utc::now() + Duration::days(1)).to_rfc3339_opts(SecondsFormat::Secs, true));
    http::expect(&publish(f, &f.org.browser, &org, &future).await?, 200, None)?;
    check_delivery_metrics(f).await?;

    let all = page(f, &f.member, "q=Inbox&page_size=100").await?;
    ensure!(
        count(&all)? == 2 && all.body["unread_count"] == 2,
        "incorrect member audience"
    );
    let global_id = message(&all, "Inbox global")?;
    let local_id = message(&all, "Inbox local")?;
    ensure!(
        count(&page(f, &f.org.browser, "q=Inbox&page_size=100").await?)? == 3,
        "missing organization manager message"
    );
    ensure!(
        count(&page(f, &f.platform, "q=Inbox&page_size=100").await?)? == 2,
        "incorrect platform manager audience"
    );
    ensure!(
        count(&page(f, &f.internal_without_role, "q=Inbox&page_size=100").await?)? == 1,
        "incorrect platform audience"
    );
    ensure!(
        count(&page(f, &f.foreign, "q=Inbox&page_size=100").await?)? == 1,
        "organization message crossed boundary"
    );
    http::expect(
        &detail(f, &f.foreign, &local_id).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &detail(f, &f.org.browser, &local_id).await?,
        404,
        Some("not_found"),
    )?;
    check_state(f, &global_id, &local_id).await?;
    check_republication(f, &org, &local, &local_id).await?;
    check_permission_change(f, &org).await?;
    check_switch(f, &global_id, &local_id).await?;
    super::inbox_failure::check(f, runtime).await
}

async fn check_republication(
    f: &BusinessFixture,
    org: &str,
    publication: &http::Reply,
    id: &str,
) -> Result<()> {
    let original = detail(f, &f.member, id).await?;
    http::expect(&original, 200, None)?;
    let key = a::key();
    let marked = update(f, &f.member, id, a::etag(&original)?, &key, true, true).await?;
    http::expect(&marked, 200, None)?;
    let path = a::item(org, a::id(publication)?);
    let withdrawn = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"withdrawn"}),
        a::etag(publication)?,
        &a::key(),
    )
    .await?;
    http::expect(&withdrawn, 200, None)?;
    http::expect(&detail(f, &f.member, id).await?, 404, Some("not_found"))?;
    http::expect(
        &f.member
            .get(&f.org.router, &format!("/api/v1/operations/{key}"))
            .await?,
        404,
        Some("not_found"),
    )?;
    let draft = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"draft"}),
        a::etag(&withdrawn)?,
        &a::key(),
    )
    .await?;
    http::expect(&draft, 200, None)?;
    let republished = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"published"}),
        a::etag(&draft)?,
        &a::key(),
    )
    .await?;
    http::expect(&republished, 200, None)?;
    let page = page(f, &f.member, "q=Inbox%20local&scope=organization").await?;
    let new_id = message(&page, "Inbox local")?;
    ensure!(
        new_id != id && count(&page)? == 1,
        "republish reused an old receipt"
    );
    let new = detail(f, &f.member, &new_id).await?;
    http::expect(&new, 200, None)?;
    ensure!(
        new.body["read_at"].is_null() && new.body["starred"] == false,
        "republish reused state"
    );
    Ok(())
}

async fn check_permission_change(f: &BusinessFixture, org: &str) -> Result<()> {
    let session = f.member.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    let user = session.body["user"]["id"]
        .as_str()
        .context("missing session user")?;
    let principal = fixture::principal(&f.org.admin, user).await?;
    keylo::db::assign_organization_role(
        &f.org.admin,
        &f.org.organization,
        &principal,
        fixture::ADMIN_ROLE,
        None,
    )
    .await?;
    let published = publish(
        f,
        &f.org.browser,
        org,
        &a::body("Inbox restricted", "managers"),
    )
    .await?;
    http::expect(&published, 200, None)?;
    let id = message(
        &page(f, &f.member, "q=Inbox%20restricted").await?,
        "Inbox restricted",
    )?;
    let mut tx = f.org.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&principal).bind(fixture::ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    ensure!(
        count(&page(f, &f.member, "q=Inbox%20restricted").await?)? == 0,
        "revoked audience remained visible"
    );
    http::expect(&detail(f, &f.member, &id).await?, 404, Some("not_found"))?;
    Ok(())
}

async fn check_state(f: &BusinessFixture, global: &str, local: &str) -> Result<()> {
    let original = detail(f, &f.member, global).await?;
    http::expect(&original, 200, None)?;
    let version = a::etag(&original)?;
    let key = a::key();
    let changed = update(f, &f.member, global, version, &key, true, true).await?;
    http::expect(&changed, 200, None)?;
    ensure!(
        changed.body["read_at"].is_string() && changed.body["starred"] == true,
        "state not changed"
    );
    a::same(
        &changed,
        &update(f, &f.member, global, version, &key, true, true).await?,
    )?;
    let unchanged = update(
        f,
        &f.member,
        global,
        a::etag(&changed)?,
        &a::key(),
        true,
        true,
    )
    .await?;
    http::expect(&unchanged, 200, None)?;
    ensure!(
        a::etag(&unchanged)? == a::etag(&changed)?,
        "same state changed version"
    );
    let stale = update(f, &f.member, global, version, &a::key(), false, false).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let first_key = a::key();
    let second_key = a::key();
    let (first, second) = tokio::join!(
        update(
            f,
            &f.member,
            global,
            a::etag(&changed)?,
            &first_key,
            false,
            true
        ),
        update(
            f,
            &f.member,
            global,
            a::etag(&changed)?,
            &second_key,
            true,
            false
        )
    );
    let (first, second) = (first?, second?);
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort();
    ensure!(
        statuses == [200, 412],
        "concurrent changes did not reject stale version"
    );
    let receipt = f
        .member
        .get(&f.org.router, &format!("/api/v1/operations/{key}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["resource_id"] == global,
        "incorrect personal receipt"
    );
    http::expect(
        &f.foreign
            .get(&f.org.router, &format!("/api/v1/operations/{key}"))
            .await?,
        404,
        Some("not_found"),
    )?;
    let filtered = page(
        f,
        &f.member,
        "q=Inbox%20local&scope=organization&status=unread&starred=false&page=1&page_size=1",
    )
    .await?;
    ensure!(
        count(&filtered)? == 1
            && message(&filtered, "Inbox local")? == local
            && filtered.body["pagination"]["total"] == 1,
        "incorrect inbox filter"
    );
    for query in [
        "q=",
        "q=a&q=b",
        "status=unknown",
        "scope=other",
        "starred=1",
        "page=0",
        "page_size=101",
        "other=1",
    ] {
        http::expect(
            &f.member
                .get(&f.org.router, &format!("/api/v1/inbox/messages?{query}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let current = detail(f, &f.member, global).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        a::etag(&current)? != version,
        "state version did not change"
    );
    Ok(())
}

async fn check_switch(f: &BusinessFixture, global: &str, local: &str) -> Result<()> {
    let before = detail(f, &f.member, global).await?;
    http::expect(&before, 200, None)?;
    let session = f.member.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    let user = session.body["user"]["id"]
        .as_str()
        .context("missing session user")?;
    let principal = fixture::principal(&f.org.admin, user).await?;
    keylo::db::upsert_organization_membership(
        &f.org.admin,
        &f.org.same_tenant,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    keylo::db::assign_organization_role(
        &f.org.admin,
        &f.org.same_tenant,
        &principal,
        fixture::MEMBER_ROLE,
        None,
    )
    .await?;
    let selected = f
        .member
        .write(
            &f.org.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.org.same_tenant}),
        )
        .await?;
    http::expect(&selected, 200, None)?;
    let browser = http::Browser::from_reply(&selected)?;
    let other = page(f, &browser, "q=Inbox&page_size=100").await?;
    ensure!(
        count(&other)? == 1 && message(&other, "Inbox global")? == global,
        "platform state changed across organizations"
    );
    let after = detail(f, &browser, global).await?;
    http::expect(&after, 200, None)?;
    ensure!(
        before.body == after.body && a::etag(&before)? == a::etag(&after)?,
        "platform state was not preserved"
    );
    http::expect(&detail(f, &browser, local).await?, 404, Some("not_found"))?;
    let (newcomer, _) = business::actor(
        &f.org,
        "external_customer",
        Some(&f.org.organization),
        Some(fixture::MEMBER_ROLE),
    )
    .await?;
    ensure!(
        count(&page(f, &newcomer, "q=Inbox").await?)? == 0,
        "historical messages were backfilled"
    );
    Ok(())
}
