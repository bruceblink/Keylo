//! 使用真实路由和隔离 PostgreSQL 核对目录筛选与组织权限。

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;

use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use business::BusinessFixture;
use http::{Browser, Reply};
use keylo::{config::Config, keylo_console, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

fn path_query(path: &str, pairs: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    format!("{path}?{query}")
}

async fn read(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    pairs: &[(&str, &str)],
) -> Result<Reply> {
    let reply = browser.get(&f.org.router, &path_query(path, pairs)).await?;
    http::expect(&reply, 200, None)?;
    Ok(reply)
}

fn items(reply: &Reply) -> Result<&Vec<Value>> {
    reply.body["items"].as_array().context("missing list items")
}

fn total(reply: &Reply) -> Result<u64> {
    reply.body["pagination"]["total"]
        .as_u64()
        .context("missing total")
}

async fn member_and_role_queries(f: &BusinessFixture) -> Result<()> {
    let members = f.org.members_path();
    let all = read(f, &f.org.browser, &members, &[]).await?;
    let active = read(f, &f.org.browser, &members, &[("status", "active")]).await?;
    let disabled = read(f, &f.org.browser, &members, &[("status", "disabled")]).await?;
    ensure!(
        total(&all)? == total(&active)? + total(&disabled)?,
        "member status totals"
    );
    ensure!(
        items(&disabled)?.iter().any(|m| m["id"] == f.org.disabled),
        "disabled member missing"
    );
    let target = read(
        f,
        &f.org.browser,
        &members,
        &[("q", "ORG-TARGET"), ("status", "active")],
    )
    .await?;
    ensure!(
        total(&target)? == 1 && items(&target)?[0]["id"] == f.org.target,
        "member query"
    );
    let empty = read(
        f,
        &f.org.browser,
        &members,
        &[("q", "org-target"), ("status", "disabled")],
    )
    .await?;
    ensure!(
        total(&empty)? == 0 && items(&empty)?.is_empty(),
        "member filter intersection"
    );
    let roles = f.org.roles_path();
    for (q, id) in [
        ("组织管理员", fixture::ADMIN_ROLE),
        ("organization ADMINISTRATOR", fixture::ADMIN_ROLE),
        ("普通成员", fixture::MEMBER_ROLE),
        ("STANDARD MEMBER", fixture::MEMBER_ROLE),
        ("acceptance_custom", fixture::CUSTOM_ROLE),
    ] {
        let result = read(f, &f.org.browser, &roles, &[("q", q), ("status", "active")]).await?;
        ensure!(
            total(&result)? == 1 && items(&result)?[0]["id"] == id,
            "role name query"
        );
    }
    let hidden = read(f, &f.org.browser, &roles, &[("q", "acceptance_service")]).await?;
    ensure!(total(&hidden)? == 0, "hidden role leaked");
    let bound = format!("{roles}/{}/members", fixture::MEMBER_ROLE);
    let result = read(
        f,
        &f.org.browser,
        &bound,
        &[("q", "org-target"), ("status", "active")],
    )
    .await?;
    ensure!(
        total(&result)? == 1 && items(&result)?[0]["id"] == f.org.target,
        "direct member query"
    );
    let beyond = read(
        f,
        &f.org.browser,
        &bound,
        &[("q", "org-target"), ("page", "2"), ("page_size", "1")],
    )
    .await?;
    ensure!(
        total(&beyond)? == 1 && items(&beyond)?.is_empty(),
        "filtered page boundary"
    );
    Ok(())
}

async fn boundaries(f: &BusinessFixture) -> Result<()> {
    let members = f.org.members_path();
    let all = read(f, &f.org.browser, &members, &[]).await?;
    ensure!(
        items(&all)?.iter().any(|m| m["id"] == f.org.actor)
            && items(&all)?
                .iter()
                .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && items(&all)?.iter().all(|m| m["id"] != f.org.foreign_member),
        "member identities or organization scope"
    );
    let assignments = read(f, &f.org.browser, &f.org.member_roles_path(), &[]).await?;
    ensure!(
        assignments.body["role_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id == fixture::MEMBER_ROLE)),
        "direct member role assignment missing"
    );
    http::expect(
        &http::anonymous_get(&f.org.router, &format!("{members}?q=org")).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [&f.org.unselected, &f.foreign, &f.platform] {
        http::expect(
            &browser
                .get(&f.org.router, &format!("{members}?q=org"))
                .await?,
            404,
            Some("not_found"),
        )?;
    }
    let same_tenant = format!("/api/v1/organizations/{}/members?q=org", f.org.same_tenant);
    http::expect(
        &f.org.browser.get(&f.org.router, &same_tenant).await?,
        404,
        Some("not_found"),
    )?;
    let platform = read(f, &f.platform, "/api/v1/session", &[]).await?;
    ensure!(
        platform.body["user"]["id"] == f.platform_user,
        "platform actor identity"
    );
    http::expect(
        &f.internal_without_role
            .get(&f.org.router, "/api/v1/platform/parameters?q=workbench")
            .await?,
        403,
        Some("permission_denied"),
    )?;
    for suffix in [
        "?q=",
        "?q=%20",
        "?q=%00",
        "?q=%0Afoo",
        "?q=a&q=b",
        "?status=deleted",
        "?status=active&status=disabled",
        "?unknown=1",
        "?page_size=101",
    ] {
        let reply = f
            .org
            .browser
            .get(&f.org.router, &format!("{members}{suffix}"))
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    let long = path_query(&members, &[("q", &"界".repeat(101))]);
    let reply = f.org.browser.get(&f.org.router, &long).await?;
    http::expect(&reply, 400, Some("validation_failed"))?;
    let foreign = format!(
        "/api/v1/organizations/{}/members?q=org",
        f.org.foreign_tenant
    );
    http::expect(
        &f.org.browser.get(&f.org.router, &foreign).await?,
        404,
        Some("not_found"),
    )?;
    let files = format!(
        "/api/v1/organizations/{}/files?q=anything",
        f.org.organization
    );
    http::expect(
        &f.member.get(&f.org.router, &files).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

async fn disabled_role_query(f: &BusinessFixture) -> Result<()> {
    let path = f.org.roles_path();
    let created = write(
        f,
        &f.org.browser,
        &path,
        json!({"name":"目录%_角色","permissions":["organization.members.read"]}),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"].as_str().context("missing role id")?;
    let role = format!("{path}/{id}");
    let context = read(f, &f.org.browser, &format!("{role}/edit-context"), &[]).await?;
    let etag = context
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing role version")?;
    let key = uuid::Uuid::new_v4().simple().to_string();
    let disabled = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{role}/status"),
            &json!({"status":"disabled"}),
            &[("if-match", etag), ("idempotency-key", &key)],
        )
        .await?;
    http::expect(&disabled, 200, None)?;
    let matched = read(
        f,
        &f.org.browser,
        &path,
        &[("q", "目录%_"), ("status", "disabled")],
    )
    .await?;
    let active = read(
        f,
        &f.org.browser,
        &path,
        &[("q", "目录%_"), ("status", "active")],
    )
    .await?;
    ensure!(
        total(&matched)? == 1 && items(&matched)?[0]["id"] == id && total(&active)? == 0,
        "role status filter"
    );
    Ok(())
}

async fn write(f: &BusinessFixture, browser: &Browser, path: &str, body: Value) -> Result<Reply> {
    let key = uuid::Uuid::new_v4().simple().to_string();
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            path,
            &body,
            &[("idempotency-key", &key)],
        )
        .await
}

async fn file_queries(f: &BusinessFixture) -> Result<()> {
    let path = format!("/api/v1/organizations/{}/files", f.org.organization);
    for name in ["Alpha%_one.csv", "alphaXZone.csv", "Alpha%_two.csv"] {
        let reply = write(
            f,
            &f.org.browser,
            &path,
            json!({"name":name,"media_type":"text/csv","content_base64":"YSxiCg=="}),
        )
        .await?;
        http::expect(&reply, 201, None)?;
    }
    let first = read(
        f,
        &f.org.browser,
        &path,
        &[("q", "aLpHa%_"), ("page_size", "1")],
    )
    .await?;
    let second = read(
        f,
        &f.org.browser,
        &path,
        &[("q", "aLpHa%_"), ("page_size", "1"), ("page", "2")],
    )
    .await?;
    let third = read(
        f,
        &f.org.browser,
        &path,
        &[("q", "aLpHa%_"), ("page_size", "1"), ("page", "3")],
    )
    .await?;
    ensure!(
        total(&first)? == 2 && total(&second)? == 2 && total(&third)? == 2,
        "literal file totals"
    );
    ensure!(
        items(&first)?.len() == 1 && items(&second)?.len() == 1 && items(&third)?.is_empty(),
        "file pagination"
    );
    ensure!(
        items(&first)?[0]["id"] != items(&second)?[0]["id"],
        "duplicate file page"
    );
    Ok(())
}

async fn announcement_queries(f: &BusinessFixture, platform: bool) -> Result<()> {
    let (browser, path) = if platform {
        (&f.platform, "/api/v1/platform/announcements".to_owned())
    } else {
        (
            &f.org.browser,
            format!("/api/v1/organizations/{}/announcements", f.org.organization),
        )
    };
    for (title, audience, publish) in [
        ("Needle%_ visible", "all", true),
        ("Needle%_ managers", "managers", true),
        ("Needle%_ draft", "all", false),
        ("NeedleXX", "all", true),
    ] {
        let draft = write(f, browser, &path, json!({"title":title,"body":"private-body-only","audience":audience,"starts_at":null,"ends_at":null})).await?;
        http::expect(&draft, 201, None)?;
        if publish {
            let id = draft.body["id"]
                .as_str()
                .context("missing announcement id")?;
            let etag = draft
                .headers
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .context("missing etag")?;
            let key = uuid::Uuid::new_v4().simple().to_string();
            let reply = browser
                .write_with_headers(
                    &f.org.router,
                    Method::PUT,
                    &format!("{path}/{id}/status"),
                    &json!({"status":"published"}),
                    &[("if-match", etag), ("idempotency-key", &key)],
                )
                .await?;
            http::expect(&reply, 200, None)?;
        }
    }
    let future = (chrono::Utc::now() + chrono::Duration::days(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let draft = write(
        f, browser, &path,
        json!({"title":"Needle%_ future","body":"private-body-only","audience":"all","starts_at":future,"ends_at":null}),
    ).await?;
    http::expect(&draft, 201, None)?;
    let id = draft.body["id"]
        .as_str()
        .context("missing future announcement id")?;
    let etag = draft
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing etag")?;
    let key = uuid::Uuid::new_v4().simple().to_string();
    let published_future = browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{path}/{id}/status"),
            &json!({"status":"published"}),
            &[("if-match", etag), ("idempotency-key", &key)],
        )
        .await?;
    http::expect(&published_future, 200, None)?;
    let matching = read(f, browser, &path, &[("q", "needle%_")]).await?;
    let published = read(
        f,
        browser,
        &path,
        &[("q", "needle%_"), ("status", "published")],
    )
    .await?;
    let draft = read(f, browser, &path, &[("status", "draft")]).await?;
    let body = read(f, browser, &path, &[("q", "private-body-only")]).await?;
    ensure!(
        total(&matching)? == 4
            && total(&published)? == 3
            && total(&draft)? == 1
            && total(&body)? == 0,
        "announcement filters"
    );
    let reader = if platform {
        "/api/v1/published-announcements".to_owned()
    } else {
        format!(
            "/api/v1/organizations/{}/published-announcements",
            f.org.organization
        )
    };
    let visible = read(f, &f.member, &reader, &[("q", "needle%_")]).await?;
    ensure!(
        total(&visible)? == if platform { 1 } else { 2 },
        "published audience or draft leaked"
    );
    let invalid = f
        .member
        .get(&f.org.router, &format!("{reader}?status=published"))
        .await?;
    http::expect(&invalid, 400, Some("validation_failed"))?;
    Ok(())
}

async fn parameter_queries(f: &BusinessFixture) -> Result<()> {
    for (browser, path) in [
        (&f.platform, "/api/v1/platform/parameters".to_owned()),
        (
            &f.org.browser,
            format!("/api/v1/organizations/{}/parameters", f.org.organization),
        ),
    ] {
        let all = read(f, browser, &path, &[]).await?;
        let filtered = read(f, browser, &path, &[("q", "SHOW_ACTIVITY")]).await?;
        let empty = read(f, browser, &path, &[("q", "%_")]).await?;
        ensure!(
            total(&all)? == 3 && total(&filtered)? == 1 && total(&empty)? == 0,
            "parameter query"
        );
        ensure!(
            items(&filtered)?[0]["key"] == "workbench.show_activity",
            "parameter key"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn directory_queries_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = BusinessFixture::create(&admin, &runtime).await?;
        member_and_role_queries(&f)
            .await
            .context("members and roles")?;
        disabled_role_query(&f).await.context("role status")?;
        boundaries(&f)
            .await
            .context("query and access boundaries")?;
        file_queries(&f).await.context("files")?;
        announcement_queries(&f, true)
            .await
            .context("platform announcements")?;
        announcement_queries(&f, false)
            .await
            .context("organization announcements")?;
        parameter_queries(&f).await.context("parameters")
    })
    .await
}
