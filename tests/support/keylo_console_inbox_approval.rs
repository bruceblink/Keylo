//! Approval creates only the recipients' own inbox records after execution.

use super::{announcements as a, business::BusinessFixture, http};
use anyhow::{ensure, Context, Result};
use keylo::db;
use sqlx::{Postgres, Transaction};

async fn user(f: &BusinessFixture, browser: &http::Browser) -> Result<String> {
    let session = browser.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    Ok(session.body["user"]["id"]
        .as_str()
        .context("missing user")?
        .into())
}

async fn scoped_count(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    organization: &str,
    tenant: &str,
    announcement: &str,
    target_user: &str,
) -> Result<i64> {
    sqlx::query(
        "SELECT set_config('keylo.inbox_user_id', $1, true),
        set_config('keylo.inbox_organization_id', $2, true),
        set_config('keylo.inbox_tenant_id', $3, true)",
    )
    .bind(user)
    .bind(organization)
    .bind(tenant)
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM console_inbox_messages
        WHERE organization_announcement_id = $1 AND user_id = $2",
    )
    .bind(announcement)
    .bind(target_user)
    .fetch_one(&mut **tx)
    .await?)
}

pub(crate) async fn published(f: &BusinessFixture, runtime: &sqlx::PgPool, id: &str) -> Result<()> {
    let member = user(f, &f.member).await?;
    let admin = user(f, &f.org.browser).await?;
    let mut setup = f.org.admin.begin().await?;
    db::set_global_scope(&mut setup).await?;
    let tenant: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(&f.org.organization)
        .fetch_one(&mut *setup)
        .await?;
    setup.commit().await?;

    let title = title(f, id).await?;
    let page = member_page(f, &title).await?;
    http::expect(&page, 200, None)?;
    let items = page.body["items"]
        .as_array()
        .context("missing inbox items")?;
    ensure!(
        items.len() == 1
            && items[0]["title"] == title
            && items[0]["scope"] == "organization"
            && items[0]["read_at"].is_null()
            && items[0]["starred"] == false,
        "approval did not create exactly one unread message"
    );
    let mut tx = runtime.begin().await?;
    ensure!(
        scoped_count(&mut tx, &member, &f.org.organization, &tenant, id, &member).await? == 1,
        "member receipt missing or duplicated"
    );
    ensure!(
        scoped_count(&mut tx, &member, &f.org.organization, &tenant, id, &admin).await? == 0,
        "another recipient is visible"
    );
    ensure!(
        scoped_count(&mut tx, &member, &f.org.same_tenant, &tenant, id, &member).await? == 0,
        "another organization is visible"
    );
    ensure!(
        scoped_count(&mut tx, &member, "", "", id, &member).await? == 0,
        "organization receipt visible without selection"
    );
    ensure!(
        scoped_count(
            &mut tx,
            &member,
            &f.org.organization,
            "wrong-tenant",
            id,
            &member
        )
        .await?
            == 0,
        "another tenant is visible"
    );
    tx.rollback().await?;
    Ok(())
}

pub(crate) async fn unpublished(f: &BusinessFixture, id: &str) -> Result<()> {
    let title = title(f, id).await?;
    let page = member_page(f, &title).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["items"]
            .as_array()
            .context("missing inbox items")?
            .is_empty(),
        "unpublished announcement reached the inbox"
    );
    Ok(())
}

async fn title(f: &BusinessFixture, id: &str) -> Result<String> {
    let path = a::item(&a::organization(&f.org.organization), id);
    let announcement = a::read(f, &f.org.browser, &path).await?;
    http::expect(&announcement, 200, None)?;
    Ok(announcement.body["title"]
        .as_str()
        .context("missing title")?
        .into())
}

async fn member_page(f: &BusinessFixture, title: &str) -> Result<http::Reply> {
    let encoded: String = url::form_urlencoded::byte_serialize(title.as_bytes()).collect();
    f.member
        .get(
            &f.org.router,
            &format!("/api/v1/inbox/messages?q={encoded}"),
        )
        .await
}
