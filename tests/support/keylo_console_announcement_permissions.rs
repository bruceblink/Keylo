//! Verify independent read, write and publish permissions for custom roles.

use super::{
    announcements as a,
    business::{self, BusinessFixture},
    http, lifecycle,
};
use anyhow::{ensure, Context, Result};
use keylo::db;

async fn role(f: &BusinessFixture, name: &str, scope: &str, permissions: &[&str]) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', false, $2)")
        .bind(name).bind(scope).execute(&mut *tx).await?;
    let permissions: Vec<_> = permissions.iter().map(|p| p.to_string()).collect();
    let count = sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = ANY($2)")
        .bind(name).bind(&permissions).execute(&mut *tx).await?.rows_affected();
    ensure!(count == permissions.len() as u64, "missing test permission");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    role(
        f,
        "announcement-platform-writer",
        "platform",
        &["platform.announcements.write"],
    )
    .await?;
    role(
        f,
        "announcement-platform-publisher",
        "platform",
        &["platform.announcements.publish"],
    )
    .await?;
    role(
        f,
        "announcement-org-publisher",
        "organization",
        &["organization.announcements.publish"],
    )
    .await?;
    role(
        f,
        "announcement-org-reader",
        "organization",
        &["organization.announcements.read"],
    )
    .await?;
    let (writer, _) = business::actor(
        &f.org,
        "internal_employee",
        None,
        Some("announcement-platform-writer"),
    )
    .await?;
    let (platform_publisher, _) = business::actor(
        &f.org,
        "internal_employee",
        None,
        Some("announcement-platform-publisher"),
    )
    .await?;
    let (org_publisher, _) = business::actor(
        &f.org,
        "external_customer",
        Some(&f.org.organization),
        Some("announcement-org-publisher"),
    )
    .await?;
    let (reader, _) = business::actor(
        &f.org,
        "external_customer",
        Some(&f.org.organization),
        Some("announcement-org-reader"),
    )
    .await?;
    let platform = a::platform();
    let org = a::organization(&f.org.organization);
    http::expect(
        &a::read(f, &writer, &platform).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &a::create(f, &writer, &platform, &a::body("Denied", "all"), &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(&a::read(f, &reader, &org).await?, 200, None)?;
    http::expect(
        &a::create(f, &reader, &org, &a::body("Denied", "all"), &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &a::read(f, &org_publisher, &org).await?,
        403,
        Some("permission_denied"),
    )?;
    let draft = a::create(
        f,
        &f.org.browser,
        &org,
        &a::body("Permission test", "all"),
        &a::key(),
    )
    .await?;
    http::expect(&draft, 201, None)?;
    let path = a::item(&org, a::id(&draft)?);
    http::expect(
        &lifecycle::status(f, &org_publisher, &path, &draft, "published", &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    check_manager_titles(
        f,
        &platform_publisher,
        &a::published(None),
        &["Global", "Platform managers"],
    )
    .await?;
    check_manager_titles(
        f,
        &org_publisher,
        &a::published(Some(&f.org.organization)),
        &["Global", "Organization managers"],
    )
    .await?;
    Ok(())
}

async fn check_manager_titles(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    expected: &[&str],
) -> Result<()> {
    let reply = a::read(f, browser, path).await?;
    http::expect(&reply, 200, None)?;
    let items = reply.body["items"]
        .as_array()
        .context("missing reader announcements")?;
    let titles: Vec<_> = items
        .iter()
        .filter_map(|item| item["title"].as_str())
        .collect();
    ensure!(
        titles.len() == expected.len() && expected.iter().all(|title| titles.contains(title)),
        "incorrect manager audience"
    );
    Ok(())
}
