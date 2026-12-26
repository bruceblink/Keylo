//! Check request validation, authorization and database isolation.

use super::{announcements as a, business::BusinessFixture, http};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture, _runtime: &PgPool) -> Result<()> {
    permissions(f).await?;
    input(f).await
}

async fn permissions(f: &BusinessFixture) -> Result<()> {
    let platform = a::platform();
    let org = a::organization(&f.org.organization);
    for path in [
        &platform,
        &a::published(None),
        &a::published(Some(&f.org.organization)),
    ] {
        http::expect(
            &http::anonymous_get(&f.org.router, path).await?,
            401,
            Some("unauthenticated"),
        )?;
    }
    for browser in [&f.org.browser, &f.internal_without_role] {
        http::expect(
            &a::read(f, browser, &platform).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &a::read(f, &f.member, &org).await?,
        403,
        Some("permission_denied"),
    )?;
    for browser in [&f.foreign, &f.platform, &f.org.unselected] {
        http::expect(&a::read(f, browser, &org).await?, 404, Some("not_found"))?;
    }
    http::expect(
        &a::read(f, &f.org.browser, &a::organization(&f.org.same_tenant)).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &a::read(f, &f.member, &a::published(Some(&f.org.foreign_tenant))).await?,
        404,
        Some("not_found"),
    )?;
    let members = a::read(f, &f.org.browser, &f.org.members_path()).await?;
    http::expect(&members, 200, None)?;
    let members = members.body["items"]
        .as_array()
        .context("missing organization members")?;
    ensure!(
        members.iter().any(|m| m["id"] == f.org.actor)
            && members
                .iter()
                .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && members
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !members.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect organization boundary"
    );
    http::expect(
        &a::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &a::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )
}

async fn input(f: &BusinessFixture) -> Result<()> {
    let path = a::platform();
    for query in ["page=0", "page_size=101", "page=1&page=2", "other=1"] {
        http::expect(
            &a::read(f, &f.platform, &format!("{path}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let valid = a::body("Title", "all");
    let mut invalid = vec![
        json!({}),
        json!({"title":"Title","body":"Body","audience":"all","starts_at":null}),
        json!({"title":"Title","body":"Body","audience":"everyone","starts_at":null,"ends_at":null}),
        json!({"title":"Title","body":"Body","audience":"all","starts_at":null,"ends_at":null,"extra":true}),
    ];
    for (field, value) in [
        ("title", json!("")),
        ("title", json!(" leading")),
        ("title", json!("x".repeat(121))),
        ("title", json!("a\nb")),
        ("body", json!("")),
        ("body", json!("trailing ")),
        ("body", json!("x".repeat(3001))),
        ("body", json!("a\tb")),
        ("body", json!("a\rb")),
        ("starts_at", json!("2026-01-01T00:00:00+01:00")),
        ("ends_at", json!(42)),
    ] {
        let mut body = valid.clone();
        body[field] = value;
        invalid.push(body);
    }
    invalid.push(json!({"title":"Title","body":"Body","audience":"all",
        "starts_at":"2026-02-01T00:00:00Z","ends_at":"2026-01-01T00:00:00Z"}));
    for body in invalid {
        http::expect(
            &a::create(f, &f.platform, &path, &body, &a::key()).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    http::expect(
        &a::create(f, &f.org.browser, &path, &valid, &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    let csrf = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &valid,
            &[("idempotency-key", &a::key()), ("x-csrf-token", "invalid")],
        )
        .await?;
    http::expect(&csrf, 403, Some("permission_denied"))?;
    http::expect(
        &f.platform.post(&f.org.router, &path, &valid).await?,
        400,
        Some("validation_failed"),
    )
}

pub(crate) async fn isolation(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let selected = f
        .org
        .unselected
        .write(
            &f.org.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.org.same_tenant}),
        )
        .await?;
    http::expect(&selected, 200, None)?;
    let other = http::Browser::from_reply(&selected)?;
    let created = a::create(
        f,
        &other,
        &a::organization(&f.org.same_tenant),
        &a::body("Other", "all"),
        &a::key(),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = a::id(&created)?;
    let other_path = a::item(&a::organization(&f.org.same_tenant), id);
    http::expect(
        &a::read(f, &f.org.browser, &other_path).await?,
        404,
        Some("not_found"),
    )?;
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.organization)
        .execute(&mut *tx)
        .await?;
    let other_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_announcements WHERE organization_id = $1",
    )
    .bind(&f.org.same_tenant)
    .fetch_one(&mut *tx)
    .await?;
    let visible = a::read(f, &f.member, &a::published(None)).await?;
    http::expect(&visible, 200, None)?;
    let items = visible.body["items"]
        .as_array()
        .context("missing platform reader items")?;
    ensure!(
        items.len() == 1 && items[0]["title"] == "Global",
        "unexpected platform reader items"
    );
    let visible_id = items[0]["id"]
        .as_str()
        .context("missing visible announcement ID")?;
    let platform_rows: Vec<String> =
        sqlx::query_scalar("SELECT id FROM console_platform_announcements ORDER BY id")
            .fetch_all(&mut *tx)
            .await?;
    ensure!(
        other_rows == 0 && platform_rows == [visible_id],
        "announcement RLS exposed another scope"
    );
    tx.rollback().await?;
    Ok(())
}

pub(crate) async fn revocation(f: &BusinessFixture) -> Result<()> {
    let path = a::organization(&f.org.organization);
    let key = a::key();
    let created = a::create(
        f,
        &f.org.browser,
        &path,
        &a::body("Revocation", "all"),
        &key,
    )
    .await?;
    http::expect(&created, 201, None)?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&f.org.actor).bind(super::fixture::ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    http::expect(
        &a::read(f, &f.org.browser, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &a::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?,
        403,
        Some("permission_denied"),
    )?;
    db::revoke_role_from_user(
        &f.org.admin,
        &f.platform_user,
        super::business::PLATFORM_ADMIN,
    )
    .await?;
    http::expect(
        &a::read(f, &f.platform, &a::platform()).await?,
        403,
        Some("permission_denied"),
    )
}
