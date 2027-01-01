//! Verify session boundaries, permission counts and dependency recovery.

use super::{
    app,
    business::{self, BusinessFixture},
    config, http, requests as w,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    for org in [None, Some(f.org.organization.as_str())] {
        http::expect(
            &http::anonymous_get(&f.org.router, &w::path(org)).await?,
            401,
            Some("unauthenticated"),
        )?;
    }
    let platform = w::path(None);
    let organization = w::path(Some(&f.org.organization));
    for path in [&platform, &organization] {
        let reply = f
            .member
            .get_with_headers(
                &f.org.router,
                path,
                &[("origin", "https://other.example.test")],
            )
            .await?;
        http::expect(&reply, 403, Some("permission_denied"))?;
        for query in ["page=1", "other=1", "page_size=1"] {
            http::expect(
                &w::read(f, &f.member, &format!("{path}?{query}")).await?,
                400,
                Some("validation_failed"),
            )?;
        }
    }
    for browser in [&f.internal_without_role, &f.org.browser, &f.member] {
        let reply = w::read(f, browser, &platform).await?;
        http::expect(&reply, 200, None)?;
        ensure!(
            reply.body["scope"] == "platform"
                && reply.body.get("organization_id").is_none()
                && reply.body["counts"] == json!({})
                && reply.body["recent_activity"] == json!([]),
            "platform workbench used organization permissions"
        );
        super::content::defaults(&reply)?;
    }
    let platform = w::read(f, &f.platform, &platform).await?;
    http::expect(&platform, 200, None)?;
    ensure!(
        platform.body["counts"] == json!({"dictionaries":0,"parameters":3,"announcements":0}),
        "incorrect platform counts"
    );
    let member = w::read(f, &f.member, &organization).await?;
    http::expect(&member, 200, None)?;
    ensure!(
        member.body["scope"] == "organization"
            && member.body["organization_id"] == f.org.organization
            && member.body["counts"] == json!({})
            && member.body["recent_activity"] == json!([]),
        "member saw management data"
    );
    super::content::defaults(&member)?;
    let admin = w::read(f, &f.org.browser, &organization).await?;
    http::expect(&admin, 200, None)?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM organization_memberships WHERE organization_id = $1 AND status = 'active'")
        .bind(&f.org.organization).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    ensure!(
        admin.body["counts"]
            == json!({"members":members,"dictionaries":0,"parameters":3,"announcements":0}),
        "incorrect organization counts"
    );
    ensure!(
        admin.body["recent_activity"] == json!([]),
        "installation or setup appeared in activity"
    );
    for browser in [&f.foreign, &f.platform, &f.org.unselected] {
        http::expect(
            &w::read(f, browser, &organization).await?,
            404,
            Some("not_found"),
        )?;
    }
    http::expect(
        &w::read(f, &f.org.browser, &w::path(Some(&f.org.same_tenant))).await?,
        404,
        Some("not_found"),
    )?;
    fixture_boundaries(f).await
}

async fn fixture_boundaries(f: &BusinessFixture) -> Result<()> {
    let members = w::read(f, &f.org.browser, &f.org.members_path()).await?;
    http::expect(&members, 200, None)?;
    let items = members.body["items"]
        .as_array()
        .context("missing organization members")?;
    ensure!(
        items.iter().any(|m| m["id"] == f.org.actor)
            && items
                .iter()
                .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && items
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !items.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect fixture membership boundary"
    );
    http::expect(
        &w::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &w::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )
}

pub(crate) async fn isolation_and_revocation(f: &BusinessFixture) -> Result<()> {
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
    let other_path = w::path(Some(&f.org.same_tenant));
    let other_view = w::read(f, &other, &other_path).await?;
    http::expect(&other_view, 200, None)?;
    ensure!(
        other_view.body["organization_id"] == f.org.same_tenant,
        "incorrect selected organization"
    );
    http::expect(
        &w::read(f, &f.org.browser, &other_path).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &w::read(f, &other, &w::path(Some(&f.org.organization))).await?,
        404,
        Some("not_found"),
    )?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&f.org.actor).bind(super::fixture::ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    let revoked = w::read(f, &f.org.browser, &w::path(Some(&f.org.organization))).await?;
    http::expect(&revoked, 200, None)?;
    ensure!(
        revoked.body["counts"] == json!({}) && revoked.body["recent_activity"] == json!([]),
        "revoked organization permissions remained visible"
    );
    db::revoke_role_from_user(&f.org.admin, &f.platform_user, business::PLATFORM_ADMIN).await?;
    let platform = w::read(f, &f.platform, &w::path(None)).await?;
    http::expect(&platform, 200, None)?;
    ensure!(
        platform.body["counts"] == json!({}) && platform.body["recent_activity"] == json!([]),
        "revoked platform permissions remained visible"
    );
    Ok(())
}

pub(crate) async fn dependency_failure(f: &BusinessFixture) -> Result<()> {
    sqlx::raw_sql(
        "ALTER TABLE console_platform_parameters RENAME TO test_hidden_platform_parameters",
    )
    .execute(&f.org.admin)
    .await?;
    let platform = w::read(f, &f.platform, &w::path(None)).await;
    let org = w::read(f, &f.member, &w::path(Some(&f.org.organization))).await;
    sqlx::raw_sql(
        "ALTER TABLE test_hidden_platform_parameters RENAME TO console_platform_parameters",
    )
    .execute(&f.org.admin)
    .await?;
    http::expect(&platform?, 503, Some("unavailable"))?;
    http::expect(&org?, 503, Some("unavailable"))?;
    http::expect(
        &w::read(f, &f.member, &w::path(Some(&f.org.organization))).await?,
        200,
        None,
    )
}

pub(crate) async fn rate_limit(f: &BusinessFixture) -> Result<()> {
    let mut config = config::configuration(&w::key(), http::ORIGIN)?;
    // The product uses PostgreSQL whenever a pool is present. A new router
    // alone shares the existing workbench bucket with earlier requests.
    config.security_state_namespace = format!("console-workbench-{}", w::key());
    config.auth_global_rate_limit_max_requests = 1;
    let now = chrono::Utc::now().timestamp();
    config.auth_rate_limit_window_seconds = if 3600 - now.rem_euclid(3600) > 60 {
        3600
    } else {
        3601
    };
    let namespace = config.security_state_namespace.clone();
    let router = app(config, &f.org.admin)?;
    let first = http::anonymous_get(&router, &w::path(None)).await?;
    http::expect(&first, 401, Some("unauthenticated"))?;
    let limited = http::anonymous_get(&router, &w::path(None)).await?;
    http::expect(&limited, 429, Some("rate_limited"))?;
    ensure!(
        limited.headers.get("retry-after").is_some(),
        "rate limit missing retry delay"
    );
    let stored: (i64, i64) = sqlx::query_as(
        "SELECT count(*), COALESCE(sum(\"count\"), 0)::bigint FROM security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key = 'console.business.read' AND scope = 'source'",
    )
    .bind(&namespace)
    .fetch_one(&f.org.admin)
    .await?;
    ensure!(
        stored == (1, 2),
        "workbench rate decisions were not recorded in one bucket"
    );
    Ok(())
}

pub(crate) async fn disabled_modes(f: &BusinessFixture) -> Result<()> {
    for mode in [
        keylo::config::KeyloMode::StandaloneIam,
        keylo::config::KeyloMode::StandalonePki,
    ] {
        let mut config = config::configuration(&w::key(), http::ORIGIN)?;
        config.mode = mode;
        let router = app(config, &f.org.admin)?;
        for path in [w::path(None), w::path(Some(&f.org.organization))] {
            http::expect(
                &http::anonymous_get(&router, &path).await?,
                404,
                Some("not_found"),
            )?;
        }
    }
    Ok(())
}
