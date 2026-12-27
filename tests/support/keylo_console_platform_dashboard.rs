//! Platform dashboard acceptance uses real writes and a restricted database role.

use super::{business::BusinessFixture, dictionary_http as dictionary, http};
use anyhow::{ensure, Result};
use keylo::db;
use sqlx::PgPool;

const PATH: &str = "/api/v1/platform/dashboard/metrics";

async fn read(f: &BusinessFixture, path: &str) -> Result<http::Reply> {
    f.platform.get(&f.org.router, path).await
}

async fn create(f: &BusinessFixture, platform: bool, code: &str) -> Result<()> {
    let (browser, path) = if platform {
        (&f.platform, dictionary::platform())
    } else {
        (
            &f.org.browser,
            dictionary::organization(&f.org.organization),
        )
    };
    let reply = dictionary::create(
        f,
        browser,
        &path,
        &dictionary::body(code),
        &dictionary::key(),
    )
    .await?;
    http::expect(&reply, 201, None)
}

async fn check_scope(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let mut tx = runtime.begin().await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM console_platform_audit_events")
        .fetch_one(&mut *tx)
        .await?;
    tx.rollback().await?;
    ensure!(
        count == 0,
        "organization scope exposed platform audit records"
    );
    for browser in [&f.org.browser, &f.member, &f.internal_without_role] {
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.platform
            .get_with_headers(
                &f.org.router,
                PATH,
                &[("origin", "https://other.example.test")],
            )
            .await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

async fn check_windows(f: &BusinessFixture) -> Result<()> {
    for (code, days) in [("dashboard_previous", 8_i64), ("dashboard_old", 200)] {
        sqlx::query("UPDATE console_platform_audit_events SET occurred_at = clock_timestamp() - $1::bigint * interval '1 day' WHERE target_id = $2")
            .bind(days)
            .bind(code)
            .execute(&f.org.admin)
            .await?;
    }
    sqlx::query("UPDATE console_platform_audit_events SET occurred_at = clock_timestamp() + interval '1 day' WHERE target_id = 'dashboard_future'")
        .execute(&f.org.admin)
        .await?;
    for (range, count, current, previous) in [("7d", 7, 1, 1), ("30d", 30, 2, 0), ("13w", 13, 2, 0)]
    {
        let reply = read(f, &format!("{PATH}?range={range}")).await?;
        http::expect(&reply, 200, None)?;
        let body = reply.body;
        ensure!(
            body["scope"] == "platform" && body.get("organization_id").is_none(),
            "invalid platform scope"
        );
        ensure!(
            body["range"] == range && body["coverage"] == "unknown",
            "invalid platform range"
        );
        ensure!(
            body["current"]["total"] == current && body["previous"]["total"] == previous,
            "incorrect platform totals"
        );
        ensure!(
            body["current"]["success"] == current
                && body["current"]["failed"] == 0
                && body["current"]["denied"] == 0
                && body["current"]["system"] == 0,
            "incorrect platform counts"
        );
        let buckets = body["buckets"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing buckets"))?;
        ensure!(buckets.len() == count, "incorrect bucket count");
        for (field, total) in [("current", current), ("previous", previous)] {
            let sum: i64 = buckets
                .iter()
                .map(|bucket| bucket[field]["total"].as_i64().unwrap_or(-1))
                .sum();
            ensure!(sum == total, "bucket counts do not match");
        }
    }
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let empty = read(f, PATH).await?;
    http::expect(&empty, 200, None)?;
    ensure!(
        empty.body["current"]["total"] == 0 && empty.body["coverage"] == "unknown",
        "invalid empty result"
    );
    create(f, false, "dashboard_org").await?;
    for code in [
        "dashboard_current",
        "dashboard_previous",
        "dashboard_old",
        "dashboard_future",
    ] {
        create(f, true, code).await?;
    }
    check_scope(f, runtime).await?;
    check_windows(f).await?;
    for query in ["range=90d", "range=7d&range=30d", "range=", "page=1"] {
        http::expect(
            &read(f, &format!("{PATH}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    db::revoke_role_from_user(
        &f.org.admin,
        &f.platform_user,
        super::business::PLATFORM_ADMIN,
    )
    .await?;
    http::expect(&read(f, PATH).await?, 403, Some("permission_denied"))?;
    Ok(())
}
