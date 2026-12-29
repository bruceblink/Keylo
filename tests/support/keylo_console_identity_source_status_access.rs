//! Check current permissions, strict input, and migration recovery.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    http,
    support::*,
};
use anyhow::{ensure, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let version = version(f, SOURCE).await?;
    let operation = key();
    let url = format!("{}/status", path(SOURCE));
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    http::expect(
        &http::anonymous_get(&f.org.router, &path(SOURCE)).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [
        &f.org.browser,
        &f.member,
        &f.foreign,
        &f.internal_without_role,
    ] {
        http::expect(
            &read(f, browser, SOURCE).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &update(f, browser, SOURCE, false, &version, &operation, None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    for source in ["status-org", "missing"] {
        http::expect(&read(f, &f.platform, source).await?, 404, Some("not_found"))?;
        http::expect(
            &update(f, &f.platform, source, false, &version, &operation, None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    for body in [
        json!({}),
        json!([false]),
        json!({"active":"false"}),
        json!({"active":false,"config":{}}),
    ] {
        let reply = f
            .platform
            .write_with_headers(&f.org.router, Method::PUT, &url, &body, &headers)
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    let missing = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &url,
            &json!({"active":false}),
            &headers[1..],
        )
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    let query = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{url}?organization_id=x"),
            &json!({"active":false}),
            &headers,
        )
        .await?;
    http::expect(&query, 400, Some("validation_failed"))?;
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE_ID)
            .fetch_one(&f.org.admin)
            .await?;
    ensure!(grants == 0, "migration granted write permission by default");
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE_ID).await?;
    // The ordinary platform actor has no TOTP, even after receiving write permission.
    http::expect(
        &update(f, &f.platform, SOURCE, false, &version, &operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.identity_sources.read",
        "platform.identity_sources.write",
    ] {
        single_permission(f, permission, &version, &operation).await?;
    }
    ensure!(
        count(&f.org.admin, &operation, false).await? == 0,
        "rejected request created receipt"
    );
    Ok(())
}

async fn single_permission(
    f: &BusinessFixture,
    permission: &str,
    version: &str,
    operation: &str,
) -> Result<()> {
    let role = format!("source-test-{}", key());
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')")
        .bind(&role).execute(&f.org.admin).await?;
    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
        .bind(&role).bind(permission).execute(&f.org.admin).await?;
    let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
    let reply = read(f, &browser, SOURCE).await?;
    if permission.ends_with(".read") {
        http::expect(&reply, 200, None)?;
    } else {
        http::expect(&reply, 403, Some("permission_denied"))?;
    }
    http::expect(
        &update(f, &browser, SOURCE, false, version, operation, None).await?,
        403,
        Some("permission_denied"),
    )
}

pub(crate) async fn migration(pool: &PgPool) -> Result<()> {
    const SQL: &str = include_str!(
        "../../migrations/20261229070000_add_console_platform_identity_source_status.sql"
    );
    let mut tx = global(pool).await?;
    // Simulate a missing permission after removing its explicit test grant.
    sqlx::query("DELETE FROM role_permissions WHERE permission_id = $1")
        .bind(WRITE_ID)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(WRITE_ID)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE_ID)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(grants == 0, "rerun granted write permission");
    tx.commit().await?;
    Ok(())
}
