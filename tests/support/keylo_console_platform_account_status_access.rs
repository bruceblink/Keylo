//! Verify status write boundaries and the last usable administrator protections.

use super::{
    business::{self, BusinessFixture},
    http,
    support::*,
};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    for url in [
        f.org.members_path(),
        f.org.roles_path(),
        f.org.member_roles_path(),
    ] {
        http::expect(&f.org.browser.get(&f.org.router, &url).await?, 200, None)?;
    }
    http::expect(
        &http::anonymous_get(&f.org.router, "/api/v1/platform/accounts").await?,
        401,
        Some("unauthenticated"),
    )?;
    ensure!(
        !f.org.same_tenant.is_empty()
            && !f.org.target.is_empty()
            && !f.org.disabled.is_empty()
            && !f.org.foreign_member.is_empty(),
        "incomplete organization fixture"
    );
    let user = &f.org.target_user;
    let version = version(f, user).await?;
    let url = format!("{}/status", path(user));
    let operation = key();
    let body = json!({"status":"disabled"});
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    let anonymous = http::bootstrap(&f.org.router).await?;
    http::expect(
        &anonymous
            .write_with_headers(&f.org.router, Method::PUT, &url, &body, &headers)
            .await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [
        &f.org.browser,
        &f.org.unselected,
        &f.member,
        &f.foreign,
        &f.internal_without_role,
    ] {
        http::expect(
            &browser
                .write_with_headers(&f.org.router, Method::PUT, &url, &body, &headers)
                .await?,
            403,
            Some("permission_denied"),
        )?;
    }
    check_input(f, &url, &body, &headers).await?;
    ensure!(
        count(&f.org.admin, &operation, false).await? == 0,
        "invalid request created a receipt"
    );
    for permission in ["platform.accounts.read", "platform.accounts.write"] {
        single_permission(f, permission, &url, &body, &headers).await?;
    }
    Ok(())
}

async fn check_input(
    f: &BusinessFixture,
    url: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str); 2],
) -> Result<()> {
    for extra in [
        ("origin", "https://other.example.test"),
        ("origin", http::ORIGIN),
        ("x-csrf-token", "invalid"),
    ] {
        let rejected = f
            .platform
            .write_with_headers(
                &f.org.router,
                Method::PUT,
                url,
                body,
                &[headers[0], headers[1], extra],
            )
            .await?;
        http::expect(&rejected, 403, Some("permission_denied"))?;
    }
    let missing = f
        .platform
        .write_with_headers(&f.org.router, Method::PUT, url, body, &[headers[1]])
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    for invalid in [
        vec![("if-match", "*"), headers[1]],
        vec![headers[0], headers[0], headers[1]],
        vec![headers[0], ("idempotency-key", "short")],
        vec![headers[0], headers[1], headers[1]],
    ] {
        http::expect(
            &f.platform
                .write_with_headers(&f.org.router, Method::PUT, url, body, &invalid)
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    for invalid in [
        json!({}),
        json!({"status":"suspended"}),
        json!({"status":true}),
        json!({"status":"disabled","organization_id":f.org.organization}),
    ] {
        http::expect(
            &f.platform
                .write_with_headers(&f.org.router, Method::PUT, url, &invalid, headers)
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    for invalid in [
        format!("{url}?organization_id={}", f.org.organization),
        format!("{}/user%00id/status", "/api/v1/platform/accounts"),
    ] {
        http::expect(
            &f.platform
                .write_with_headers(&f.org.router, Method::PUT, &invalid, body, headers)
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    Ok(())
}

async fn single_permission(
    f: &BusinessFixture,
    permission: &str,
    url: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
) -> Result<()> {
    let role = format!("test-{}", key());
    execute(&f.org.admin, "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')", &[&role]).await?;
    execute(&f.org.admin, "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2", &[&role, permission]).await?;
    let (browser, user) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
    if permission == "platform.accounts.read" {
        http::expect(&read(f, &browser, &f.org.target_user).await?, 200, None)?;
    } else {
        http::expect(
            &read(f, &browser, &f.org.target_user).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let reply = browser
        .write_with_headers(&f.org.router, Method::PUT, url, body, headers)
        .await?;
    http::expect(&reply, 403, Some("permission_denied"))?;
    ensure!(!user.is_empty(), "missing test user");
    Ok(())
}

pub(crate) async fn last_admins(f: &BusinessFixture) -> Result<()> {
    let own_version = version(f, &f.platform_user).await?;
    let reply = update(
        f,
        &f.platform,
        &f.platform_user,
        "disabled",
        &own_version,
        &key(),
    )
    .await?;
    http::expect(&reply, 409, Some("self_disable_forbidden"))?;
    let org_admin = user_for_principal(&f.org.admin, &f.org.actor).await?;
    let org_version = version(f, &org_admin).await?;
    let reply = update(f, &f.platform, &org_admin, "disabled", &org_version, &key()).await?;
    http::expect(&reply, 409, Some("last_admin"))?;
    // Existing Keylo platform administrators are protected as well as Console administrators.
    execute(&f.org.admin, "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, 'super_admin', 'user', TRUE, 'platform') ON CONFLICT (name) DO NOTHING", &["test-legacy-super-admin"]).await?;
    let mut tx = global(&f.org.admin).await?;
    let role: String = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'super_admin' AND scope = 'platform'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let (legacy, target) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
    let version = version(f, &target).await?;
    let reply = update(f, &f.platform, &target, "disabled", &version, &key()).await?;
    http::expect(&reply, 409, Some("last_platform_admin"))?;
    http::expect(
        &legacy.get(&f.org.router, "/api/v1/session").await?,
        200,
        None,
    )?;
    Ok(())
}

pub(crate) async fn migration(pool: &PgPool) -> Result<()> {
    const MIGRATION: &str =
        include_str!("../../migrations/20261227220000_add_console_platform_accounts_write.sql");
    // Re-run after success, and after the permission exists without its binding.
    let mut tx = global(pool).await?;
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = 'keylo-console-platform-admin' AND permission_id = 'keylo-console-platform-accounts-write'")
        .execute(&mut *tx).await?;
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE role_id = 'keylo-console-platform-admin' AND permission_id = 'keylo-console-platform-accounts-write'")
        .fetch_one(&mut *tx).await?;
    ensure!(n == 1, "migration duplicated or lost the permission");
    tx.commit().await?;
    Ok(())
}
