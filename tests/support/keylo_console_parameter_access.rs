//! Verify permissions, request validation, row isolation and revocation.

use super::{business::BusinessFixture, http, parameters as p};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture, _runtime: &PgPool) -> Result<()> {
    check_permissions(f).await?;
    check_input(f).await
}

async fn check_permissions(f: &BusinessFixture) -> Result<()> {
    let platform = p::platform();
    let org = p::organization(&f.org.organization);
    http::expect(
        &http::anonymous_get(&f.org.router, &platform).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [&f.org.browser, &f.internal_without_role] {
        http::expect(
            &p::read(f, browser, &platform).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &p::read(f, &f.member, &org).await?,
        403,
        Some("permission_denied"),
    )?;
    for browser in [&f.foreign, &f.platform, &f.org.unselected] {
        http::expect(&p::read(f, browser, &org).await?, 404, Some("not_found"))?;
    }
    http::expect(
        &p::read(f, &f.org.browser, &p::organization(&f.org.same_tenant)).await?,
        404,
        Some("not_found"),
    )?;
    let members = p::read(f, &f.org.browser, &f.org.members_path()).await?;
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
        "incorrect organization fixture boundary"
    );
    http::expect(
        &p::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &p::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )
}

async fn check_input(f: &BusinessFixture) -> Result<()> {
    for query in [
        "page=0",
        "page_size=101",
        "page=1&page=2",
        "other=1",
        "page=-1",
    ] {
        http::expect(
            &p::read(f, &f.platform, &format!("{}?{query}", p::platform())).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let platform = p::item(&p::platform(), p::WELCOME);
    let org = p::item(&p::organization(&f.org.organization), p::WELCOME);
    let platform_read = p::read(f, &f.platform, &platform).await?;
    let org_read = p::read(f, &f.org.browser, &org).await?;
    http::expect(&platform_read, 200, None)?;
    http::expect(&org_read, 200, None)?;
    for value in [
        json!({}),
        json!({"value":null,"overridable":true}),
        json!({"value":12,"overridable":true}),
        json!({"value":" leading","overridable":true}),
        json!({"value":"trailing ","overridable":true}),
        json!({"value":"a\nb","overridable":true}),
        json!({"value":"x".repeat(121),"overridable":true}),
        json!({"value":"ok"}),
        json!({"value":"ok","overridable":1}),
        json!({"value":"ok","overridable":true,"extra":1}),
    ] {
        let reply = p::replace(
            f,
            &f.platform,
            &platform,
            &value,
            p::etag(&platform_read)?,
            &p::key(),
        )
        .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    for value in [
        json!({}),
        json!({"value":1}),
        json!({"value":"bad ",}),
        json!({"value":"ok","overridable":true}),
    ] {
        let reply = p::replace(
            f,
            &f.org.browser,
            &org,
            &value,
            p::etag(&org_read)?,
            &p::key(),
        )
        .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    let missing = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &platform,
            &json!({"value":"ok","overridable":true}),
            &[("idempotency-key", &p::key())],
        )
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    let weak = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"ok","overridable":true}),
        "*",
        &p::key(),
    )
    .await?;
    http::expect(&weak, 400, Some("validation_failed"))?;
    let csrf = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &platform,
            &json!({"value":"ok","overridable":true}),
            &[
                ("if-match", p::etag(&platform_read)?),
                ("idempotency-key", &p::key()),
                ("x-csrf-token", "invalid"),
            ],
        )
        .await?;
    http::expect(&csrf, 403, Some("permission_denied"))?;
    let unknown = p::item(&p::platform(), "workbench.unknown");
    http::expect(
        &p::read(f, &f.platform, &unknown).await?,
        404,
        Some("not_found"),
    )?;
    let missing_key = p::replace(
        f,
        &f.platform,
        &unknown,
        &json!({"value":"ok","overridable":true}),
        p::etag(&platform_read)?,
        &p::key(),
    )
    .await?;
    http::expect(&missing_key, 404, Some("not_found"))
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
    let path = p::item(&p::organization(&f.org.same_tenant), p::WELCOME);
    let initial = p::read(f, &other, &path).await?;
    http::expect(&initial, 200, None)?;
    let written = p::replace(
        f,
        &other,
        &path,
        &json!({"value":"other organization"}),
        p::etag(&initial)?,
        &p::key(),
    )
    .await?;
    http::expect(&written, 200, None)?;
    http::expect(
        &p::read(f, &f.org.browser, &path).await?,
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
    let exposed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_parameter_values WHERE organization_id = $1",
    )
    .bind(&f.org.same_tenant)
    .fetch_one(&mut *tx)
    .await?;
    let platform: Vec<String> =
        sqlx::query_scalar("SELECT key FROM console_platform_parameters ORDER BY key")
            .fetch_all(&mut *tx)
            .await?;
    ensure!(
        exposed == 0 && platform == [p::LIMIT, p::ACTIVITY, p::WELCOME],
        "parameter RLS exposed another scope"
    );
    let deleted = sqlx::query("DELETE FROM console_platform_parameters WHERE key = $1")
        .bind(p::WELCOME)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    ensure!(deleted == 0, "tenant deleted a platform parameter");
    let update = sqlx::query("UPDATE console_platform_parameters SET value = value WHERE key = $1")
        .bind(p::WELCOME)
        .execute(&mut *tx)
        .await;
    let error = update
        .err()
        .context("tenant updated a platform parameter")?;
    ensure!(
        error
            .as_database_error()
            .and_then(|e| e.code())
            .is_some_and(|code| code == "42501"),
        "platform update failed for a reason other than row security"
    );
    tx.rollback().await?;
    Ok(())
}

pub(crate) async fn revocation(f: &BusinessFixture) -> Result<()> {
    let path = p::item(&p::organization(&f.org.organization), p::WELCOME);
    let read = p::read(f, &f.org.browser, &path).await?;
    http::expect(&read, 200, None)?;
    let key = p::key();
    let result = p::replace(
        f,
        &f.org.browser,
        &path,
        &json!({"value":"revocation"}),
        p::etag(&read)?,
        &key,
    )
    .await?;
    http::expect(&result, 200, None)?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&f.org.actor).bind(super::fixture::ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    http::expect(
        &p::read(f, &f.org.browser, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &p::replace(
            f,
            &f.org.browser,
            &path,
            &json!({"value":"revocation"}),
            p::etag(&read)?,
            &key,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &p::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?,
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
        &p::read(f, &f.platform, &p::platform()).await?,
        403,
        Some("permission_denied"),
    )
}
