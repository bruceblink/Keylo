//! Real PostgreSQL and Redis observations through the product router.

use super::{app, business::BusinessFixture, config, fixture, http};
use anyhow::{ensure, Context, Result};
use keylo::db;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

fn organization_path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/dashboard/health")
}

const PLATFORM_PATH: &str = "/api/v1/platform/dashboard/health";

async fn read(f: &BusinessFixture, browser: &http::Browser, path: &str) -> Result<Value> {
    let response = browser.get(&f.org.router, path).await?;
    http::expect(&response, 200, None)?;
    Ok(response.body)
}

/// Compare the complete aggregate with the actual list, including disabled members.
async fn check_members(f: &BusinessFixture) -> Result<()> {
    let list = read(
        f,
        &f.org.browser,
        &format!("{}?page_size=100", f.org.members_path()),
    )
    .await?;
    let members = list["items"].as_array().context("missing member list")?;
    let active = members
        .iter()
        .filter(|member| member["status"] == "active")
        .count();
    let total = members.len();
    ensure!(
        list["pagination"]["total"] == total,
        "incomplete member list"
    );
    let health = read(f, &f.org.browser, &organization_path(&f.org.organization)).await?;
    let rate = if total != 0 {
        Some(active as f64 / total as f64)
    } else {
        None
    };
    ensure!(
        health["scope"] == "organization"
            && health["organization_id"] == f.org.organization
            && health["members"]
                == json!({"active": active, "total": total, "activation_rate": rate})
            && health["notification_reach"]["basis"] == "inbox_recipient_records"
            && health["webhook_delivery"] == "unavailable",
        "member health differs from the authorized list"
    );
    ensure!(
        health.as_object().is_some_and(|fields| fields.len() == 6)
            && chrono::DateTime::parse_from_rfc3339(
                health["observed_at"]
                    .as_str()
                    .context("missing observation time")?
            )
            .is_ok_and(|time| time.offset().local_minus_utc() == 0),
        "invalid health observation or unexpected fields"
    );
    Ok(())
}

async fn set_member_status(f: &BusinessFixture, status: &str) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let changed = sqlx::query(
        "UPDATE organization_memberships SET status = $3
         WHERE organization_id = $1 AND principal_id = $2",
    )
    .bind(&f.org.organization)
    .bind(&f.org.target)
    .bind(status)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(changed == 1, "could not change the test membership");
    tx.commit().await?;
    Ok(())
}

async fn boundaries(f: &BusinessFixture) -> Result<()> {
    let org = organization_path(&f.org.organization);
    for path in [&org, PLATFORM_PATH] {
        http::expect(
            &http::anonymous_get(&f.org.router, path).await?,
            401,
            Some("unauthenticated"),
        )?;
        http::expect(
            &f.member.get(&f.org.router, path).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    for (path, browser) in [(&org[..], &f.org.browser), (PLATFORM_PATH, &f.platform)] {
        for query in ["page=1", "range=7d", "unknown=1"] {
            http::expect(
                &browser
                    .get(&f.org.router, &format!("{path}?{query}"))
                    .await?,
                400,
                Some("validation_failed"),
            )?;
        }
    }
    for browser in [&f.foreign, &f.platform, &f.org.unselected] {
        http::expect(
            &browser.get(&f.org.router, &org).await?,
            404,
            Some("not_found"),
        )?;
    }
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &organization_path(&f.org.same_tenant))
            .await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &f.org.browser.get(&f.org.router, PLATFORM_PATH).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

async fn member_permissions(f: &BusinessFixture) -> Result<()> {
    let permission: String =
        sqlx::query_scalar("SELECT id FROM permissions WHERE name = 'organization.members.read'")
            .fetch_one(&f.org.admin)
            .await?;
    db::assign_permission_to_role(&f.org.admin, fixture::MEMBER_ROLE, &permission).await?;
    let path = organization_path(&f.org.organization);
    let before = read(f, &f.member, &path).await?;
    ensure!(before["notification_reach"] == "unavailable");
    let announcements: String = sqlx::query_scalar(
        "SELECT id FROM permissions WHERE name = 'organization.announcements.read'",
    )
    .fetch_one(&f.org.admin)
    .await?;
    db::assign_permission_to_role(&f.org.admin, fixture::MEMBER_ROLE, &announcements).await?;
    let allowed = read(f, &f.member, &path).await?;
    ensure!(allowed["notification_reach"]["basis"] == "inbox_recipient_records");
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, fixture::MEMBER_ROLE, &announcements).await?
    );
    let limited = read(f, &f.member, &path).await?;
    ensure!(
        limited["notification_reach"] == "unavailable" && limited["members"] == before["members"]
    );
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, fixture::MEMBER_ROLE, &permission).await?,
        "could not revoke test member permission"
    );
    http::expect(
        &f.member.get(&f.org.router, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, fixture::MEMBER_ROLE, &permission).await?;
    let after = read(f, &f.member, &path).await?;
    ensure!(
        before["members"] == after["members"],
        "member health changed after restoring permission"
    );
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, fixture::MEMBER_ROLE, &permission).await?,
        "could not restore the original member role"
    );
    Ok(())
}

async fn platform_health(f: &BusinessFixture) -> Result<()> {
    let health = read(f, &f.platform, PLATFORM_PATH).await?;
    ensure!(
        health["scope"] == "platform"
            && health["database"] == "ready"
            && health["cache"] == "disabled"
            && health["notification_reach"]["basis"] == "inbox_recipient_records"
            && health["webhook_delivery"] == "unavailable"
            && health.as_object().is_some_and(|fields| fields.len() == 6),
        "incorrect platform health"
    );
    ensure!(
        chrono::DateTime::parse_from_rfc3339(
            health["observed_at"]
                .as_str()
                .context("missing observation time")?
        )
        .is_ok_and(|time| time.offset().local_minus_utc() == 0),
        "invalid platform observation time"
    );
    Ok(())
}

/// Exercise a PostgreSQL lock timeout during authorization and recover after release.
async fn database_timeout(
    f: &BusinessFixture,
    runtime: &PgPool,
    settings: keylo::config::Config,
    browser: &http::Browser,
) -> Result<()> {
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(runtime)
        .await?;
    let suffix = role
        .strip_prefix("keylo_console_rt_")
        .context("unexpected runtime role")?;
    ensure!(
        suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid runtime role"
    );
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            let role = role.clone();
            Box::pin(async move {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{role}\"")))
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SELECT set_config('keylo.scope', '', false)")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SET lock_timeout = '500ms'")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with((*runtime.connect_options()).clone())
        .await?;
    let router = app(settings, &pool)?;
    let mut lock = f.org.admin.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *lock)
        .await?;
    sqlx::query("LOCK TABLE organization_memberships IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let blocked = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        browser.get(&router, PLATFORM_PATH),
    )
    .await;
    lock.rollback().await?;
    let response = blocked.context("database lock timeout did not return")??;
    http::expect(&response, 503, Some("unavailable"))?;
    let recovered = browser.get(&router, PLATFORM_PATH).await?;
    http::expect(&recovered, 200, None)?;
    pool.close().await;
    Ok(())
}

/// Reuse one signing key across the test routers so the same session is valid.
async fn probe_dependencies(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let settings = config::configuration(&Uuid::new_v4().to_string(), http::ORIGIN)?;
    let mut redis_settings = settings.clone();
    redis_settings.redis_url = Some("redis://127.0.0.1:1/".into());
    let router = app(redis_settings, runtime)?;
    // Log in to this signing key using a synthetic platform administrator.
    let username = format!("health-{}", Uuid::new_v4().simple());
    let password = format!("Aa1!{}", Uuid::new_v4().simple());
    let user = db::create_user_with_email_verified_as_class(
        &f.org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "internal_employee",
    )
    .await?;
    db::assign_role_to_user(&f.org.admin, &user.id, super::business::PLATFORM_ADMIN).await?;
    let anonymous = http::bootstrap(&router).await?;
    let login = anonymous
        .post(
            &router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    let browser = http::Browser::from_reply(&login)?;
    let response = browser.get(&router, PLATFORM_PATH).await?;
    http::expect(&response, 200, None)?;
    ensure!(
        response.body["cache"] == "not_ready",
        "unreachable Redis reported ready"
    );
    database_timeout(f, runtime, settings.clone(), &browser).await?;

    if let Some(url) = std::env::var_os("TEST_REDIS_URL") {
        let url = url
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid TEST_REDIS_URL"))?;
        let parsed =
            url::Url::parse(&url).map_err(|_| anyhow::anyhow!("invalid TEST_REDIS_URL"))?;
        let loopback = parsed.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        ensure!(
            parsed.scheme() == "redis"
                && loopback
                && parsed.port().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && matches!(parsed.path(), "" | "/")
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "TEST_REDIS_URL must be a local Redis address without credentials or options"
        );
        let mut settings = settings;
        settings.redis_url = Some(url);
        let ready = app(settings, runtime)?;
        let response = browser.get(&ready, PLATFORM_PATH).await?;
        http::expect(&response, 200, None)?;
        ensure!(
            response.body["cache"] == "ready",
            "local Redis did not report ready"
        );
    }
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    boundaries(f).await?;
    check_members(f).await?;
    for status in ["suspended", "removed", "active"] {
        set_member_status(f, status).await?;
        check_members(f).await?;
    }
    member_permissions(f).await?;
    platform_health(f).await?;
    probe_dependencies(f, runtime).await
}
