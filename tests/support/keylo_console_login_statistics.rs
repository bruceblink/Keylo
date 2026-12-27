//! Real PostgreSQL and browser-route acceptance for recorded login statistics.

use super::{
    browser::Browser,
    expect,
    fixture::{add_same_tenant_organization, principal_id, SessionFixture},
    login::{anonymous, credentials, sign_in, SESSION},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use chrono::{DateTime, Duration, Utc};
use keylo::db;
use serde_json::{json, Value};
use uuid::Uuid;

const PLATFORM: &str = "/api/v1/platform/dashboard/login-statistics";

fn organization(id: &str) -> String {
    format!("/api/v1/organizations/{id}/dashboard/login-statistics")
}

pub(super) async fn platform_browser(f: &SessionFixture) -> Result<Browser> {
    let username = format!("platform-{}", uuid::Uuid::new_v4().simple());
    let password = format!("Aa1!{}", super::secret());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "internal_employee",
    )
    .await
    .map_err(|_| anyhow::anyhow!("could not create test platform administrator"))?;
    db::assign_role_to_user(&f.admin, &user.id, "keylo-console-platform-admin").await?;
    let reply = anonymous(f)
        .await?
        .write(
            &f.router,
            Method::POST,
            SESSION,
            Some(&credentials(&username, &password)),
        )
        .await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

async fn clear_setup_attempts(f: &SessionFixture) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM console_login_attempts")
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("could not clear synthetic setup attempts"))?;
    tx.commit().await?;
    Ok(())
}

async fn member_browser(f: &SessionFixture) -> Result<Browser> {
    let username = format!("member-{}", Uuid::new_v4().simple());
    let password = format!("Aa1!{}", super::secret());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "external_customer",
    )
    .await
    .map_err(|_| anyhow::anyhow!("could not create test member"))?;
    let principal = principal_id(&f.admin, &user.id).await?;
    db::upsert_organization_membership(
        &f.admin,
        &f.organization_id,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    db::assign_organization_role(
        &f.admin,
        &f.organization_id,
        &principal,
        "keylo-console-org-member",
        None,
    )
    .await?;
    let reply = anonymous(f)
        .await?
        .write(
            &f.router,
            Method::POST,
            SESSION,
            Some(&credentials(&username, &password)),
        )
        .await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

async fn select_organization(f: &SessionFixture, browser: &Browser, org: &str) -> Result<Browser> {
    let reply = browser
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            Some(&json!({ "organization_id": org })),
        )
        .await?;
    expect(&reply, 200, None)?;
    ensure!(
        reply.body["active_organization_id"] == org,
        "wrong selected organization"
    );
    Browser::from_reply(&reply)
}

struct Seed<'a> {
    user: Option<&'a str>,
    org: Option<&'a str>,
    status: &'a str,
    device: &'a str,
    age: Duration,
}

/// Insert synthetic history with explicit timestamps. No browser credentials are stored.
async fn seed(f: &SessionFixture, now: DateTime<Utc>, row: Seed<'_>) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO console_login_attempts
         (id, user_id, organization_id, tenant_id, started_at, finished_at,
          channel, device, status, mfa_expires_at)
         VALUES (($1::text)::uuid, $2, $3, (SELECT tenant_id FROM organizations WHERE id = $3),
                 $4::timestamptz, CASE WHEN $5 IN ('pending', 'finalizing') THEN NULL ELSE $4::timestamptz END,
                 'web', $6, $5, CASE WHEN $5 IN ('pending', 'finalizing')
                                     THEN $4::timestamptz + INTERVAL '5 minutes' ELSE NULL END)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(row.user)
    .bind(row.org)
    .bind(now - row.age)
    .bind(row.status)
    .bind(row.device)
    .execute(&mut *tx)
    .await
    .map_err(|_| anyhow::anyhow!("could not seed synthetic login history"))?;
    tx.commit().await?;
    Ok(())
}

async fn read(f: &SessionFixture, browser: &Browser, path: &str) -> Result<Value> {
    let reply = browser.get(&f.router, path).await?;
    expect(&reply, 200, None)?;
    Ok(reply.body)
}

fn check_window(body: &Value, range: &str, days: i64) -> Result<()> {
    let timestamp = |key: &str| -> Result<DateTime<Utc>> {
        let value = body[key].as_str().context("missing statistics timestamp")?;
        DateTime::parse_from_rfc3339(value)
            .map(|date| date.with_timezone(&Utc))
            .map_err(|_| anyhow::anyhow!("invalid statistics timestamp"))
    };
    let observed = timestamp("observed_at")?;
    let start = timestamp("window_start")?;
    let previous = timestamp("previous_start")?;
    ensure!(
        body["range"] == range
            && body["basis"] == "recorded_console_login_attempts"
            && body["coverage"] == "unknown",
        "incorrect statistics metadata"
    );
    ensure!(
        observed - start == Duration::days(days) && start - previous == Duration::days(days),
        "incorrect statistics windows"
    );
    Ok(())
}

fn platform_period(
    period: &Value,
    counts: (i64, i64, i64, i64, i64),
    users: i64,
    devices: Value,
    rate: f64,
) -> Result<()> {
    let (attempts, successful, failed, locked, unavailable) = counts;
    ensure!(
        period["attempts"] == attempts
            && period["successful"] == successful
            && period["failed"] == failed
            && period["locked"] == locked
            && period["unavailable"] == unavailable
            && period["distinct_users"] == users
            && period["devices"] == devices,
        "incorrect platform login counts"
    );
    ensure!(
        period["success_rate"]
            .as_f64()
            .is_some_and(|value| (value - rate).abs() < 1e-9),
        "incorrect platform success rate"
    );
    Ok(())
}

fn organization_period(period: &Value, successful: i64, users: i64, devices: Value) -> Result<()> {
    ensure!(
        period.as_object().is_some_and(|object| object.len() == 3)
            && period["successful"] == successful
            && period["distinct_users"] == users
            && period["devices"] == devices,
        "incorrect organization login counts"
    );
    Ok(())
}

fn devices(desktop: i64, mobile: i64, tablet: i64, unknown: i64) -> Value {
    json!({"desktop": desktop, "mobile": mobile, "tablet": tablet, "unknown": unknown})
}

async fn seed_history(f: &SessionFixture, now: DateTime<Utc>, same: &str) -> Result<()> {
    let own = Some(f.organization_id.as_str());
    let second = Some(f.second_organization_id.as_str());
    let admin = Some(f.user_id.as_str());
    let mfa = Some(f.mfa.id.as_str());
    #[rustfmt::skip]
    let rows = [
        (admin, own, "success", "desktop", Duration::hours(1)),
        (admin, own, "success", "mobile", Duration::hours(2)),
        (mfa, own, "success", "tablet", Duration::hours(3)),
        (admin, Some(same), "success", "unknown", Duration::hours(4)),
        (None, second, "success", "unknown", Duration::hours(5)),
        (mfa, None, "success", "unknown", Duration::hours(6)),
        (admin, None, "failed", "desktop", Duration::hours(7)),
        (mfa, None, "locked", "mobile", Duration::hours(9)),
        (None, None, "unavailable", "tablet", Duration::hours(10)),
        (mfa, own, "success", "desktop", Duration::days(8)),
        (admin, None, "failed", "mobile", Duration::days(9)),
        (None, None, "locked", "unknown", Duration::days(10)),
        (mfa, None, "unavailable", "tablet", Duration::days(11)),
        (admin, own, "success", "unknown", Duration::days(15)),
        (admin, own, "success", "unknown", Duration::days(-1)),
        (mfa, None, "pending", "mobile", Duration::hours(1)),
        (mfa, None, "finalizing", "tablet", Duration::hours(2)),
    ];
    for (user, org, status, device, age) in rows {
        seed(
            f,
            now,
            Seed {
                user,
                org,
                status,
                device,
                age,
            },
        )
        .await?;
    }
    Ok(())
}

async fn check_failed_only(
    f: &SessionFixture,
    platform: &Browser,
    org: &Browser,
    now: DateTime<Utc>,
) -> Result<()> {
    seed(
        f,
        now,
        Seed {
            user: None,
            org: None,
            status: "failed",
            device: "unknown",
            age: Duration::hours(8),
        },
    )
    .await?;
    let body = read(f, platform, &format!("{PLATFORM}?range=7d")).await?;
    check_window(&body, "7d", 7)?;
    platform_period(
        &body["current"],
        (1, 0, 1, 0, 0),
        0,
        devices(0, 0, 0, 0),
        0.0,
    )?;
    ensure!(body["previous"].is_null(), "empty previous platform period");
    let body = read(
        f,
        org,
        &format!("{}?range=7d", organization(&f.organization_id)),
    )
    .await?;
    check_window(&body, "7d", 7)?;
    ensure!(
        body["current"].is_null() && body["previous"].is_null(),
        "failed login counted in organization"
    );
    Ok(())
}

async fn check_history(
    f: &SessionFixture,
    platform: &Browser,
    org: &Browser,
    same: &str,
) -> Result<Browser> {
    let body = read(f, platform, &format!("{PLATFORM}?range=7d")).await?;
    check_window(&body, "7d", 7)?;
    ensure!(
        body["scope"] == "platform" && body.get("organization_id").is_none(),
        "platform scope"
    );
    platform_period(
        &body["current"],
        (10, 6, 2, 1, 1),
        2,
        devices(1, 1, 1, 3),
        0.6,
    )?;
    platform_period(
        &body["previous"],
        (4, 1, 1, 1, 1),
        1,
        devices(1, 0, 0, 0),
        0.25,
    )?;

    let body = read(
        f,
        org,
        &format!("{}?range=7d", organization(&f.organization_id)),
    )
    .await?;
    check_window(&body, "7d", 7)?;
    ensure!(
        body["scope"] == "organization" && body["organization_id"] == f.organization_id,
        "organization scope"
    );
    organization_period(&body["current"], 3, 2, devices(1, 1, 1, 0))?;
    organization_period(&body["previous"], 1, 1, devices(1, 0, 0, 0))?;

    for (range, days) in [("30d", 30), ("13w", 91)] {
        let body = read(f, platform, &format!("{PLATFORM}?range={range}")).await?;
        check_window(&body, range, days)?;
        platform_period(
            &body["current"],
            (15, 8, 3, 2, 2),
            2,
            devices(2, 1, 1, 4),
            8.0 / 15.0,
        )?;
        ensure!(
            body["previous"].is_null(),
            "unexpected previous platform period"
        );
        let body = read(
            f,
            org,
            &format!("{}?range={range}", organization(&f.organization_id)),
        )
        .await?;
        check_window(&body, range, days)?;
        organization_period(&body["current"], 5, 2, devices(2, 1, 1, 1))?;
        ensure!(
            body["previous"].is_null(),
            "unexpected previous organization period"
        );
    }
    let mut selected = select_organization(f, org, same).await?;
    for (id, users) in [(same, 1), (f.second_organization_id.as_str(), 0)] {
        if id != same {
            selected = select_organization(f, &selected, id).await?;
        }
        let body = read(f, &selected, &format!("{}?range=7d", organization(id))).await?;
        check_window(&body, "7d", 7)?;
        ensure!(
            body["organization_id"] == id && body["previous"].is_null(),
            "other organization scope"
        );
        organization_period(&body["current"], 1, users, devices(0, 0, 0, 1))?;
    }
    select_organization(f, &selected, &f.organization_id).await
}
fn check_empty(body: &Value, scope: &str, org: Option<&str>) -> Result<()> {
    ensure!(
        body["scope"] == scope && body["range"] == "7d",
        "unexpected statistics scope"
    );
    ensure!(
        body["basis"] == "recorded_console_login_attempts" && body["coverage"] == "unknown",
        "unexpected statistics basis"
    );
    ensure!(
        body.get("organization_id").and_then(Value::as_str) == org,
        "unexpected organization"
    );
    ensure!(
        body.get("current").is_some_and(Value::is_null)
            && body.get("previous").is_some_and(Value::is_null),
        "empty periods must be null"
    );
    Ok(())
}

async fn check_access(
    f: &SessionFixture,
    platform: &Browser,
    org: &Browser,
    member: &Browser,
    same: &str,
) -> Result<()> {
    let own = organization(&f.organization_id);
    expect(
        &super::http::get(&f.router, PLATFORM).await?,
        401,
        Some("unauthenticated"),
    )?;
    expect(
        &org.get(&f.router, PLATFORM).await?,
        403,
        Some("permission_denied"),
    )?;
    expect(
        &member.get(&f.router, PLATFORM).await?,
        403,
        Some("permission_denied"),
    )?;
    expect(
        &member.get(&f.router, &own).await?,
        403,
        Some("permission_denied"),
    )?;
    expect(&platform.get(&f.router, &own).await?, 404, None)?;
    for other in [same, &f.second_organization_id, &f.foreign_organization_id] {
        expect(&org.get(&f.router, &organization(other)).await?, 404, None)?;
    }
    for path in [PLATFORM, own.as_str()] {
        let browser = if path == PLATFORM { platform } else { org };
        for query in ["range=90d", "range=7d&range=30d", "range=", "page=1"] {
            expect(
                &browser.get(&f.router, &format!("{path}?{query}")).await?,
                400,
                Some("validation_failed"),
            )?;
        }
    }
    let principal = principal_id(&f.admin, &f.user_id).await?;
    let mut tx = f.runtime.begin().await?;
    db::set_tenant_context_for_organization(&mut tx, &principal, &f.organization_id).await?;
    let foreign: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_login_attempts WHERE organization_id = $1",
    )
    .bind(&f.second_organization_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(foreign == 0, "tenant RLS exposed foreign login statistics");
    Ok(())
}

async fn check_revocation(f: &SessionFixture, platform: &Browser, org: &Browser) -> Result<()> {
    let principal = principal_id(&f.admin, &f.user_id).await?;
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let removed = sqlx::query(
        "DELETE FROM organization_role_bindings
         WHERE organization_id = $1 AND principal_id = $2 AND role_id = 'keylo-console-org-admin'",
    )
    .bind(&f.organization_id)
    .bind(&principal)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(removed == 1, "organization role was not revoked");
    tx.commit().await?;
    let path = organization(&f.organization_id);
    expect(
        &org.get(&f.router, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_organization_role(
        &f.admin,
        &f.organization_id,
        &principal,
        "keylo-console-org-admin",
        None,
    )
    .await?;
    read(f, org, &path)
        .await
        .context("organization permission restored")?;

    let session = platform.get(&f.router, SESSION).await?;
    expect(&session, 200, None)?;
    let user = session.body["user"]["id"]
        .as_str()
        .context("missing platform user")?;
    db::revoke_role_from_user(&f.admin, user, "keylo-console-platform-admin").await?;
    expect(
        &platform.get(&f.router, PLATFORM).await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_role_to_user(&f.admin, user, "keylo-console-platform-admin").await?;
    read(f, platform, PLATFORM)
        .await
        .context("platform permission restored")?;
    Ok(())
}

pub(crate) async fn check(f: &SessionFixture) -> Result<()> {
    let platform = platform_browser(f).await.context("platform session")?;
    let signed_in = sign_in(f, &f.password)
        .await
        .context("organization session")?;
    let org = select_organization(f, &signed_in, &f.organization_id).await?;
    let member = member_browser(f).await.context("member session")?;
    let same = add_same_tenant_organization(f, &f.user_id).await?;
    clear_setup_attempts(f).await?;
    let reply = platform
        .get(&f.router, &format!("{PLATFORM}?range=7d"))
        .await?;
    expect(&reply, 200, None).context("platform statistics")?;
    check_empty(&reply.body, "platform", None)?;
    let reply = org
        .get(
            &f.router,
            &format!("{}?range=7d", organization(&f.organization_id)),
        )
        .await?;
    expect(&reply, 200, None).context("organization statistics")?;
    check_empty(&reply.body, "organization", Some(&f.organization_id))?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&f.admin)
        .await?;
    check_failed_only(f, &platform, &org, now).await?;
    seed_history(f, now, &same).await?;
    let org = check_history(f, &platform, &org, &same).await?;
    check_access(f, &platform, &org, &member, &same).await?;
    let second = select_organization(f, &org, &f.second_organization_id).await?;
    expect(
        &org.get(&f.router, &organization(&f.organization_id))
            .await?,
        401,
        Some("unauthenticated"),
    )?;
    let body = read(f, &second, &organization(&f.second_organization_id)).await?;
    organization_period(&body["current"], 1, 0, devices(0, 0, 0, 1))?;
    expect(
        &second
            .get(&f.router, &organization(&f.organization_id))
            .await?,
        404,
        None,
    )?;
    let org = select_organization(f, &second, &f.organization_id).await?;
    check_revocation(f, &platform, &org).await?;
    Ok(())
}
