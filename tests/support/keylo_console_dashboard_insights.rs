//! Real PostgreSQL acceptance for scoped dashboard insights.

use super::{business::BusinessFixture, http};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

const PLATFORM: &str = "/api/v1/platform/dashboard/insights";
const PLATFORM_AUDIT: &str = "/api/v1/platform/audit-events";

fn organization(id: &str) -> String {
    format!("/api/v1/organizations/{id}/dashboard/insights")
}

fn organization_audit(id: &str) -> String {
    format!("/api/v1/organizations/{id}/audit-events")
}

struct Seed<'a> {
    org: Option<&'a str>,
    actor: &'a str,
    action: &'a str,
    target_type: &'a str,
    result: &'a str,
    id: &'a str,
    time: DateTime<Utc>,
}

/// Insert an audit event with its matching operation in one transaction.
async fn insert(f: &BusinessFixture, seed: Seed<'_>) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let tenant: Option<String> = if let Some(org) = seed.org {
        let tenant = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
            .bind(org)
            .fetch_one(&mut *tx)
            .await?;
        Some(tenant)
    } else {
        None
    };
    let operation = Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO console_organization_operations
         (operation_id, tenant_id, organization_id, actor_id, permission, fingerprint)
         VALUES ($1, $2, $3, $4, 'organization.audit.read', $5)",
    )
    .bind(&operation)
    .bind(&tenant)
    .bind(seed.org)
    .bind(seed.actor)
    .bind("0".repeat(64))
    .execute(&mut *tx)
    .await?;
    if let Some(org) = seed.org {
        sqlx::query(
            "INSERT INTO console_organization_audit_events
             (id, tenant_id, organization_id, actor_id, action, target_type, target_id,
              result, occurred_at, request_id, operation_id, roles_before, roles_after)
             VALUES ($1, $2, $3, $4, $5, $6, 'private-target', $7, $8, 'private-request', $9,
                     CASE WHEN $5 = 'member.roles.replace' AND $7 = 'success' THEN ARRAY[]::text[] END,
                     CASE WHEN $5 = 'member.roles.replace' AND $7 = 'success' THEN ARRAY[]::text[] END)",
        )
        .bind(seed.id)
        .bind(&tenant)
        .bind(org)
        .bind(seed.actor)
        .bind(seed.action)
        .bind(seed.target_type)
        .bind(seed.result)
        .bind(seed.time)
        .bind(&operation)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO console_platform_audit_events
             (id, actor_id, action, target_type, target_id, result, occurred_at, request_id, operation_id)
             VALUES ($1, $2, $3, $4, 'private-target', $5, $6, 'private-request', $7)",
        )
        .bind(seed.id)
        .bind(seed.actor)
        .bind(seed.action)
        .bind(seed.target_type)
        .bind(seed.result)
        .bind(seed.time)
        .bind(&operation)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE console_organization_operations SET status = 'completed', response_status = 200,
         response_body = '{}'::jsonb, resource_id = 'private-target', audit_event_id = $2
         WHERE operation_id = $1",
    )
    .bind(&operation)
    .bind(seed.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn seed_organization(f: &BusinessFixture, now: DateTime<Utc>, actor: &str) -> Result<()> {
    let other = f.org.target_user.as_str();
    // Keep equal timestamps to exercise the event ID tie breaker.
    #[rustfmt::skip]
    let rows = [
        ("01", "dictionary.create", "dictionary", "success", actor, 1),
        ("02", "dictionary.replace", "dictionary", "success", actor, 48),
        ("03", "parameter.replace", "parameter", "failed", other, 72),
        ("04", "member.roles.replace", "member", "denied", other, 96),
        ("05", "approval.expire", "approval", "success", "keylo-console-approval-expiry", 120),
        ("06", "invitation.accept", "member", "success", other, 1),
        ("07", "job.create", "job", "success", actor, 144),
        ("08", "file.create", "file", "success", actor, 144),
        ("09", "announcement.publish", "announcement", "success", actor, 144),
        ("10", "invitation.create", "invitation", "success", actor, 144),
        ("11", "approval.workflow.publish", "approval_workflow", "success", actor, 144),
        ("12", "approval.submit", "approval", "success", actor, 144),
        ("13", "dictionary.import", "dictionary", "success", actor, 144),
        ("14", "dictionary.create", "dictionary", "success", actor, 192),
        ("15", "dictionary.create", "dictionary", "success", actor, 216),
        ("16", "dictionary.create", "dictionary", "success", other, 240),
        ("17", "dictionary.create", "dictionary", "success", other, 360),
        ("18", "dictionary.create", "dictionary", "success", other, -24),
    ];
    for (id, action, target_type, result, actor, hours) in rows {
        insert(
            f,
            Seed {
                org: Some(&f.org.organization),
                actor,
                action,
                target_type,
                result,
                id: &format!("insight-{id}"),
                time: now - Duration::hours(hours),
            },
        )
        .await?;
    }
    Ok(())
}

async fn seed_other_scopes(f: &BusinessFixture, now: DateTime<Utc>) -> Result<()> {
    let other = f.org.target_user.as_str();
    #[rustfmt::skip]
    let rows = [
        ("19", None, f.platform_user.as_str(), "dictionary.create", "dictionary", 1),
        ("20", None, f.platform_user.as_str(), "announcement.publish", "announcement", 2),
        ("21", None, f.platform_user.as_str(), "parameter.replace", "parameter", 192),
        ("22", Some(f.org.same_tenant.as_str()), other, "dictionary.create", "dictionary", 1),
        ("23", Some(f.org.foreign_tenant.as_str()), other, "dictionary.create", "dictionary", 1),
    ];
    for (id, org, actor, action, target_type, hours) in rows {
        insert(
            f,
            Seed {
                org,
                actor,
                action,
                target_type,
                result: "success",
                id: &format!("insight-{id}"),
                time: now - Duration::hours(hours),
            },
        )
        .await?;
    }
    Ok(())
}

async fn seed(f: &BusinessFixture) -> Result<()> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&f.org.admin)
        .await?;
    let actor: String = sqlx::query_scalar("SELECT ref_id FROM principals WHERE id = $1")
        .bind(&f.org.actor)
        .fetch_one(&f.org.admin)
        .await?;
    seed_organization(f, now, &actor).await?;
    seed_other_scopes(f, now).await
}

async fn check_organization(f: &BusinessFixture) -> Result<()> {
    let path = format!("{}?range=7d", organization(&f.org.organization));
    let reply = f.org.browser.get(&f.org.router, &path).await?;
    http::expect(&reply, 200, None)?;
    let b = reply.body;
    ensure!(b["scope"] == "organization" && b["organization_id"] == f.org.organization);
    ensure!(b["management_users"]["current"] == 2 && b["management_users"]["previous"] == 2);
    ensure!(b["modules"]["total"] == 12);
    let top = b["modules"]["top"].as_array().context("missing modules")?;
    ensure!(top.len() == 5);
    ensure!(top[0]["module"] == "dictionaries" && top[0]["count"] == 3);
    ensure!(top[1]["module"] == "approvals" && top[1]["count"] == 2);
    ensure!(
        top[2]["module"] == "announcements"
            && top[3]["module"] == "approval_workflows"
            && top[4]["module"] == "files",
        "unexpected tie order"
    );
    let recent = b["recent"].as_array().context("missing events")?;
    ensure!(recent.len() == 10 && recent[0]["id"] == "insight-01");
    ensure!(recent.iter().any(|e| e["action"] == "approval.expire"));
    ensure!(
        recent
            .iter()
            .all(|e| e.as_object().is_some_and(|o| o.len() == 5)
                && e["action"] != "invitation.accept")
    );
    ensure!(!b.to_string().contains("private-"));
    Ok(())
}

async fn check_platform(f: &BusinessFixture) -> Result<()> {
    let reply = f
        .platform
        .get(&f.org.router, &format!("{PLATFORM}?range=7d"))
        .await?;
    http::expect(&reply, 200, None)?;
    let b = reply.body;
    ensure!(b["scope"] == "platform" && b.get("organization_id").is_none());
    ensure!(b["management_users"]["current"] == 1 && b["management_users"]["previous"] == 1);
    ensure!(b["modules"]["total"] == 2);
    ensure!(b["recent"].as_array().context("missing events")?.len() == 2);
    Ok(())
}

async fn check_long_ranges(f: &BusinessFixture) -> Result<()> {
    for range in ["30d", "13w"] {
        let path = format!("{}?range={range}", organization(&f.org.organization));
        let reply = f.org.browser.get(&f.org.router, &path).await?;
        http::expect(&reply, 200, None)?;
        let body = reply.body;
        ensure!(body["range"] == range);
        ensure!(body["management_users"]["current"] == 2);
        ensure!(body["management_users"]["previous"] == 0);
        ensure!(body["modules"]["total"] == 16);

        let reply = f
            .platform
            .get(&f.org.router, &format!("{PLATFORM}?range={range}"))
            .await?;
        http::expect(&reply, 200, None)?;
        ensure!(reply.body["modules"]["total"] == 3);
        ensure!(reply.body["management_users"]["previous"] == 0);
    }
    Ok(())
}

async fn check_organization_revocation(f: &BusinessFixture) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let removed = sqlx::query(
        "DELETE FROM organization_role_bindings
         WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
    )
    .bind(&f.org.organization)
    .bind(&f.org.actor)
    .bind(super::fixture::ADMIN_ROLE)
    .execute(&mut *tx)
    .await?;
    ensure!(
        removed.rows_affected() == 1,
        "organization role not removed"
    );
    tx.commit().await?;
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &organization(&f.org.organization))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &organization_audit(&f.org.organization))
            .await?,
        403,
        Some("permission_denied"),
    )
}

async fn check_access(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let org = organization(&f.org.organization);
    for browser in [&f.member, &f.platform] {
        let reply = browser.get(&f.org.router, &org).await?;
        ensure!(
            matches!(reply.status.as_u16(), 403 | 404),
            "unexpected organization access"
        );
    }
    http::expect(
        &f.org.browser.get(&f.org.router, PLATFORM).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &http::anonymous_get(&f.org.router, PLATFORM).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &organization(&f.org.same_tenant))
            .await?,
        404,
        None,
    )?;
    let mut tx = runtime.begin().await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.organization)
        .execute(&mut *tx)
        .await?;
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM console_platform_audit_events),
                (SELECT count(*) FROM console_organization_audit_events
                 WHERE organization_id <> $1)",
    )
    .bind(&f.org.organization)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(counts == (0, 0), "RLS exposed another scope");
    Ok(())
}

async fn check_audit_lists(f: &BusinessFixture) -> Result<()> {
    let org = organization_audit(&f.org.organization);
    let org_query = format!("{org}?action=dictionary.create&result=success&page_size=1");
    let page = f
        .org
        .browser
        .get(&f.org.router, &format!("{org_query}&page=2"))
        .await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["pagination"]
            == serde_json::json!({
                "page": 2, "page_size": 1, "total": 6, "total_pages": 6
            })
    );
    ensure!(page.body["items"][0]["id"] == "insight-01");
    let failed = f
        .org
        .browser
        .get(
            &f.org.router,
            &format!("{org}?action=parameter.replace&result=failed"),
        )
        .await?;
    http::expect(&failed, 200, None)?;
    ensure!(
        failed.body["pagination"]["total"] == 1 && failed.body["items"][0]["id"] == "insight-03"
    );
    let empty = f
        .org
        .browser
        .get(
            &f.org.router,
            &format!("{org}?action=parameter.replace&result=success"),
        )
        .await?;
    http::expect(&empty, 200, None)?;
    ensure!(empty.body["pagination"]["total"] == 0 && empty.body["items"] == serde_json::json!([]));
    let platform_query = format!("{PLATFORM_AUDIT}?action=dictionary.create&result=success");
    let platform = f.platform.get(&f.org.router, &platform_query).await?;
    http::expect(&platform, 200, None)?;
    ensure!(
        platform.body["pagination"]["total"] == 1
            && platform.body["items"][0]["id"] == "insight-19"
    );
    for invalid in [
        "action=dictionary.*",
        "result=unknown",
        "result=success&result=failed",
    ] {
        http::expect(
            &f.platform
                .get(&f.org.router, &format!("{PLATFORM_AUDIT}?{invalid}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    http::expect(
        &f.foreign.get(&f.org.router, &org_query).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &f.org.browser.get(&f.org.router, &platform_query).await?,
        403,
        Some("permission_denied"),
    )?;

    let mut lock = f.org.admin.begin().await?;
    sqlx::query("LOCK TABLE console_organization_audit_events, console_platform_audit_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock).await?;
    let (org_timeout, platform_timeout) =
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            tokio::join!(
                f.org.browser.get(&f.org.router, &org_query),
                f.platform.get(&f.org.router, &platform_query),
            )
        })
        .await
        .context("audit reads did not return within the timeout")?;
    lock.rollback().await?;
    http::expect(&org_timeout?, 503, Some("unavailable"))?;
    http::expect(&platform_timeout?, 503, Some("unavailable"))?;
    let recovered_url = format!("{org_query}&page=2");
    let (org_recovered, platform_recovered) = tokio::join!(
        f.org.browser.get(&f.org.router, &recovered_url),
        f.platform.get(&f.org.router, &platform_query),
    );
    let (org_recovered, platform_recovered) = (org_recovered?, platform_recovered?);
    http::expect(&org_recovered, 200, None)?;
    http::expect(&platform_recovered, 200, None)?;
    ensure!(org_recovered.body == page.body && platform_recovered.body == platform.body);
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let empty = f.platform.get(&f.org.router, PLATFORM).await?;
    http::expect(&empty, 200, None)?;
    ensure!(empty.body["range"] == "30d" && empty.body["modules"]["total"] == 0);
    ensure!(
        empty.body["management_users"]["current"] == 0
            && empty.body["recent"] == serde_json::json!([])
    );
    seed(f).await?;
    check_organization(f).await?;
    check_platform(f).await?;
    check_long_ranges(f).await?;
    check_access(f, runtime).await?;
    check_audit_lists(f).await?;
    for query in ["range=90d", "range=7d&range=30d", "range=", "page=1"] {
        http::expect(
            &f.platform
                .get(&f.org.router, &format!("{PLATFORM}?{query}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    check_organization_revocation(f).await?;
    db::revoke_role_from_user(
        &f.org.admin,
        &f.platform_user,
        super::business::PLATFORM_ADMIN,
    )
    .await?;
    http::expect(
        &f.platform.get(&f.org.router, PLATFORM).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &f.platform.get(&f.org.router, PLATFORM_AUDIT).await?,
        403,
        Some("permission_denied"),
    )
}
