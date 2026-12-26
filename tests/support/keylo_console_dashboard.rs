//! Real database/HTTP aggregation, using synthetic events in the isolated database.
use super::{fixture::OrganizationFixture, http};
use anyhow::{ensure, Result};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use uuid::Uuid;

pub(crate) fn path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/dashboard/metrics")
}

async fn seed(
    f: &OrganizationFixture,
    org: &str,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    at: DateTime<Utc>,
) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    let tenant: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(org)
        .fetch_one(&mut *tx)
        .await?;
    let op = Uuid::new_v4().simple().to_string();
    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO console_organization_operations
        (operation_id,tenant_id,organization_id,actor_id,permission,fingerprint,created_at,expires_at)
        VALUES ($1,$2,$3,$4,'organization.audit.read',repeat('a',64),$5,$5+interval '24 hours')")
        .bind(&op).bind(&tenant).bind(org).bind(actor).bind(at)
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO console_organization_audit_events
        (id,tenant_id,organization_id,actor_id,action,target_type,target_id,result,occurred_at,request_id,operation_id)
        VALUES ($1,$2,$3,$4,$5,$6,'synthetic-dashboard-target',$7,$8,$1,$9)")
        .bind(&id).bind(&tenant).bind(org).bind(actor).bind(action).bind(target).bind(result).bind(at).bind(&op)
        .execute(&mut *tx).await?;
    let success = result == "success";
    sqlx::query(
        "UPDATE console_organization_operations SET status=$2,response_status=$3,
        response_body='{}'::jsonb,resource_id=$4,audit_event_id=$5 WHERE operation_id=$1",
    )
    .bind(&op)
    .bind(if success { "completed" } else { "failed" })
    .bind(if success { 200i16 } else { 403i16 })
    .bind(success.then_some("synthetic-dashboard-target"))
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let endpoint = path(&f.organization);
    let empty = f.browser.get(&f.router, &endpoint).await?;
    http::expect(&empty, 200, None)?;
    ensure!(
        empty.body["status"] == "available"
            && empty.body["coverage"] == "unknown"
            && empty.body["current"]["total"] == 0,
        "empty observed data is not a coverage guarantee"
    );
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&f.admin)
        .await?;
    for (action, target, result, actor, age) in [
        (
            "dictionary.create",
            "dictionary",
            "success",
            f.target_user.as_str(),
            1,
        ),
        (
            "dictionary.replace",
            "dictionary",
            "failed",
            f.target_user.as_str(),
            2,
        ),
        (
            "member.roles.replace",
            "member",
            "denied",
            f.target_user.as_str(),
            3,
        ),
        (
            "approval.expire",
            "approval",
            "success",
            "keylo-console-approval-expiry",
            4,
        ),
    ] {
        seed(
            f,
            &f.organization,
            actor,
            action,
            target,
            result,
            now - Duration::hours(age),
        )
        .await?;
    }
    for (org, age) in [
        (&f.organization, 8),
        (&f.organization, 200),
        (&f.organization, -1),
        (&f.same_tenant, 1),
        (&f.foreign_tenant, 1),
    ] {
        seed(
            f,
            org,
            &f.target_user,
            "dictionary.create",
            "dictionary",
            "success",
            now - Duration::days(age),
        )
        .await?;
    }
    for (range, size, current, previous) in [("7d", 7, 4, 1), ("30d", 30, 5, 0), ("13w", 13, 5, 0)]
    {
        let reply = f
            .browser
            .get(&f.router, &format!("{endpoint}?range={range}"))
            .await?;
        http::expect(&reply, 200, None)?;
        let body = reply.body;
        ensure!(
            body["range"] == range
                && body["organization_id"] == f.organization
                && body["basis"] == "recorded_audit_events"
                && body["coverage"] == "unknown",
            "wrong query basis"
        );
        ensure!(
            body["current"]["total"] == current && body["previous"]["total"] == previous,
            "wrong scoped total for {range}"
        );
        ensure!(
            body["current"]["success"] == current - 2
                && body["current"]["failed"] == 1
                && body["current"]["denied"] == 1
                && body["current"]["system"] == 1,
            "outcomes or system subset incorrect"
        );
        let buckets = body["buckets"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing buckets"))?;
        ensure!(buckets.len() == size, "wrong bucket count");
        for (field, total) in [("current", current), ("previous", previous)] {
            let sum: i64 = buckets
                .iter()
                .map(|b| b[field]["total"].as_i64().unwrap_or(-1000))
                .sum();
            ensure!(sum == total, "bucket totals do not match summary");
        }
        let start = parse_time(&body["window_start"])?;
        let end = parse_time(&body["observed_at"])?;
        let previous_start = parse_time(&body["previous_start"])?;
        let width = Duration::days(if range == "13w" { 7 } else { 1 });
        ensure!(
            end - start == width * size as i32 && start - previous_start == end - start,
            "window width incorrect"
        );
        for (i, b) in buckets.iter().enumerate() {
            ensure!(
                parse_time(&b["start"])? == start + width * i as i32
                    && parse_time(&b["end"])? == start + width * (i + 1) as i32,
                "bucket boundary incorrect"
            );
        }
    }
    for query in ["range=90d", "range=7d&range=30d", "range=", "page=1"] {
        http::expect(
            &f.browser
                .get(&f.router, &format!("{endpoint}?{query}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    http::expect(
        &http::anonymous_get(&f.router, &endpoint).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.unselected.get(&f.router, &endpoint).await?,
        404,
        Some("not_found"),
    )?;
    for org in [&f.same_tenant, &f.foreign_tenant] {
        http::expect(
            &f.browser.get(&f.router, &path(org)).await?,
            404,
            Some("not_found"),
        )?;
    }
    http::expect(
        &f.browser
            .get_with_headers(
                &f.router,
                &endpoint,
                &[("origin", "https://other.example.test")],
            )
            .await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

fn parse_time(value: &Value) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(
        value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing time"))?,
    )?
    .with_timezone(&Utc))
}
