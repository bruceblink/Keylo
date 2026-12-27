//! Real PostgreSQL acceptance for organization-wide dictionary task aggregates.

use super::{
    business::BusinessFixture,
    http::{self, Browser},
    jobs,
};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use keylo::{db, keylo_console::dictionary_job_worker};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

#[path = "keylo_console_dictionary_job_health_seeds.rs"]
mod seed_data;
use seed_data::{
    current_exports, current_imports, foreign_jobs, previous_jobs, Actors, Kind, Seed,
};

const PERMISSION: &str = "organization.dictionary_job_statistics.read";

fn path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/dashboard/dictionary-job-health")
}

fn counts(
    total: i64,
    queued: i64,
    running: i64,
    succeeded: i64,
    failed: i64,
    cancelled: i64,
    reasons: Value,
) -> Value {
    let denominator = succeeded + failed;
    json!({
        "total": total,
        "queued": queued,
        "running": running,
        "succeeded": succeeded,
        "failed": failed,
        "cancelled": cancelled,
        "success_rate": (denominator > 0).then_some(succeeded as f64 / denominator as f64),
        "failure_reasons": reasons,
    })
}

fn no_failures() -> Value {
    json!({
        "source_changed": 0,
        "permission_denied": 0,
        "attempts_exhausted": 0,
        "invalid_import_file": 0,
    })
}

fn one_failure(reason: &str) -> Value {
    let mut value = no_failures();
    value[reason] = json!(1);
    value
}

async fn read(f: &BusinessFixture, browser: &Browser, uri: &str) -> Result<Value> {
    let response = browser.get(&f.org.router, uri).await?;
    http::expect(&response, 200, None)?;
    Ok(response.body)
}

/// Seed only valid lifecycle rows in the isolated acceptance database.
async fn seed(f: &BusinessFixture, now: DateTime<Utc>, row: Seed<'_>) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_tenant_context_for_organization(&mut tx, row.principal, row.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(row.organization)
        .execute(&mut *tx)
        .await?;

    let file = if matches!(row.kind, Kind::Import) {
        let id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO console_files
             (id, tenant_id, organization_id, name, media_type, size_bytes, content)
             VALUES ($1, current_setting('keylo.tenant_id'), $2, 'acceptance.csv', 'text/csv', 1, $3)",
        )
        .bind(&id)
        .bind(row.organization)
        .bind(b"x".as_slice())
        .execute(&mut *tx)
        .await?;
        Some(id)
    } else {
        None
    };
    let id = Uuid::new_v4().to_string();
    let started = now - row.age;
    let attempt = i32::from(!matches!(row.status, "queued" | "cancelled"));
    let processing = (row.status == "running").then_some(started + Duration::minutes(1));
    let content: Option<&[u8]> =
        (row.status == "succeeded" && matches!(row.kind, Kind::Export)).then_some(b"csv");
    let applied = (row.status == "succeeded" && matches!(row.kind, Kind::Import)).then_some(2_i64);
    sqlx::query(
        "INSERT INTO console_dictionary_jobs
         (id, tenant_id, organization_id, actor_id, principal_id, dictionary_code,
          source_version, status, attempt_count, processing_until, content, error_code,
          kind, file_id, applied_version, created_at, updated_at)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, 'health_acceptance',
                 1, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)",
    )
    .bind(id)
    .bind(row.organization)
    .bind(row.actor)
    .bind(row.principal)
    .bind(row.status)
    .bind(attempt)
    .bind(processing)
    .bind(content)
    .bind(row.error)
    .bind(row.kind.as_str())
    .bind(file)
    .bind(applied)
    .bind(started)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn seed_history(f: &BusinessFixture, now: DateTime<Utc>) -> Result<()> {
    let admin: Value = f
        .org
        .browser
        .get(&f.org.router, "/api/v1/session")
        .await?
        .body;
    let member: Value = f.member.get(&f.org.router, "/api/v1/session").await?.body;
    let admin_id = admin["user"]["id"]
        .as_str()
        .context("missing fixture administrator")?;
    let member_id = member["user"]["id"]
        .as_str()
        .context("missing fixture member")?;
    let member_principal = super::fixture::principal(&f.org.admin, member_id).await?;
    let actors = Actors {
        admin: admin_id,
        admin_principal: &f.org.actor,
        member: member_id,
        member_principal: &member_principal,
    };
    for rows in [
        current_exports(&f.org.organization, actors),
        current_imports(&f.org.organization, actors),
        previous_jobs(&f.org.organization, actors),
        foreign_jobs(&f.org.same_tenant, &f.org.foreign_tenant, actors),
    ] {
        for row in rows {
            seed(f, now, row).await?;
        }
    }
    Ok(())
}

fn check_period(period: &Value, expected_import: Value, expected_export: Value) -> Result<()> {
    ensure!(
        period["import"] == expected_import,
        "incorrect import task counts"
    );
    ensure!(
        period["export"] == expected_export,
        "incorrect export task counts"
    );
    ensure!(
        period.as_object().is_some_and(|object| object.len() == 2),
        "task aggregate leaked fields"
    );
    Ok(())
}

fn empty_counts() -> Value {
    counts(0, 0, 0, 0, 0, 0, no_failures())
}

async fn permission_check(f: &BusinessFixture, member: &Browser) -> Result<()> {
    let uri = path(&f.org.organization);
    http::expect(
        &member.get(&f.org.router, &uri).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(&f.foreign.get(&f.org.router, &uri).await?, 404, None)?;
    http::expect(
        &f.org
            .browser
            .get(&f.org.router, &path(&f.org.same_tenant))
            .await?,
        404,
        None,
    )?;
    for range in ["range=7d&range=30d", "range=", "range=90d", "page=1"] {
        http::expect(
            &f.org
                .browser
                .get(&f.org.router, &format!("{uri}?{range}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    Ok(())
}

async fn query_budget(f: &BusinessFixture) -> Result<()> {
    let mut lock = f.org.admin.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '10s'")
        .execute(&mut *lock)
        .await?;
    sqlx::query("LOCK TABLE console_dictionary_jobs IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let blocked = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        f.org.browser.get(&f.org.router, &path(&f.org.organization)),
    )
    .await
    .context("dictionary health read exceeded the 10 second test bound")?;
    lock.rollback().await?;
    http::expect(&blocked?, 503, Some("unavailable"))?;
    read(f, &f.org.browser, &path(&f.org.organization))
        .await
        .context("dictionary health did not recover after the lock was released")?;
    Ok(())
}

async fn health_with_member_permission(
    f: &BusinessFixture,
    member: &Browser,
    job_id: &str,
) -> Result<()> {
    let permission: String = sqlx::query_scalar("SELECT id FROM permissions WHERE name = $1")
        .bind(PERMISSION)
        .fetch_one(&f.org.admin)
        .await?;
    db::assign_permission_to_role(&f.org.admin, "keylo-console-org-member", &permission).await?;
    let before = read(f, member, &path(&f.org.organization)).await?;
    let jobs = jobs::base(f);
    for uri in [
        jobs.clone(),
        format!("{jobs}/{job_id}"),
        format!("{jobs}/{job_id}/result"),
    ] {
        http::expect(
            &member.get(&f.org.router, &uri).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let revoke =
        db::revoke_permission_from_role(&f.org.admin, "keylo-console-org-member", &permission)
            .await?;
    ensure!(revoke, "permission was not revoked");
    http::expect(
        &member
            .get(&f.org.router, &path(&f.org.organization))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, "keylo-console-org-member", &permission).await?;
    let after = read(f, member, &path(&f.org.organization)).await?;
    ensure!(
        before["current"] == after["current"],
        "permission restoration changed organization data"
    );
    Ok(())
}

struct ExpectedPeriods {
    current_import: Value,
    current_export: Value,
    previous_import: Value,
    previous_export: Value,
    quarter_import: Value,
    quarter_export: Value,
}

fn expected_periods() -> ExpectedPeriods {
    ExpectedPeriods {
        current_export: counts(
            8,
            1,
            1,
            3,
            2,
            1,
            json!({
                "source_changed": 1, "permission_denied": 0,
                "attempts_exhausted": 1, "invalid_import_file": 0,
            }),
        ),
        current_import: counts(
            5,
            1,
            0,
            1,
            2,
            1,
            json!({
                "source_changed": 0, "permission_denied": 1,
                "attempts_exhausted": 0, "invalid_import_file": 1,
            }),
        ),
        previous_export: counts(1, 0, 0, 0, 1, 0, one_failure("permission_denied")),
        previous_import: counts(1, 0, 0, 1, 0, 0, no_failures()),
        quarter_export: counts(
            9,
            1,
            1,
            3,
            3,
            1,
            json!({
                "source_changed": 1, "permission_denied": 1,
                "attempts_exhausted": 1, "invalid_import_file": 0,
            }),
        ),
        quarter_import: counts(
            6,
            1,
            0,
            2,
            2,
            1,
            json!({
                "source_changed": 0, "permission_denied": 1,
                "attempts_exhausted": 0, "invalid_import_file": 1,
            }),
        ),
    }
}

async fn check_periods(f: &BusinessFixture, uri: &str) -> Result<()> {
    let expected = expected_periods();
    let week = read(f, &f.org.browser, &format!("{uri}?range=7d")).await?;
    check_period(
        &week["current"],
        expected.current_import.clone(),
        expected.current_export.clone(),
    )?;
    ensure!(
        week["previous"].is_null(),
        "seven day previous period is not empty"
    );

    let month = read(f, &f.org.browser, &format!("{uri}?range=30d")).await?;
    check_period(
        &month["current"],
        expected.current_import,
        expected.current_export,
    )?;
    check_period(
        &month["previous"],
        expected.previous_import,
        expected.previous_export,
    )?;

    let quarter = read(f, &f.org.browser, &format!("{uri}?range=13w")).await?;
    check_period(
        &quarter["current"],
        expected.quarter_import,
        expected.quarter_export,
    )?;
    check_period(
        &quarter["previous"],
        empty_counts(),
        counts(1, 0, 0, 1, 0, 0, no_failures()),
    )?;
    Ok(())
}

async fn complete_export(f: &BusinessFixture, runtime: &PgPool, uri: &str) -> Result<String> {
    let version = jobs::create_dictionary(f, "health_lifecycle").await?;
    let body = jobs::request("health_lifecycle");
    let submitted = jobs::submit(f, &f.org.browser, &body, &jobs::key(), &version).await?;
    http::expect(&submitted, 202, None)?;
    let id = jobs::id(&submitted)?.to_owned();
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "dictionary worker did not run"
    );
    let finished = jobs::read(f, &f.org.browser, &format!("{}/{id}", jobs::base(f))).await?;
    http::expect(&finished, 200, None)?;
    ensure!(
        finished.body["status"] == "succeeded",
        "dictionary export did not succeed"
    );
    let cancel = jobs::cancel(f, &f.org.browser, &id, &jobs::key()).await?;
    http::expect(&cancel, 409, Some("job_not_cancellable"))?;

    let completed = read(f, &f.org.browser, &format!("{uri}?range=7d")).await?;
    let exported = &completed["current"]["export"];
    ensure!(
        exported["total"] == 1
            && exported["succeeded"] == 1
            && exported["success_rate"]
                .as_f64()
                .is_some_and(|rate| (rate - 1.0).abs() < f64::EPSILON),
        "real export counts were total={}, succeeded={}, rate={}",
        exported["total"],
        exported["succeeded"],
        exported["success_rate"]
    );
    Ok(id)
}

/// Exercise real API, worker, storage, and access paths with an isolated database.
pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let uri = path(&f.org.organization);
    let empty = read(f, &f.org.browser, &format!("{uri}?range=7d")).await?;
    ensure!(
        empty["current"].is_null() && empty["previous"].is_null(),
        "empty periods are not null"
    );
    let job_id = complete_export(f, runtime, &uri).await?;

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&f.org.admin)
        .await?;
    seed_history(f, now).await?;
    check_periods(f, &uri).await?;
    permission_check(f, &f.member).await?;
    health_with_member_permission(f, &f.member, &job_id).await?;
    query_budget(f).await
}
