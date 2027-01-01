//! Exercise platform recovery through real browser sessions and PostgreSQL.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    business_mfa, dual_actor, http,
    requests::{self as r, key},
    seed::{self, Source},
};
use anyhow::{ensure, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};

#[path = "keylo_console_audit_migration.rs"]
mod audit_migration;

const READ: &str = "keylo-console-platform-certificates-read";
const WRITE: &str = "keylo-console-platform-certificates-write";
const MIGRATION: &str =
    include_str!("../../migrations/20261230170000_add_console_platform_renewal_recovery_audit.sql");

async fn global(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

async fn execute(pool: &PgPool, sql: &'static str, value: &str) -> Result<u64> {
    let mut tx = global(pool).await?;
    let count = sqlx::query(sql)
        .bind(value)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(count)
}

async fn count(pool: &PgPool, sql: &'static str, value: &str) -> Result<i64> {
    let mut tx = global(pool).await?;
    let count = sqlx::query_scalar(sql)
        .bind(value)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(count)
}

async fn recovery_count(pool: &PgPool, source: &Source) -> Result<i64> {
    count(pool, "SELECT count(*) FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = $1", &source.task).await
}

async fn records(pool: &PgPool, key: &str, expected: i64) -> Result<()> {
    let operations = count(
        pool,
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1",
        key,
    )
    .await?;
    let audit = count(pool, "SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $1 AND action = 'certificate.renewal_recover' AND target_type = 'certificate'", key).await?;
    ensure!(
        operations == expected && audit == expected,
        "unexpected receipt or audit count"
    );
    Ok(())
}

async fn fixture_scope(f: &BusinessFixture) -> Result<()> {
    let session = f.platform.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(
        session.body["user"]["id"] == f.platform_user,
        "incorrect platform actor"
    );
    ensure!(
        f.org.organization != f.org.same_tenant && f.org.same_tenant != f.org.foreign_tenant,
        "organization scopes must be distinct"
    );
    let members = f
        .org
        .browser
        .get(&f.org.router, &f.org.members_path())
        .await?;
    http::expect(&members, 200, None)?;
    let members = members.body["items"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing members"))?;
    ensure!(
        members.iter().any(|m| m["id"] == f.org.actor)
            && members
                .iter()
                .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && members
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !members.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect organization scope"
    );
    for path in [f.org.roles_path(), f.org.member_roles_path()] {
        http::expect(&f.org.browser.get(&f.org.router, &path).await?, 200, None)?;
    }
    Ok(())
}

async fn access(f: &BusinessFixture, source: &Source, org: &Source) -> Result<()> {
    let id = &source.certificate;
    fixture_scope(f).await?;
    http::expect(
        &http::anonymous_get(&f.org.router, &r::path(id)).await?,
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
            &r::read(f, browser, id).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &r::post(
                f,
                browser,
                id,
                &format!("\"{}\"", "a".repeat(64)),
                &key(),
                None,
            )
            .await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let grants: i64 = count(
        &f.org.admin,
        "SELECT count(*) FROM role_permissions WHERE permission_id = $1",
        WRITE,
    )
    .await?;
    ensure!(grants == 0, "write permission was granted by default");
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    http::expect(
        &r::read(f, &f.platform, &org.certificate).await?,
        404,
        Some("not_found"),
    )?;
    let version = r::version(f, &f.platform, id).await?;
    http::expect(
        &r::post(f, &f.platform, id, &version, &key(), None).await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.private_ca.certificates.read",
        "platform.private_ca.certificates.write",
    ] {
        let role = format!("renewal-test-{}", key());
        sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')")
            .bind(&role).execute(&f.org.admin).await?;
        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
            .bind(&role).bind(permission).execute(&f.org.admin).await?;
        let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
        http::expect(
            &r::read(f, &browser, id).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &r::post(f, &browser, id, &version, &key(), None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let path = r::path(id);
    let operation = key();
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    for body in [json!([]), json!(null), json!({"confirm":true})] {
        let response = f
            .platform
            .write_with_headers(&f.org.router, Method::POST, &path, &body, &headers)
            .await?;
        http::expect(&response, 400, Some("validation_failed"))?;
    }
    let missing = f
        .platform
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &json!({}),
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    let bad_key = r::post(f, &f.platform, id, &version, "not-a-uuid", None).await?;
    http::expect(&bad_key, 400, Some("validation_failed"))?;
    let query = f
        .platform
        .get(&f.org.router, &format!("{path}?organization_id=other"))
        .await?;
    http::expect(&query, 400, Some("validation_failed"))?;
    Ok(())
}

async fn ineligible(f: &BusinessFixture, browser: &http::Browser, source: &Source) -> Result<()> {
    http::expect(
        &r::read(f, browser, &source.certificate).await?,
        409,
        Some("invalid_transition"),
    )?;
    http::expect(
        &r::post(
            f,
            browser,
            &source.certificate,
            &format!("\"{}\"", "a".repeat(64)),
            &key(),
            None,
        )
        .await?,
        409,
        Some("invalid_transition"),
    )
}

async fn fault(pool: &PgPool, receipt: bool, enabled: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = match (receipt, enabled) {
        (false, true) => "CREATE FUNCTION test_recovery_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic audit failure'; END $$; CREATE TRIGGER test_recovery_fault BEFORE INSERT ON console_platform_audit_events FOR EACH ROW EXECUTE FUNCTION test_recovery_fault()",
        (true, true) => "CREATE FUNCTION test_recovery_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic receipt failure'; END $$; CREATE TRIGGER test_recovery_fault BEFORE UPDATE ON console_organization_operations FOR EACH ROW EXECUTE FUNCTION test_recovery_fault()",
        (false, false) => "DROP TRIGGER test_recovery_fault ON console_platform_audit_events; DROP FUNCTION test_recovery_fault()",
        (true, false) => "DROP TRIGGER test_recovery_fault ON console_organization_operations; DROP FUNCTION test_recovery_fault()",
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn migration(pool: &PgPool) -> Result<()> {
    audit_migration::check(
        pool,
        include_str!("../../migrations/20261229110000_add_console_platform_workload_status.sql"),
        "console_platform_audit_actions_v13_check",
        MIGRATION,
        &[
            include_str!("../../migrations/20270101010000_add_console_platform_ca_creation_audit.sql"),
            include_str!("../../migrations/20270101020000_add_console_platform_workload_creation_audit.sql"),
            include_str!("../../migrations/20270101030000_add_console_platform_identity_source_management.sql"),
            include_str!("../../migrations/20270101050000_add_console_session_policy_audit.sql"),
        ],
        "certificate.renewal_recover",
        "certificate",
    )
    .await
}

async fn state_changes(f: &BusinessFixture, browser: &http::Browser) -> Result<()> {
    let pool = &f.org.admin;
    let no_claim = seed::create(pool, None, false).await?;
    ineligible(f, browser, &no_claim).await?;
    let latest = seed::create(pool, None, true).await?;
    execute(
        pool,
        "UPDATE scheduler_tasks SET status = 'succeeded' WHERE id = $1",
        &latest.task,
    )
    .await?;
    ineligible(f, browser, &latest).await?;
    let revoked = seed::create(pool, None, true).await?;
    execute(
        pool,
        "UPDATE issued_certificates SET status = 'revoked' WHERE id = $1",
        &revoked.certificate,
    )
    .await?;
    ineligible(f, browser, &revoked).await?;
    let target = seed::create(pool, None, true).await?;
    execute(
        pool,
        "UPDATE certificate_orders SET status = 'failed' WHERE id = $1",
        &target.target_order,
    )
    .await?;
    ineligible(f, browser, &target).await?;
    let newest = seed::create(pool, None, true).await?;
    execute(pool, "INSERT INTO scheduler_tasks (id, task_type, task_version, input, status, created_at) SELECT 'new-' || id, task_type, task_version, input, 'queued', created_at + interval '1 second' FROM scheduler_tasks WHERE id = $1", &newest.task).await?;
    ineligible(f, browser, &newest).await
}

async fn lifecycle(f: &BusinessFixture, source: &Source) -> Result<()> {
    let pool = &f.org.admin;
    let id = &source.certificate;
    let (browser, user, seed) = dual_actor::sign_in(f).await?;
    let version = r::version(f, &browser, id).await?;
    execute(
        pool,
        "UPDATE scheduler_tasks SET updated_at = updated_at + interval '1 second' WHERE id = $1",
        &source.task,
    )
    .await?;
    let stale = r::post(f, &browser, id, &version, &key(), None).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let version = r::version(f, &browser, id).await?;
    let op = key();
    let proof = r::proof(f, (&browser, &user, &seed), id, &version, &op).await?;
    records(pool, &op, 0).await?;
    http::expect(
        &r::post(f, &browser, id, &version, &key(), Some(&proof)).await?,
        403,
        Some("permission_denied"),
    )?;
    for receipt in [false, true] {
        fault(pool, receipt, true).await?;
        let response = r::post(f, &browser, id, &version, &op, Some(&proof)).await?;
        http::expect(&response, 503, Some("unavailable"))?;
        fault(pool, receipt, false).await?;
        records(pool, &op, 0).await?;
        ensure!(
            recovery_count(pool, source).await? == 0,
            "task survived rollback"
        );
        ensure!(
            r::version(f, &browser, id).await? == version,
            "rollback changed version"
        );
    }
    let queued = r::post(f, &browser, id, &version, &op, Some(&proof)).await?;
    http::expect(&queued, 202, None)?;
    ensure!(
        queued.body == json!({"certificate_id":id,"status":"queued"}),
        "unexpected queued response"
    );
    records(pool, &op, 1).await?;
    ensure!(
        recovery_count(pool, source).await? == 1,
        "expected one queued recovery"
    );
    dual_actor::verify(f, source, &user, &op).await?;
    let replay = r::post(f, &browser, id, &version, &op, None).await?;
    http::expect(&replay, 202, None)?;
    ensure!(replay.body == queued.body, "replay changed response");
    let receipt = browser
        .get(&f.org.router, &format!("/api/v1/operations/{op}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed" && receipt.body["resource_id"] == *id,
        "incorrect receipt"
    );
    let audit = browser
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={op}"),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    ensure!(
        audit.body["items"][0]["action"] == "certificate.renewal_recover"
            && audit.body["items"][0]["target_id"] == *id,
        "incorrect audit"
    );
    ineligible(f, &browser, source).await?;
    retry_and_replay(f, source, &browser, &version, &op, &queued.body).await
}

async fn retry_and_replay(
    f: &BusinessFixture,
    source: &Source,
    browser: &http::Browser,
    version: &str,
    op: &str,
    queued: &serde_json::Value,
) -> Result<()> {
    let pool = &f.org.admin;
    let id = &source.certificate;
    for permission in [READ, WRITE] {
        ensure!(db::revoke_permission_from_role(pool, PLATFORM_ADMIN, permission).await?);
        http::expect(
            &r::post(f, browser, id, version, op, None).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &browser
                .get(&f.org.router, &format!("/api/v1/operations/{op}"))
                .await?,
            403,
            Some("permission_denied"),
        )?;
        db::assign_permission_to_role(pool, PLATFORM_ADMIN, permission).await?;
    }
    execute(pool, "UPDATE scheduler_tasks SET status = 'failed', updated_at = clock_timestamp() AT TIME ZONE 'UTC' WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = $1", &source.task).await?;
    let retry_version = r::version(f, browser, id).await?;
    ensure!(
        retry_version != version,
        "recovery history must change the version"
    );
    let retry_key = key();
    let (retry_browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let proof = r::proof(
        f,
        (&retry_browser, &user, &seed),
        id,
        &retry_version,
        &retry_key,
    )
    .await?;
    http::expect(
        &r::post(
            f,
            &retry_browser,
            id,
            &retry_version,
            &retry_key,
            Some(&proof),
        )
        .await?,
        202,
        None,
    )?;
    execute(pool, "UPDATE scheduler_tasks SET status = 'succeeded' WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = $1 AND status = 'queued'", &source.task).await?;
    ineligible(f, browser, source).await?;
    execute(
        pool,
        "UPDATE issued_certificates SET status = 'revoked' WHERE id = $1",
        id,
    )
    .await?;
    let replay = r::post(f, browser, id, version, op, None).await?;
    http::expect(&replay, 202, None)?;
    ensure!(
        replay.body == *queued,
        "authorized replay must precede current resource state"
    );
    Ok(())
}

async fn concurrent(f: &BusinessFixture) -> Result<()> {
    let source = seed::create(&f.org.admin, None, true).await?;
    let id = &source.certificate;
    let (a, user_a, seed_a) = business_mfa::sign_in(f, false).await?;
    let (b, user_b, seed_b) = business_mfa::sign_in(f, false).await?;
    let version = r::version(f, &a, id).await?;
    let (key_a, key_b) = (key(), key());
    let proof_a = r::proof(f, (&a, &user_a, &seed_a), id, &version, &key_a).await?;
    let proof_b = r::proof(f, (&b, &user_b, &seed_b), id, &version, &key_b).await?;
    let (a, b) = tokio::join!(
        r::post(f, &a, id, &version, &key_a, Some(&proof_a)),
        r::post(f, &b, id, &version, &key_b, Some(&proof_b))
    );
    let (a, b) = (a?, b?);
    let (success, conflict) = if a.status.as_u16() == 202 {
        (&a, &b)
    } else {
        (&b, &a)
    };
    http::expect(success, 202, None)?;
    http::expect(conflict, 409, Some("invalid_transition"))?;
    ensure!(
        recovery_count(&f.org.admin, &source).await? == 1,
        "concurrent requests created multiple tasks"
    );
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let source = seed::create(&f.org.admin, None, true).await?;
    let org = seed::create(&f.org.admin, Some(&f.org.organization), true).await?;
    access(f, &source, &org).await?;
    let (browser, _, _) = business_mfa::sign_in(f, false).await?;
    state_changes(f, &browser).await?;
    lifecycle(f, &source).await?;
    concurrent(f).await
}
