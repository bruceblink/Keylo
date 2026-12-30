//! Verify certificate revocation using real database rows and browser sessions.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    business_mfa, certificates, dual_sign_in, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

const WRITE: &str = "keylo-console-platform-certificates-write";
const READ: &str = "keylo-console-platform-certificates-read";
pub(super) const REASON: &str = "private revocation reason 8472";

fn certificate_path(id: &str) -> String {
    format!("/api/v1/platform/certificates/{id}")
}

pub(super) async fn revoke(
    f: &BusinessFixture,
    browser: &http::Browser,
    id: &str,
    reason: &str,
    version: &str,
    operation: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("{}/revocation", certificate_path(id)),
            &json!({"reason":reason}),
            &headers,
        )
        .await
}

pub(super) async fn version(f: &BusinessFixture, id: &str) -> Result<String> {
    let reply = f.platform.get(&f.org.router, &certificate_path(id)).await?;
    http::expect(&reply, 200, None)?;
    Ok(etag(&reply)?.to_owned())
}

pub(super) async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    id: &str,
    version: &str,
    operation: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let required = revoke(f, browser, id, REASON, version, operation, None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(&f.org.admin, operation, false).await? == 0,
        "step-up created receipt"
    );
    let verification = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, user, seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Ok(verified.body["proof"]
        .as_str()
        .context("missing proof")?
        .to_owned())
}

async fn check_access(f: &BusinessFixture, id: &str, org_id: &str, initial: &str) -> Result<()> {
    let path = certificate_path(id);
    let operation = key();
    http::expect(
        &http::anonymous_get(&f.org.router, &path).await?,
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
            &browser.get(&f.org.router, &path).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &revoke(f, browser, id, REASON, initial, &operation, None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &f.platform
            .get(&f.org.router, &certificate_path(org_id))
            .await?,
        404,
        Some("not_found"),
    )?;
    let url = format!("{path}/revocation");
    let headers = [
        ("if-match", initial),
        ("idempotency-key", operation.as_str()),
    ];
    for body in [
        json!({}),
        json!(["reason"]),
        json!({"reason":"  "}),
        json!({"reason":"a\u{0000}b"}),
        json!({"reason":"证".repeat(683)}),
        json!({"reason":"x","status":"revoked"}),
    ] {
        let reply = f
            .platform
            .write_with_headers(&f.org.router, Method::PUT, &url, &body, &headers)
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE)
            .fetch_one(&f.org.admin)
            .await?;
    ensure!(grants == 0, "write permission was granted by default");
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    http::expect(
        &revoke(f, &f.platform, id, REASON, initial, &operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.private_ca.certificates.read",
        "platform.private_ca.certificates.write",
    ] {
        single_permission(f, permission, id, initial).await?;
    }
    Ok(())
}

async fn single_permission(
    f: &BusinessFixture,
    permission: &str,
    id: &str,
    version: &str,
) -> Result<()> {
    let role = format!("cert-test-{}", key());
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')")
        .bind(&role).execute(&f.org.admin).await?;
    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
        .bind(&role).bind(permission).execute(&f.org.admin).await?;
    let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
    let read = browser.get(&f.org.router, &certificate_path(id)).await?;
    if permission.ends_with(".read") {
        http::expect(&read, 200, None)?;
    } else {
        http::expect(&read, 403, Some("permission_denied"))?;
    }
    http::expect(
        &revoke(f, &browser, id, REASON, version, &key(), None).await?,
        403,
        Some("permission_denied"),
    )
}

async fn audit_trigger(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_certificate_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_certificate_audit BEFORE INSERT ON console_platform_audit_events
         FOR EACH ROW EXECUTE FUNCTION test_reject_certificate_audit();"
    } else {
        "DROP TRIGGER test_reject_certificate_audit ON console_platform_audit_events; DROP FUNCTION test_reject_certificate_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn stored_reason(pool: &PgPool, id: &str) -> Result<Option<String>> {
    let mut tx = global(pool).await?;
    let reason =
        sqlx::query_scalar("SELECT reason FROM certificate_revocations WHERE certificate_id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(reason)
}

async fn check_audit(
    f: &BusinessFixture,
    id: &str,
    operation: &str,
    browser: &http::Browser,
) -> Result<()> {
    ensure!(
        count(&f.org.admin, operation, false).await? == 1
            && count(&f.org.admin, operation, true).await? == 1,
        "missing audit or receipt"
    );
    let receipt = browser
        .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        !receipt.body.to_string().contains(REASON),
        "reason exposed in receipt"
    );
    let events = browser
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={operation}"),
        )
        .await?;
    http::expect(&events, 200, None)?;
    ensure!(
        events.body["items"][0]["action"] == "certificate.revoke"
            && events.body["items"][0]["target_id"] == id
            && !events.body.to_string().contains(REASON),
        "incorrect or sensitive audit"
    );
    let mut tx = global(&f.org.admin).await?;
    let details: Vec<String> = sqlx::query_scalar(
        "SELECT detail FROM audit_logs WHERE event_type = 'private_ca.certificate.revoked'",
    )
    .fetch_all(&mut *tx)
    .await?;
    ensure!(
        details.len() == 1 && details[0].contains(id) && !details[0].contains(REASON),
        "legacy audit missing or contains reason"
    );
    tx.commit().await?;
    Ok(())
}

async fn check_change(f: &BusinessFixture, id: &str, org_id: &str, initial: &str) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let op = key();
    http::expect(
        &revoke(f, &browser, org_id, REASON, initial, &key(), None).await?,
        404,
        Some("not_found"),
    )?;
    let p = proof(f, (&browser, &user, &seed), id, initial, &op).await?;
    http::expect(
        &revoke(f, &browser, id, "changed reason", initial, &op, Some(&p)).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &revoke(f, &browser, id, REASON, initial, &key(), Some(&p)).await?,
        403,
        Some("permission_denied"),
    )?;
    audit_trigger(&f.org.admin, true).await?;
    let failed = revoke(f, &browser, id, REASON, initial, &op, Some(&p)).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    ensure!(
        version(f, id).await? == initial
            && stored_reason(&f.org.admin, id).await?.is_none()
            && count(&f.org.admin, &op, false).await? == 0
            && count(&f.org.admin, &op, true).await? == 0,
        "partial revocation after audit failure"
    );
    audit_trigger(&f.org.admin, false).await?;
    let success = revoke(
        f,
        &browser,
        id,
        &format!("  {REASON}  "),
        initial,
        &op,
        Some(&p),
    )
    .await?;
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["status"] == "revoked"
            && etag(&success)? != initial
            && !success.body.to_string().contains(REASON),
        "incorrect public response"
    );
    ensure!(
        stored_reason(&f.org.admin, id).await?.as_deref() == Some(REASON),
        "reason not stored"
    );
    let replay = revoke(f, &browser, id, REASON, initial, &op, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        success.body == replay.body && etag(&success)? == etag(&replay)?,
        "replay changed result"
    );
    http::expect(
        &revoke(f, &browser, id, REASON, initial, &key(), None).await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &revoke(f, &browser, id, REASON, etag(&success)?, &key(), None).await?,
        409,
        Some("invalid_transition"),
    )?;
    http::expect(
        &revoke(f, &browser, id, "other", initial, &op, None).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    check_audit(f, id, &op, &browser).await?;
    for permission in [READ, WRITE] {
        ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, permission).await?);
        http::expect(
            &browser
                .get(&f.org.router, &format!("/api/v1/operations/{op}"))
                .await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &revoke(f, &browser, id, REASON, initial, &op, None).await?,
            403,
            Some("permission_denied"),
        )?;
        db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, permission).await?;
    }
    Ok(())
}

async fn migration(pool: &PgPool) -> Result<()> {
    const SQL: &str = include_str!(
        "../../migrations/20261229080000_add_console_platform_certificate_revocation.sql"
    );
    let mut tx = global(pool).await?;
    sqlx::query("DELETE FROM role_permissions WHERE permission_id = $1")
        .bind(WRITE)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(WRITE)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(grants == 0, "migration granted write permission");
    tx.commit().await?;
    Ok(())
}

async fn concurrent(f: &BusinessFixture) -> Result<()> {
    let target = certificates::seed(&f.org.admin, None, "concurrent.example.test").await?;
    let version = version(f, &target.id).await?;
    let (first, user_a, seed_a) = business_mfa::sign_in(f, false).await?;
    let (second, user_b, seed_b) = business_mfa::sign_in(f, false).await?;
    let op_a = key();
    let op_b = key();
    let proof_a = proof(f, (&first, &user_a, &seed_a), &target.id, &version, &op_a).await?;
    let proof_b = proof(f, (&second, &user_b, &seed_b), &target.id, &version, &op_b).await?;
    let (a, b) = tokio::join!(
        revoke(
            f,
            &first,
            &target.id,
            REASON,
            &version,
            &op_a,
            Some(&proof_a)
        ),
        revoke(
            f,
            &second,
            &target.id,
            REASON,
            &version,
            &op_b,
            Some(&proof_b)
        ),
    );
    let (a, b) = (a?, b?);
    let (success, conflict) = if a.status.as_u16() == 200 {
        (&a, &b)
    } else {
        (&b, &a)
    };
    http::expect(success, 200, None)?;
    http::expect(conflict, 412, Some("version_conflict"))?;
    ensure!(
        count(&f.org.admin, &op_a, true).await? == 1
            && count(&f.org.admin, &op_b, true).await? == 1,
        "concurrent requests did not record one result each"
    );
    Ok(())
}

/// Check both audit identities and the receipt for a dual-role administrator.
pub(super) async fn dual_audit(
    f: &BusinessFixture,
    id: &str,
    operation: &str,
    user: &str,
) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM console_platform_audit_events
         WHERE operation_id = $1 AND action = 'certificate.revoke'
           AND target_type = 'certificate' AND target_id = $2 AND scope_kind = 'platform'",
    )
    .bind(operation)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(actor == user, "platform audit lost human actor");
    let receipt_actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM console_organization_operations
         WHERE operation_id = $1 AND organization_id IS NULL AND tenant_id IS NULL AND status = 'completed'",
    )
    .bind(operation)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(receipt_actor == user, "receipt lost human actor");
    let rows: Vec<(Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT actor, tenant_id, detail FROM audit_logs
         WHERE event_type = 'private_ca.certificate.revoked'
           AND detail::jsonb ->> 'certificate_id' = $1",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    ensure!(rows.len() == 1, "missing or duplicate system audit");
    let (actor, tenant, detail) = &rows[0];
    let detail: serde_json::Value = serde_json::from_str(detail)?;
    ensure!(
        actor.is_none()
            && tenant.is_none()
            && detail["certificate_id"] == id
            && detail["operation_id"] == operation
            && detail["revocation_id"].as_str().is_some()
            && !detail.to_string().contains(REASON),
        "system audit has incorrect scope, linkage or sensitive data"
    );
    let revocation_id: String =
        sqlx::query_scalar("SELECT id FROM certificate_revocations WHERE certificate_id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        detail["revocation_id"] == revocation_id,
        "incorrect revocation linkage"
    );
    tx.commit().await?;
    Ok(())
}

async fn dual_change(f: &BusinessFixture) -> Result<()> {
    let target = certificates::seed(&f.org.admin, None, "dual-revoke.example.test").await?;
    let initial = version(f, &target.id).await?;
    let (browser, user, seed) = dual_sign_in::sign_in(f).await?;
    let operation = key();
    let proof = proof(
        f,
        (&browser, &user, &seed),
        &target.id,
        &initial,
        &operation,
    )
    .await?;
    audit_trigger(&f.org.admin, true).await?;
    http::expect(
        &revoke(
            f,
            &browser,
            &target.id,
            REASON,
            &initial,
            &operation,
            Some(&proof),
        )
        .await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(
        version(f, &target.id).await? == initial
            && stored_reason(&f.org.admin, &target.id).await?.is_none()
            && count(&f.org.admin, &operation, false).await? == 0
            && count(&f.org.admin, &operation, true).await? == 0,
        "dual-role revocation did not roll back"
    );
    let mut tx = global(&f.org.admin).await?;
    let system_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.revoked'
         AND detail::jsonb ->> 'certificate_id' = $1",
    )
    .bind(&target.id)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(system_events == 0, "system audit survived rollback");
    tx.commit().await?;
    audit_trigger(&f.org.admin, false).await?;
    let success = revoke(
        f,
        &browser,
        &target.id,
        REASON,
        &initial,
        &operation,
        Some(&proof),
    )
    .await?;
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["status"] == "revoked" && !success.body.to_string().contains(REASON),
        "incorrect dual-role response"
    );
    let replay = revoke(f, &browser, &target.id, REASON, &initial, &operation, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        success.body == replay.body && etag(&success)? == etag(&replay)?,
        "replay changed result"
    );
    ensure!(
        stored_reason(&f.org.admin, &target.id).await?.as_deref() == Some(REASON),
        "reason not stored"
    );
    dual_audit(f, &target.id, &operation, &user).await
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let target = certificates::seed(&f.org.admin, None, "revoke.example.test").await?;
    let org = certificates::seed(
        &f.org.admin,
        Some(&f.org.organization),
        "org-revoke.example.test",
    )
    .await?;
    let initial = version(f, &target.id).await?;
    check_access(f, &target.id, &org.id, &initial).await?;
    check_change(f, &target.id, &org.id, &initial).await?;
    concurrent(f).await?;
    dual_change(f).await?;
    migration(&f.org.admin).await
}
