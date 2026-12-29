//! Verify binding transitions, permissions and the transactional revocation outbox.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    business_mfa, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use chrono::{Duration, Utc};
use keylo::{db, models::CreateMachineCertificateBindingParams};
use serde_json::{json, Value};

const READ: &str = "keylo-console-platform-workload-identities-read";
const WRITE: &str = "keylo-console-platform-workload-identities-write";

async fn write(
    f: &BusinessFixture,
    browser: &http::Browser,
    id: &str,
    body: &Value,
    version: &str,
    op: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", op)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &format!("/api/v1/platform/workload-identities/{id}/status"),
            body,
            &headers,
        )
        .await
}

async fn read(f: &BusinessFixture, id: &str) -> Result<http::Reply> {
    let reply = f
        .platform
        .get(
            &f.org.router,
            &format!("/api/v1/platform/workload-identities/{id}"),
        )
        .await?;
    http::expect(&reply, 200, None)?;
    Ok(reply)
}

async fn seed(f: &BusinessFixture) -> Result<(String, String, String, String, String)> {
    let principal = db::create_device(
        &f.org.admin,
        db::CreateDeviceParams {
            device_id: "workload-status-device",
            display_name: "Workload status",
            organization_id: None,
        },
    )
    .await?
    .principal_id;
    let now = Utc::now().naive_utc();
    let mut ids = Vec::new();
    for (name, hash, org) in [
        ("first", "a", None),
        ("second", "b", None),
        ("third", "c", None),
        ("race", "e", None),
    ] {
        let row = db::create_machine_certificate_binding(
            &f.org.admin,
            CreateMachineCertificateBindingParams {
                principal_id: &principal,
                organization_id: org,
                trust_domain: "example.test",
                workload_path: &format!("/workload/{name}"),
                uri_san: &format!("spiffe://example.test/workload/{name}"),
                certificate_sha256: &hash.repeat(64),
                not_before: now - Duration::hours(1),
                not_after: now + Duration::hours(1),
            },
        )
        .await?;
        ids.push(row.id);
    }
    let scoped_principal = db::create_device(
        &f.org.admin,
        db::CreateDeviceParams {
            device_id: "workload-scoped-device",
            display_name: "Scoped workload",
            organization_id: Some(&f.org.organization),
        },
    )
    .await?
    .principal_id;
    let scoped = db::create_machine_certificate_binding(
        &f.org.admin,
        CreateMachineCertificateBindingParams {
            principal_id: &scoped_principal,
            organization_id: Some(&f.org.organization),
            trust_domain: "example.test",
            workload_path: "/workload/scoped",
            uri_san: "spiffe://example.test/workload/scoped",
            certificate_sha256: &"d".repeat(64),
            not_before: now - Duration::hours(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    Ok((
        ids[0].clone(),
        ids[1].clone(),
        ids[2].clone(),
        scoped.id,
        ids[3].clone(),
    ))
}

async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    id: &str,
    body: &Value,
    version: &str,
    op: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let reply = write(f, browser, id, body, version, op, None).await?;
    http::expect(&reply, 428, Some("step_up_required"))?;
    let verification = reply.body["verification_id"]
        .as_str()
        .context("missing verification")?;
    let code = business_mfa::next_code(&f.org.admin, user, seed).await?;
    let reply = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body["proof"]
        .as_str()
        .context("missing proof")?
        .to_owned())
}

async fn access(f: &BusinessFixture, id: &str, scoped: &str, version: &str) -> Result<()> {
    let path = format!("/api/v1/platform/workload-identities/{id}");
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
            &write(
                f,
                browser,
                id,
                &json!({"status":"disabled"}),
                version,
                &key(),
                None,
            )
            .await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &f.platform
            .get(
                &f.org.router,
                &format!("/api/v1/platform/workload-identities/{scoped}"),
            )
            .await?,
        404,
        Some("not_found"),
    )?;
    for body in [
        json!({}),
        json!(["disabled"]),
        json!({"status":{"disabled":null}}),
        json!({"status":"active"}),
        json!({"status":"disabled","reason":null}),
        json!({"status":"disabled","reason":""}),
        json!({"status":"disabled","reason":"a\u{0}b"}),
        json!({"status":"disabled","reason":"x".repeat(2049)}),
        json!({"status":"disabled","extra":1}),
    ] {
        http::expect(
            &write(f, &f.platform, id, &body, version, &key(), None).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE p.name = 'platform.workload_identities.write'")
            .fetch_one(&f.org.admin)
            .await?;
    ensure!(grants == 0);
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    http::expect(
        &write(
            f,
            &f.platform,
            id,
            &json!({"status":"disabled"}),
            version,
            &key(),
            None,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.workload_identities.read",
        "platform.workload_identities.write",
    ] {
        let role = format!("workload-test-{}", key());
        sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')")
            .bind(&role).execute(&f.org.admin).await?;
        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
            .bind(&role).bind(permission).execute(&f.org.admin).await?;
        let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
        http::expect(
            &write(
                f,
                &browser,
                id,
                &json!({"status":"disabled"}),
                version,
                &key(),
                None,
            )
            .await?,
            403,
            Some("permission_denied"),
        )?;
    }
    Ok(())
}

async fn outbox(f: &BusinessFixture, id: &str) -> Result<i64> {
    let mut tx = global(&f.org.admin).await?;
    let n =
        sqlx::query_scalar("SELECT count(*) FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(n)
}

async fn audit_failure(f: &BusinessFixture, enable: bool) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_workload_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_workload_audit BEFORE INSERT ON console_platform_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_workload_audit();"
    } else {
        "DROP TRIGGER test_reject_workload_audit ON console_platform_audit_events; DROP FUNCTION test_reject_workload_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn change(f: &BusinessFixture, first: &str, second: &str, initial: &str) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let body = json!({"status":"disabled","reason":"  private reason  "});
    let op = key();
    let p = proof(f, (&browser, &user, &seed), first, &body, initial, &op).await?;
    http::expect(
        &write(
            f,
            &browser,
            first,
            &json!({"status":"revoked"}),
            initial,
            &op,
            Some(&p),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    audit_failure(f, true).await?;
    http::expect(
        &write(f, &browser, first, &body, initial, &op, Some(&p)).await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(outbox(f, first).await? == 0 && etag(&read(f, first).await?)? == initial);
    audit_failure(f, false).await?;
    let success = write(f, &browser, first, &body, initial, &op, Some(&p)).await?;
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["status"] == "disabled"
            && success.body.get("reason").is_none()
            && outbox(f, first).await? == 1
    );
    let replay = write(f, &browser, first, &body, initial, &op, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(replay.body == success.body && outbox(f, first).await? == 1);
    http::expect(
        &write(f, &browser, first, &body, initial, &key(), None).await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &write(f, &browser, first, &body, etag(&success)?, &key(), None).await?,
        409,
        Some("invalid_transition"),
    )?;
    let other = read(f, second).await?;
    let revoke = json!({"status":"revoked"});
    let op2 = key();
    let (second_browser, second_user, second_seed) = business_mfa::sign_in(f, false).await?;
    let p2 = proof(
        f,
        (&second_browser, &second_user, &second_seed),
        second,
        &revoke,
        etag(&other)?,
        &op2,
    )
    .await?;
    let revoked = write(
        f,
        &second_browser,
        second,
        &revoke,
        etag(&other)?,
        &op2,
        Some(&p2),
    )
    .await?;
    http::expect(&revoked, 200, None)?;
    ensure!(revoked.body["status"] == "revoked" && outbox(f, second).await? == 1);
    check_audit(f, &browser, first, &op).await?;
    check_audit(f, &second_browser, second, &op2).await?;
    Ok(())
}

async fn check_audit(
    f: &BusinessFixture,
    browser: &http::Browser,
    id: &str,
    op: &str,
) -> Result<()> {
    ensure!(
        count(&f.org.admin, op, false).await? == 1 && count(&f.org.admin, op, true).await? == 1
    );
    let audit = browser
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={op}"),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    ensure!(
        audit.body["items"][0]["target_id"] == id
            && !audit.body.to_string().contains("private reason")
    );
    let receipt = browser
        .get(&f.org.router, &format!("/api/v1/operations/{op}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(!receipt.body.to_string().contains("private reason"));
    for permission in [READ, WRITE] {
        ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, permission).await?);
        http::expect(
            &browser
                .get(&f.org.router, &format!("/api/v1/operations/{op}"))
                .await?,
            403,
            Some("permission_denied"),
        )?;
        db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, permission).await?;
    }
    Ok(())
}

async fn stored_reason(f: &BusinessFixture, id: &str) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM machine_certificate_bindings WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(reason.as_deref() == Some("private reason"));
    tx.commit().await?;
    Ok(())
}

async fn migration(f: &BusinessFixture) -> Result<()> {
    const SQL: &str =
        include_str!("../../migrations/20261229110000_add_console_platform_workload_status.sql");
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE name = 'platform.workload_identities.write')")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(WRITE)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    sqlx::raw_sql(SQL).execute(&mut *tx).await?;
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE p.name = 'platform.workload_identities.write'")
            .fetch_one(&mut *tx)
            .await?;
    ensure!(grants == 0, "migration granted write permission");
    tx.commit().await?;
    Ok(())
}

async fn concurrent(f: &BusinessFixture, id: &str) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let version = etag(&read(f, id).await?)?.to_owned();
    let disable = json!({"status":"disabled"});
    let revoke = json!({"status":"revoked"});
    let op1 = key();
    let op2 = key();
    let p1 = proof(f, (&browser, &user, &seed), id, &disable, &version, &op1).await?;
    let (other_browser, other_user, other_seed) = business_mfa::sign_in(f, false).await?;
    let p2 = proof(
        f,
        (&other_browser, &other_user, &other_seed),
        id,
        &revoke,
        &version,
        &op2,
    )
    .await?;
    let (a, b) = tokio::join!(
        write(f, &browser, id, &disable, &version, &op1, Some(&p1)),
        write(f, &other_browser, id, &revoke, &version, &op2, Some(&p2)),
    );
    let (a, b) = (a?, b?);
    if a.status == 200 {
        http::expect(&b, 412, Some("version_conflict"))?;
    } else {
        http::expect(&a, 412, Some("version_conflict"))?;
        http::expect(&b, 200, None)?;
    }
    ensure!(
        outbox(f, id).await? == 1,
        "concurrent transition duplicated outbox"
    );
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (first, second, third, scoped, race) = seed(f).await?;
    let initial = read(f, &first).await?;
    ensure!(initial.body.as_object().is_some_and(|o| o.len() == 8));
    access(f, &first, &scoped, etag(&initial)?).await?;
    change(f, &first, &second, etag(&initial)?).await?;
    stored_reason(f, &first).await?;
    ensure!(read(f, &third).await?.body["status"] == "active" && outbox(f, &third).await? == 0);
    concurrent(f, &race).await?;
    migration(f).await
}
