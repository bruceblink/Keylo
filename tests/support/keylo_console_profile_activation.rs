//! Verify profile activation, parent-domain changes and durable receipts in PostgreSQL.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    business_mfa, ca_audit, dual_sign_in, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};
use sqlx::PgPool;

const READ: &str = "keylo-console-platform-certificate-profiles-read";
const WRITE: &str = "keylo-console-platform-certificate-profiles-write";
const ID: &str = "activation-profile";
const PATH: &str = "/api/v1/platform/certificate-profiles/activation-profile";

async fn activate(
    f: &BusinessFixture,
    browser: &http::Browser,
    version: &str,
    op: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    activate_at(f, browser, PATH, version, op, proof).await
}

async fn activate_at(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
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
            &format!("{path}/status"),
            &json!({"status":"active"}),
            &headers,
        )
        .await
}

async fn detail(f: &BusinessFixture, path: &str) -> Result<http::Reply> {
    let reply = f.platform.get(&f.org.router, path).await?;
    http::expect(&reply, 200, None)?;
    Ok(reply)
}

async fn seed(f: &BusinessFixture) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query(
        "INSERT INTO trust_domains (id, name, status) VALUES
        ('activation-domain', 'activation.example.test', 'active'),
        ('disabled-domain', 'disabled.example.test', 'active')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO certificate_profiles (id, trust_domain_id, name, version, profile_type, status) VALUES
        ('activation-profile', 'activation-domain', 'policy', 9007199254740993, 'server', 'draft'),
        ('other-profile', 'activation-domain', 'policy', 1, 'server', 'draft'),
        ('disabled-profile', 'disabled-domain', 'policy', 1, 'server', 'draft'),
        ('retired-profile', 'activation-domain', 'policy', 2, 'server', 'draft'),
        ('revoked-profile', 'activation-domain', 'policy', 3, 'server', 'draft')")
        .execute(&mut *tx).await?;
    sqlx::query("UPDATE certificate_profiles SET status = CASE id WHEN 'retired-profile' THEN 'retired' ELSE 'revoked' END WHERE id IN ('retired-profile', 'revoked-profile')")
        .execute(&mut *tx).await?;
    sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = 'disabled-domain'")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO trust_domains (id, name) VALUES ('changing-domain', 'changing.example.test')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO certificate_profiles (id, trust_domain_id, name, version, profile_type) VALUES ('changing-profile', 'changing-domain', 'policy', 1, 'server')")
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO trust_domains (id, name, organization_id, tenant_id)
        SELECT 'scoped-domain', 'scoped.example.test', id, tenant_id FROM organizations WHERE id = $1")
        .bind(&f.org.organization).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO certificate_profiles (id, trust_domain_id, name, version, profile_type, organization_id, tenant_id)
        SELECT 'scoped-profile', 'scoped-domain', 'policy', 1, 'server', id, tenant_id FROM organizations WHERE id = $1")
        .bind(&f.org.organization).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn proof(
    f: &BusinessFixture,
    browser: &http::Browser,
    user: &str,
    seed: &str,
    version: &str,
    op: &str,
) -> Result<String> {
    let reply = activate(f, browser, version, op, None).await?;
    http::expect(&reply, 428, Some("step_up_required"))?;
    let verification = reply.body["verification_id"]
        .as_str()
        .context("missing verification")?;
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

async fn access(f: &BusinessFixture, version: &str) -> Result<()> {
    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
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
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &activate(f, browser, version, &key(), None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &f.platform
            .get(
                &f.org.router,
                "/api/v1/platform/certificate-profiles/scoped-profile",
            )
            .await?,
        404,
        Some("not_found"),
    )?;
    let headers = [
        ("if-match", version),
        ("idempotency-key", "invalid-profile-input"),
    ];
    for body in [
        json!({}),
        json!(["active"]),
        json!({"status":{"active":null}}),
        json!({"status":["active"]}),
        json!({"status":"draft"}),
        json!({"status":"active","extra":1}),
    ] {
        http::expect(
            &f.platform
                .write_with_headers(
                    &f.org.router,
                    Method::PUT,
                    &format!("{PATH}/status"),
                    &body,
                    &headers,
                )
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE)
            .fetch_one(&f.org.admin)
            .await?;
    ensure!(grants == 0, "write permission granted by default");
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    http::expect(
        &activate(f, &f.platform, version, &key(), None).await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.private_ca.profiles.read",
        "platform.private_ca.profiles.write",
    ] {
        let role = format!("profile-test-{}", key());
        sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')").bind(&role).execute(&f.org.admin).await?;
        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2").bind(&role).bind(permission).execute(&f.org.admin).await?;
        let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            if permission.ends_with(".read") {
                200
            } else {
                403
            },
            if permission.ends_with(".read") {
                None
            } else {
                Some("permission_denied")
            },
        )?;
        http::expect(
            &activate(f, &browser, version, &key(), None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    Ok(())
}

async fn set_domain(pool: &PgPool, status: &str) -> Result<()> {
    let mut tx = global(pool).await?;
    sqlx::query("UPDATE trust_domains SET status = $1 WHERE id = 'changing-domain'")
        .bind(status)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn audit_failure(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_profile_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_profile_audit BEFORE INSERT ON console_platform_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_profile_audit();"
    } else {
        "DROP TRIGGER test_reject_profile_audit ON console_platform_audit_events; DROP FUNCTION test_reject_profile_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn transitions(f: &BusinessFixture, initial: &http::Reply, dual: bool) -> Result<()> {
    let (browser, user, seed) = if dual {
        dual_sign_in::sign_in(f).await?
    } else {
        business_mfa::sign_in(f, false).await?
    };
    let version = etag(initial)?;
    for path in ["disabled-profile", "retired-profile", "revoked-profile"] {
        let path = format!("/api/v1/platform/certificate-profiles/{path}");
        let reply = detail(f, &path).await?;
        ensure!(reply.body["activation_available"] == false);
        http::expect(
            &activate_at(f, &browser, &path, etag(&reply)?, &key(), None).await?,
            409,
            Some("invalid_transition"),
        )?;
    }
    check_parent_change(f, &browser).await?;
    let op = key();
    let p = proof(f, &browser, &user, &seed, version, &op).await?;
    http::expect(
        &activate(f, &browser, version, &key(), Some(&p)).await?,
        403,
        Some("permission_denied"),
    )?;
    audit_failure(&f.org.admin, true).await?;
    http::expect(
        &activate(f, &browser, version, &op, Some(&p)).await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(
        etag(&detail(f, PATH).await?)? == version
            && count(&f.org.admin, &op, false).await? == 0
            && count(&f.org.admin, &op, true).await? == 0,
        "audit failure left partial state"
    );
    audit_failure(&f.org.admin, false).await?;
    if dual {
        ca_audit::failure(&f.org.admin, true).await?;
        http::expect(
            &activate(f, &browser, version, &op, Some(&p)).await?,
            503,
            Some("unavailable"),
        )?;
        ensure!(
            etag(&detail(f, PATH).await?)? == version
                && count(&f.org.admin, &op, false).await? == 0
                && count(&f.org.admin, &op, true).await? == 0,
            "system audit failure left partial state"
        );
        ca_audit::absent(&f.org.admin, "private_ca.profile.activated", ID).await?;
        ca_audit::failure(&f.org.admin, false).await?;
    }
    let success = activate(f, &browser, version, &op, Some(&p)).await?;
    if success.status == 503 {
        ensure!(
            etag(&detail(f, PATH).await?)? == version
                && count(&f.org.admin, &op, false).await? == 0
                && count(&f.org.admin, &op, true).await? == 0,
            "unavailable response left partial state"
        );
        ca_audit::absent(&f.org.admin, "private_ca.profile.activated", ID).await?;
    }
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["status"] == "active"
            && success.body["activation_available"] == false
            && etag(&success)? != version
    );
    let replay = activate(f, &browser, version, &op, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(replay.body == success.body && etag(&replay)? == etag(&success)?);
    http::expect(
        &activate(f, &browser, version, &key(), None).await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &activate(f, &browser, etag(&success)?, &key(), None).await?,
        409,
        Some("invalid_transition"),
    )?;
    check_audit(f, &browser, &op).await?;
    ca_audit::check(&f.org.admin, "private_ca.profile.activated", ID, &op, &user).await
}

async fn check_parent_change(f: &BusinessFixture, browser: &http::Browser) -> Result<()> {
    let path = "/api/v1/platform/certificate-profiles/changing-profile";
    let before = detail(f, path).await?;
    set_domain(&f.org.admin, "disabled").await?;
    http::expect(
        &activate_at(f, browser, path, etag(&before)?, &key(), None).await?,
        412,
        Some("version_conflict"),
    )?;
    let after = detail(f, path).await?;
    ensure!(after.body["activation_available"] == false && etag(&after)? != etag(&before)?);
    http::expect(
        &activate_at(f, browser, path, etag(&after)?, &key(), None).await?,
        409,
        Some("invalid_transition"),
    )?;
    Ok(())
}

async fn check_audit(f: &BusinessFixture, browser: &http::Browser, op: &str) -> Result<()> {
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
        audit.body["items"][0]["action"] == "certificate_profile.activate"
            && audit.body["items"][0]["target_id"] == ID
    );
    let mut tx = global(&f.org.admin).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.profile.activated' AND detail = $1")
        .bind(ID).fetch_one(&mut *tx).await?;
    ensure!(n == 1);
    let other: Value = sqlx::query_scalar(
        "SELECT to_json(status) FROM certificate_profiles WHERE id = 'other-profile'",
    )
    .fetch_one(&mut *tx)
    .await?;
    ensure!(other == "draft", "activation changed another version");
    let issued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE profile_id = $1")
            .bind(ID)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(issued == 0, "activation issued a certificate");
    tx.commit().await?;
    let dashboard = browser
        .get(&f.org.router, "/api/v1/platform/dashboard/insights")
        .await?;
    http::expect(&dashboard, 200, None)?;
    ensure!(dashboard.body["recent"].as_array().is_some_and(|rows| rows
        .iter()
        .any(|r| r["action"] == "certificate_profile.activate"
            && r["module"] == "certificate_profiles")));
    let workbench = browser.get(&f.org.router, "/api/v1/workbench").await?;
    http::expect(&workbench, 200, None)?;
    ensure!(workbench.body["recent_activity"]
        .as_array()
        .is_some_and(|rows| rows
            .iter()
            .any(|r| r["action"] == "certificate_profile.activate")));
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

async fn migration(pool: &PgPool) -> Result<()> {
    const SQL: &str =
        include_str!("../../migrations/20261229100000_add_console_platform_profile_activation.sql");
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

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    seed(f).await?;
    let initial = detail(f, PATH).await?;
    ensure!(
        initial.body["version"] == "9007199254740993"
            && initial.body["activation_available"] == true
    );
    access(f, etag(&initial)?).await?;
    transitions(f, &initial, false).await?;
    migration(&f.org.admin).await
}

pub(crate) async fn check_dual(f: &BusinessFixture) -> Result<()> {
    seed(f).await?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    let initial = detail(f, PATH).await?;
    transitions(f, &initial, true).await
}
