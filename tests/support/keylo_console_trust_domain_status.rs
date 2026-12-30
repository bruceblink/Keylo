//! Verify platform trust-domain disabling against isolated PostgreSQL.

use super::{
    business::{self, BusinessFixture, PLATFORM_ADMIN},
    business_mfa, ca_audit, certificates, dual_sign_in, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{CreateMachineCertificateBindingParams, CreateTrustDomainParams},
};
use serde_json::json;
use sqlx::PgPool;

const WRITE: &str = "keylo-console-platform-trust-domains-write";
const READ: &str = "keylo-console-platform-trust-domains-read";

fn path(id: &str) -> String {
    format!("/api/v1/platform/trust-domains/{id}")
}

async fn disable(
    f: &BusinessFixture,
    browser: &http::Browser,
    id: &str,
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
            &format!("{}/status", path(id)),
            &json!({"status":"disabled"}),
            &headers,
        )
        .await
}

async fn version(f: &BusinessFixture, id: &str) -> Result<String> {
    let reply = f.platform.get(&f.org.router, &path(id)).await?;
    http::expect(&reply, 200, None)?;
    Ok(etag(&reply)?.to_owned())
}

async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    id: &str,
    version: &str,
    operation: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let required = disable(f, browser, id, version, operation, None).await?;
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

async fn check_access(f: &BusinessFixture, id: &str, org: &str, initial: &str) -> Result<()> {
    let operation = key();
    http::expect(
        &http::anonymous_get(&f.org.router, &path(id)).await?,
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
            &browser.get(&f.org.router, &path(id)).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &disable(f, browser, id, initial, &operation, None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    http::expect(
        &f.platform.get(&f.org.router, &path(org)).await?,
        404,
        Some("not_found"),
    )?;
    let url = format!("{}/status", path(id));
    let headers = [
        ("if-match", initial),
        ("idempotency-key", operation.as_str()),
    ];
    for body in [
        json!({}),
        json!(["disabled"]),
        json!({"status":{"disabled":null}}),
        json!({"status":["disabled"]}),
        json!({"status":"active"}),
        json!({"status":"retired"}),
        json!({"status":"disabled","reason":"x"}),
    ] {
        http::expect(
            &f.platform
                .write_with_headers(&f.org.router, Method::PUT, &url, &body, &headers)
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
    ensure!(grants == 0, "write permission was granted by default");
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    http::expect(
        &disable(f, &f.platform, id, initial, &operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    for permission in [
        "platform.private_ca.trust_domains.read",
        "platform.private_ca.trust_domains.write",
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
    let role = format!("domain-test-{}", key());
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', FALSE, 'platform')")
        .bind(&role).execute(&f.org.admin).await?;
    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2")
        .bind(&role).bind(permission).execute(&f.org.admin).await?;
    let (browser, _) = business::actor(&f.org, "internal_employee", None, Some(&role)).await?;
    let read = browser.get(&f.org.router, &path(id)).await?;
    if permission.ends_with(".read") {
        http::expect(&read, 200, None)?;
    } else {
        http::expect(&read, 403, Some("permission_denied"))?;
    }
    http::expect(
        &disable(f, &browser, id, version, &key(), None).await?,
        403,
        Some("permission_denied"),
    )
}

async fn audit_trigger(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_domain_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_domain_audit BEFORE INSERT ON console_platform_audit_events
         FOR EACH ROW EXECUTE FUNCTION test_reject_domain_audit();"
    } else {
        "DROP TRIGGER test_reject_domain_audit ON console_platform_audit_events; DROP FUNCTION test_reject_domain_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn binding(f: &BusinessFixture, domain: &str) -> Result<String> {
    let device = db::create_device(
        &f.org.admin,
        db::CreateDeviceParams {
            device_id: "domain-status-device",
            display_name: "Domain status device",
            organization_id: None,
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    let row = db::create_machine_certificate_binding(
        &f.org.admin,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: None,
            trust_domain: domain,
            workload_path: "/workload/domain-status",
            uri_san: &format!("spiffe://{domain}/workload/domain-status"),
            certificate_sha256: &"a".repeat(64),
            not_before: now - Duration::hours(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    Ok(row.id)
}

async fn check_change(
    f: &BusinessFixture,
    id: &str,
    org: &str,
    initial: &str,
    dual: bool,
) -> Result<()> {
    let (browser, user, seed) = if dual {
        dual_sign_in::sign_in(f).await?
    } else {
        business_mfa::sign_in(f, false).await?
    };
    let op = key();
    http::expect(
        &disable(f, &browser, org, initial, &key(), None).await?,
        404,
        Some("not_found"),
    )?;
    let retired_version = version(f, "retired-domain").await?;
    http::expect(
        &disable(
            f,
            &browser,
            "retired-domain",
            &retired_version,
            &key(),
            None,
        )
        .await?,
        409,
        Some("invalid_transition"),
    )?;
    let p = proof(f, (&browser, &user, &seed), id, initial, &op).await?;
    http::expect(
        &disable(f, &browser, id, initial, &key(), Some(&p)).await?,
        403,
        Some("permission_denied"),
    )?;
    audit_trigger(&f.org.admin, true).await?;
    http::expect(
        &disable(f, &browser, id, initial, &op, Some(&p)).await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(
        version(f, id).await? == initial
            && count(&f.org.admin, &op, false).await? == 0
            && count(&f.org.admin, &op, true).await? == 0,
        "failed audit left partial state"
    );
    audit_trigger(&f.org.admin, false).await?;
    if dual {
        ca_audit::failure(&f.org.admin, true).await?;
        http::expect(
            &disable(f, &browser, id, initial, &op, Some(&p)).await?,
            503,
            Some("unavailable"),
        )?;
        ensure!(
            version(f, id).await? == initial
                && count(&f.org.admin, &op, false).await? == 0
                && count(&f.org.admin, &op, true).await? == 0,
            "system audit failure left partial state"
        );
        ca_audit::absent(&f.org.admin, "private_ca.trust_domain.disabled", id).await?;
        ca_audit::failure(&f.org.admin, false).await?;
    }
    let success = disable(f, &browser, id, initial, &op, Some(&p)).await?;
    if success.status == 503 {
        ensure!(
            version(f, id).await? == initial
                && count(&f.org.admin, &op, false).await? == 0
                && count(&f.org.admin, &op, true).await? == 0,
            "unavailable response left partial state"
        );
        ca_audit::absent(&f.org.admin, "private_ca.trust_domain.disabled", id).await?;
    }
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["status"] == "disabled" && etag(&success)? != initial,
        "status or version did not change"
    );
    let replay = disable(f, &browser, id, initial, &op, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        replay.body == success.body && etag(&replay)? == etag(&success)?,
        "replay differs"
    );
    http::expect(
        &disable(f, &browser, id, initial, &key(), None).await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &disable(f, &browser, id, etag(&success)?, &key(), None).await?,
        409,
        Some("invalid_transition"),
    )?;
    check_audit(f, &browser, id, &op).await?;
    ca_audit::check(
        &f.org.admin,
        "private_ca.trust_domain.disabled",
        id,
        &op,
        &user,
    )
    .await?;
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
            &disable(f, &browser, id, initial, &op, None).await?,
            403,
            Some("permission_denied"),
        )?;
        db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, permission).await?;
    }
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
    let receipt = browser
        .get(&f.org.router, &format!("/api/v1/operations/{op}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    let audit = browser
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={op}"),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    ensure!(
        audit.body["items"][0]["action"] == "trust_domain.disable"
            && audit.body["items"][0]["target_id"] == id
    );
    let mut tx = global(&f.org.admin).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.trust_domain.disabled' AND detail = $1")
        .bind(id).fetch_one(&mut *tx).await?;
    ensure!(n == 1, "legacy audit missing or duplicated");
    tx.commit().await?;
    let dashboard = browser
        .get(&f.org.router, "/api/v1/platform/dashboard/insights")
        .await?;
    http::expect(&dashboard, 200, None)?;
    ensure!(dashboard.body["recent"].as_array().is_some_and(|rows| rows
        .iter()
        .any(|r| r["action"] == "trust_domain.disable" && r["module"] == "trust_domains")));
    let workbench = browser.get(&f.org.router, "/api/v1/workbench").await?;
    http::expect(&workbench, 200, None)?;
    ensure!(workbench.body["recent_activity"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["action"] == "trust_domain.disable")));
    Ok(())
}

async fn migration(pool: &PgPool) -> Result<()> {
    const SQL: &str = include_str!(
        "../../migrations/20261229090000_add_console_platform_trust_domain_disable.sql"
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
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_permissions WHERE permission_id = $1")
            .bind(WRITE)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(n == 0, "migration granted write permission");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let certificate = certificates::seed(&f.org.admin, None, "domain-status.example.test").await?;
    let org = db::create_trust_domain(
        &f.org.admin,
        CreateTrustDomainParams {
            organization_id: Some(&f.org.organization),
            name: "org-domain.example.test",
        },
    )
    .await?;
    let binding = binding(f, "domain-status.example.test").await?;
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("INSERT INTO trust_domains (id, name, status) VALUES ('retired-domain', 'retired.example.test', 'retired')")
        .execute(&mut *tx).await?;
    tx.commit().await?;
    let initial = version(f, &certificate.trust_domain_id).await?;
    check_access(f, &certificate.trust_domain_id, &org.id, &initial).await?;
    check_change(f, &certificate.trust_domain_id, &org.id, &initial, false).await?;
    let stored = db::get_issued_certificate(&f.org.admin, &certificate.id)
        .await?
        .context("missing certificate")?;
    let binding = db::get_machine_certificate_binding(&f.org.admin, &binding)
        .await?
        .context("missing binding")?;
    ensure!(
        stored.status == "issued" && binding.status == "active",
        "disable cascaded to certificate or binding"
    );
    ensure!(
        db::list_certificate_revocation_list_snapshot(&f.org.admin, &certificate.trust_domain_id)
            .await
            .is_err(),
        "disabled domain still permits a CRL snapshot"
    );
    let enrollment = db::create_enrollment(
        &f.org.admin,
        keylo::models::CreateEnrollmentParams {
            trust_domain_id: &certificate.trust_domain_id,
            profile_id: &certificate.profile_id,
            issuer_provider_id: None,
            subject: "new.example.test",
            idempotency_key: "disabled-domain-enrollment",
        },
    )
    .await;
    ensure!(
        enrollment.is_err(),
        "disabled domain accepted a new enrollment"
    );
    migration(&f.org.admin).await
}

pub(crate) async fn check_dual(f: &BusinessFixture) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query(
        "INSERT INTO trust_domains (id, name, status) VALUES
        ('dual-domain', 'dual.example.test', 'active'),
        ('retired-domain', 'retired.example.test', 'retired')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    let initial = version(f, "dual-domain").await?;
    check_change(f, "dual-domain", "missing-domain", &initial, true).await
}
