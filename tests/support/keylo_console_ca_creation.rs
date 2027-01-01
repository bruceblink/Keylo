//! Verify platform CA creation, permissions, receipts and audits in PostgreSQL.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    business_mfa, ca_audit, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};

const DOMAINS: &str = "/api/v1/platform/trust-domains";
const PROFILES: &str = "/api/v1/platform/certificate-profiles";
const DOMAIN_WRITE: &str = "keylo-console-platform-trust-domains-write";
const PROFILE_WRITE: &str = "keylo-console-platform-certificate-profiles-write";
const DOMAIN_READ: &str = "keylo-console-platform-trust-domains-read";

async fn create(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    body: &Value,
    operation: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    let mut headers = vec![("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(&f.org.router, Method::POST, path, body, &headers)
        .await
}

async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    path: &str,
    body: &Value,
    operation: &str,
) -> Result<String> {
    let (browser, _, _) = actor;
    let required = create(f, browser, path, body, operation, None).await?;
    verify(f, actor, required, operation).await
}

async fn verify(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    required: http::Reply,
    operation: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(count(&f.org.admin, operation, false).await? == 0);
    let verification = required.body["verification_id"]
        .as_str()
        .context("verification ID")?;
    let code = next_code(f, user, seed).await?;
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
        .context("step-up proof")?
        .to_owned())
}

// Wait for a real TOTP time step when login or a previous operation used it.
async fn next_code(f: &BusinessFixture, user: &str, seed: &str) -> Result<String> {
    for _ in 0..3 {
        match business_mfa::next_code(&f.org.admin, user, seed).await {
            Ok(code) => return Ok(code),
            Err(error) if error.to_string() == "no unused TOTP step is currently valid" => {
                let now = chrono::Utc::now().timestamp();
                let seconds = 30 - now.rem_euclid(30) + 1;
                tokio::time::sleep(std::time::Duration::from_secs(seconds as u64)).await;
            }
            Err(error) => return Err(error),
        }
    }
    anyhow::bail!("no unused TOTP step after waiting for the next time window")
}

async fn audit_failure(f: &BusinessFixture, enabled: bool) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let sql = if enabled {
        "CREATE FUNCTION test_reject_ca_create_audit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_ca_create_audit BEFORE INSERT ON audit_logs FOR EACH ROW
         WHEN (NEW.event_type IN ('private_ca.trust_domain.created', 'private_ca.certificate_profile.created'))
         EXECUTE FUNCTION test_reject_ca_create_audit();"
    } else {
        "DROP TRIGGER test_reject_ca_create_audit ON audit_logs; DROP FUNCTION test_reject_ca_create_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn complete(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    path: &str,
    body: &Value,
    event: &str,
) -> Result<(http::Reply, String)> {
    let operation = key();
    let p = proof(f, actor, path, body, &operation).await?;
    audit_failure(f, true).await?;
    let failed = create(f, actor.0, path, body, &operation, Some(&p)).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    ensure!(count(&f.org.admin, &operation, false).await? == 0);
    ensure!(count(&f.org.admin, &operation, true).await? == 0);
    audit_failure(f, false).await?;
    let created = create(f, actor.0, path, body, &operation, Some(&p)).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"].as_str().context("created ID")?;
    etag(&created)?;
    let replay = create(f, actor.0, path, body, &operation, None).await?;
    http::expect(&replay, 201, None)?;
    ensure!(replay.body == created.body && etag(&replay)? == etag(&created)?);
    let mut changed = body.clone();
    changed["name"] = json!("different");
    http::expect(
        &create(f, actor.0, path, &changed, &operation, None).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    ca_audit::check(&f.org.admin, event, id, &operation, actor.1).await?;
    let audit = actor
        .0
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={operation}"),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    let expected = if path == DOMAINS {
        "trust_domain.create"
    } else {
        "certificate_profile.create"
    };
    ensure!(audit.body["items"][0]["action"] == expected);
    Ok((created, operation))
}

async fn scope(f: &BusinessFixture, browser: &http::Browser, domain: &str) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query(
        "INSERT INTO trust_domains (id, name, organization_id, tenant_id)
        SELECT 'ca-creation-scoped', 'same.example.test', id, tenant_id
        FROM organizations WHERE id = $1",
    )
    .bind(&f.org.organization)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO certificate_profiles
        (id, trust_domain_id, name, version, profile_type, organization_id, tenant_id)
        SELECT 'ca-creation-scoped-profile', 'ca-creation-scoped', 'server', 1, 'server', id, tenant_id
        FROM organizations WHERE id = $1")
        .bind(&f.org.organization).execute(&mut *tx).await?;
    tx.commit().await?;
    let domains = browser
        .get(&f.org.router, &format!("{DOMAINS}?q=SAME&status=active"))
        .await?;
    http::expect(&domains, 200, None)?;
    ensure!(domains.body["items"]
        .as_array()
        .is_some_and(|items| items.len() == 1 && items[0]["id"] == domain));
    let profiles = browser
        .get(
            &f.org.router,
            &format!("{PROFILES}?q=same.example.test&status=draft"),
        )
        .await?;
    http::expect(&profiles, 200, None)?;
    ensure!(profiles.body["pagination"]["total"] == 1);
    let scoped = json!({"trust_domain_id":"ca-creation-scoped","name":"server","version":"1","profile_type":"server"});
    http::expect(
        &create(f, browser, PROFILES, &scoped, &key(), None).await?,
        404,
        Some("not_found"),
    )?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, DOMAIN_WRITE).await?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, PROFILE_WRITE).await?;
    let domain = json!({"name":"same.example.test"});
    http::expect(
        &create(f, &f.platform, DOMAINS, &domain, &key(), None).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &create(f, &f.member, DOMAINS, &domain, &key(), None).await?,
        403,
        Some("permission_denied"),
    )?;
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let actor = (&browser, user.as_str(), seed.as_str());
    let (created, _) = complete(
        f,
        actor,
        DOMAINS,
        &domain,
        "private_ca.trust_domain.created",
    )
    .await?;
    ensure!(created.body["status"] == "active");
    let id = created.body["id"].as_str().context("domain ID")?;
    http::expect(
        &create(f, &browser, DOMAINS, &domain, &key(), None).await?,
        409,
        Some("trust_domain_name_conflict"),
    )?;
    let profile = json!({"trust_domain_id":id,"name":"server","version":"9007199254740993","profile_type":"server"});
    let (created, operation) = complete(
        f,
        actor,
        PROFILES,
        &profile,
        "private_ca.certificate_profile.created",
    )
    .await?;
    ensure!(created.body["status"] == "draft" && created.body["version"] == "9007199254740993");
    http::expect(
        &create(f, &browser, PROFILES, &profile, &key(), None).await?,
        409,
        Some("certificate_profile_version_conflict"),
    )?;
    scope(f, &browser, id).await?;
    permission_boundaries(f, actor, &profile, &created, &operation).await?;
    for body in [
        json!({"name":"bad..test"}),
        json!({"name":"other.test","organization_id":"org"}),
    ] {
        http::expect(
            &create(f, &browser, DOMAINS, &body, &key(), None).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    Ok(())
}

async fn permission_boundaries(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    profile: &Value,
    created: &http::Reply,
    operation: &str,
) -> Result<()> {
    let (browser, _, _) = actor;
    let receipt = format!("/api/v1/operations/{operation}");
    ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, PROFILE_WRITE).await?);
    http::expect(
        &create(f, browser, PROFILES, profile, operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, PROFILE_WRITE).await?;
    ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, DOMAIN_READ).await?);
    http::expect(
        &browser.get(&f.org.router, &receipt).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &create(f, browser, PROFILES, profile, operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    let path = format!(
        "{PROFILES}/{}/status",
        created.body["id"].as_str().context("profile ID")?
    );
    let version = etag(created)?;
    let activation = key();
    let body = json!({"status":"active"});
    let headers = [
        ("if-match", version),
        ("idempotency-key", activation.as_str()),
    ];
    let required = browser
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    let proof = verify(f, actor, required, &activation).await?;
    let headers = [
        ("if-match", version),
        ("idempotency-key", activation.as_str()),
        ("x-step-up-proof", proof.as_str()),
    ];
    let active = browser
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&active, 200, None)?;
    http::expect(
        &browser
            .get(&f.org.router, &format!("/api/v1/operations/{activation}"))
            .await?,
        200,
        None,
    )?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, DOMAIN_READ).await?;
    http::expect(&browser.get(&f.org.router, &receipt).await?, 200, None)?;
    Ok(())
}
