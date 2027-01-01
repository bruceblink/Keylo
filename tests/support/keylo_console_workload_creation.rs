//! Exercise platform binding creation with synthetic certificates and actors.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    business_mfa, ca_audit, http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{db, models::CreateTrustDomainParams};
use rcgen::{CertificateParams, KeyPair, SanType};
use serde_json::{json, Value};

#[path = "keylo_console_audit_migration.rs"]
mod audit_migration;

const PATH: &str = "/api/v1/platform/workload-identities";
const CANDIDATES: &str = "/api/v1/platform/workload-identity-candidates";
const WRITE: &str = "keylo-console-platform-workload-identities-write";
const DOMAIN_READ: &str = "keylo-console-platform-trust-domains-read";
const MIGRATION: &str = include_str!(
    "../../migrations/20270101020000_add_console_platform_workload_creation_audit.sql"
);

fn certificate(path: &str) -> Result<String> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.subject_alt_names = vec![SanType::URI(
        format!("spiffe://example.test/{path}").try_into()?,
    )];
    Ok(params.self_signed(&KeyPair::generate()?)?.pem())
}

async fn create(
    f: &BusinessFixture,
    browser: &http::Browser,
    body: &Value,
    operation: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    let mut headers = vec![("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(&f.org.router, Method::POST, PATH, body, &headers)
        .await
}

async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    body: &Value,
    operation: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let reply = create(f, browser, body, operation, None).await?;
    verify(f, (browser, user, seed), reply).await
}

async fn verify(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    reply: http::Reply,
) -> Result<String> {
    let (browser, user, seed) = actor;
    http::expect(&reply, 428, Some("step_up_required"))?;
    let verification = reply.body["verification_id"]
        .as_str()
        .context("verification ID")?;
    let mut code = None;
    for _ in 0..3 {
        match business_mfa::next_code(&f.org.admin, user, seed).await {
            Ok(value) => {
                code = Some(value);
                break;
            }
            Err(error) if error.to_string() == "no unused TOTP step is currently valid" => {
                let seconds = 30 - chrono::Utc::now().timestamp().rem_euclid(30) + 1;
                tokio::time::sleep(std::time::Duration::from_secs(seconds as u64)).await;
            }
            Err(error) => return Err(error),
        }
    }
    let code = code.context("no unused TOTP step after waiting")?;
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

async fn status_receipt(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    created: &http::Reply,
) -> Result<String> {
    let id = created.body["id"].as_str().context("binding ID")?;
    let path = format!("{PATH}/{id}/status");
    let version = etag(created)?;
    let operation = key();
    let body = json!({"status":"disabled"});
    let headers = [
        ("if-match", version),
        ("idempotency-key", operation.as_str()),
    ];
    let required = actor
        .0
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    let proof = verify(f, actor, required).await?;
    let headers = [
        ("if-match", version),
        ("idempotency-key", operation.as_str()),
        ("x-step-up-proof", proof.as_str()),
    ];
    let updated = actor
        .0
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&updated, 200, None)?;
    Ok(operation)
}

async fn audit_failure(f: &BusinessFixture, kind: &str, enabled: bool) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let (table, condition) = match kind {
        "business" => (
            "console_platform_audit_events",
            "NEW.action = 'workload_identity.create'",
        ),
        "system" => (
            "audit_logs",
            "NEW.event_type = 'machine_certificate.binding.created'",
        ),
        "receipt" => (
            "console_organization_operations",
            "NEW.status = 'completed'",
        ),
        _ => anyhow::bail!("unknown test failure"),
    };
    let sql = if enabled {
        format!(
            "CREATE FUNCTION test_workload_create_failure() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'test transaction failure'; END $$;
            CREATE TRIGGER test_workload_create_failure BEFORE {} ON {table}
            FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION test_workload_create_failure();",
            if kind == "receipt" {
                "UPDATE"
            } else {
                "INSERT"
            }
        )
    } else {
        format!(
            "DROP TRIGGER test_workload_create_failure ON {table};
            DROP FUNCTION test_workload_create_failure();"
        )
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn new_device_count(f: &BusinessFixture, name: &str) -> Result<i64> {
    let mut tx = global(&f.org.admin).await?;
    let count = sqlx::query_scalar("SELECT count(*) FROM principals WHERE display_name = $1")
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(count)
}

async fn complete(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    body: &Value,
    check_rollback: bool,
) -> Result<(http::Reply, String)> {
    let operation = key();
    let p = proof(f, actor, body, &operation).await?;
    if check_rollback {
        for kind in ["business", "system", "receipt"] {
            audit_failure(f, kind, true).await?;
            let failed = create(f, actor.0, body, &operation, Some(&p)).await?;
            http::expect(&failed, 503, Some("unavailable"))?;
            ensure!(count(&f.org.admin, &operation, false).await? == 0);
            ensure!(count(&f.org.admin, &operation, true).await? == 0);
            ensure!(new_device_count(f, "New workload").await? == 0);
            audit_failure(f, kind, false).await?;
        }
    }
    let created = create(f, actor.0, body, &operation, Some(&p)).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"].as_str().context("binding ID")?;
    etag(&created)?;
    ensure!(created
        .body
        .as_object()
        .is_some_and(|object| object.len() == 8));
    let replay = create(f, actor.0, body, &operation, None).await?;
    http::expect(&replay, 201, None)?;
    ensure!(replay.body == created.body && etag(&replay)? == etag(&created)?);
    let mut changed = body.clone();
    changed["principal"] = json!({"type":"new_device","display_name":"changed"});
    http::expect(
        &create(f, actor.0, &changed, &operation, None).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    ca_audit::check(
        &f.org.admin,
        "machine_certificate.binding.created",
        id,
        &operation,
        actor.1,
    )
    .await?;
    let events = actor
        .0
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={operation}"),
        )
        .await?;
    http::expect(&events, 200, None)?;
    ensure!(events.body["items"][0]["action"] == "workload_identity.create");
    Ok((created, operation))
}

async fn seed_principals(f: &BusinessFixture) -> Result<(String, String)> {
    let device = db::create_device(
        &f.org.admin,
        db::CreateDeviceParams {
            device_id: "creation-scoped-device",
            display_name: "Scoped device",
            organization_id: Some(&f.org.organization),
        },
    )
    .await?
    .principal_id;
    let secret = uuid::Uuid::new_v4().to_string();
    db::create_service_client(
        &f.org.admin,
        db::CreateServiceClientParams {
            service_id: "creation-service",
            service_secret: &secret,
            name: "Creation service",
            description: None,
            organization_id: None,
            allowed_scopes: &[],
            allowed_audiences: &[],
            integration_type: "internal",
            introspection_allowed: false,
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await?;
    let service = sqlx::query_scalar("SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = 'creation-service'")
        .fetch_one(&f.org.admin).await?;
    Ok((device, service))
}

async fn migration_repeat(f: &BusinessFixture) -> Result<()> {
    audit_migration::check(
        &f.org.admin,
        include_str!("../../migrations/20270101010000_add_console_platform_ca_creation_audit.sql"),
        "console_platform_audit_actions_v15_check",
        MIGRATION,
        &[
            include_str!("../../migrations/20270101030000_add_console_platform_identity_source_management.sql"),
            include_str!("../../migrations/20270101050000_add_console_session_policy_audit.sql"),
        ],
        "workload_identity.create",
        "workload_identity",
    )
    .await
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    migration_repeat(f).await?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?;
    db::create_trust_domain(
        &f.org.admin,
        CreateTrustDomainParams {
            organization_id: None,
            name: "example.test",
        },
    )
    .await?;
    let body = json!({"certificate_pem":certificate("new")?,
        "principal":{"type":"new_device","display_name":"New workload"}});
    for browser in [&f.platform, &f.member, &f.foreign, &f.internal_without_role] {
        http::expect(
            &create(f, browser, &body, &key(), None).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let actor = (&browser, user.as_str(), seed.as_str());
    let empty = browser
        .get(&f.org.router, &format!("{CANDIDATES}?q=New%20workload"))
        .await?;
    http::expect(&empty, 200, None)?;
    ensure!(empty.body["pagination"]["total"] == 0);
    let (created, operation) = complete(f, actor, &body, true).await?;
    let principal = created.body["principal_id"]
        .as_str()
        .context("new principal")?;
    let mut tx = global(&f.org.admin).await?;
    let credentials: i64 =
        sqlx::query_scalar("SELECT count(*) FROM machine_credentials WHERE principal_id = $1")
            .bind(principal)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    ensure!(credentials == 0 && new_device_count(f, "New workload").await? == 1);
    let duplicate = create(f, &browser, &body, &key(), None).await?;
    http::expect(&duplicate, 409, Some("workload_identity_conflict"))?;
    let (scoped, service) = seed_principals(f).await?;
    let scoped_body = json!({"certificate_pem":certificate("scoped")?,
        "principal":{"type":"existing","principal_id":scoped}});
    http::expect(
        &create(f, &browser, &scoped_body, &key(), None).await?,
        404,
        Some("not_found"),
    )?;
    let service_body = json!({"certificate_pem":certificate("service")?,
        "principal":{"type":"existing","principal_id":service}});
    let (bound, _) = complete(f, actor, &service_body, false).await?;
    ensure!(bound.body["principal_type"] == "service" && bound.body["principal_id"] == service);
    let candidates = browser
        .get(
            &f.org.router,
            &format!("{CANDIDATES}?q=Creation&page_size=1"),
        )
        .await?;
    http::expect(&candidates, 200, None)?;
    ensure!(
        candidates.body["pagination"]["total"] == 1
            && candidates.body["items"][0]["principal_id"] == service
    );
    let listed = browser
        .get(&f.org.router, &format!("{PATH}?q=service&status=active"))
        .await?;
    http::expect(&listed, 200, None)?;
    ensure!(listed.body["pagination"]["total"] == 1);
    let status_operation = status_receipt(f, actor, &created).await?;
    ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, DOMAIN_READ).await?);
    http::expect(
        &create(f, &browser, &body, &operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser.get(&f.org.router, CANDIDATES).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser
            .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser
            .get(
                &f.org.router,
                &format!("/api/v1/operations/{status_operation}"),
            )
            .await?,
        200,
        None,
    )?;
    db::assign_permission_to_role(&f.org.admin, PLATFORM_ADMIN, DOMAIN_READ).await?;
    ensure!(db::revoke_permission_from_role(&f.org.admin, PLATFORM_ADMIN, WRITE).await?);
    http::expect(
        &create(f, &browser, &body, &operation, None).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &browser
            .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}
