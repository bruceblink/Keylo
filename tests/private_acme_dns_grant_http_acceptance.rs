use anyhow::{ensure, Context, Result};
use axum::http::StatusCode;
use axum_test::TestServer;
use chrono::Timelike;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use keylo::{
    config::{Config, KeyloMode},
    db,
    models::Claims,
    private_acme::PrivateAcmeServiceConfig,
    startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    ffi::OsString,
    time::{SystemTime, UNIX_EPOCH},
};
use totp_rs::{Algorithm as TotpAlgorithm, Secret, TOTP};
use uuid::Uuid;

#[path = "support/private_acme_dns_grants.rs"]
mod grant_support;
#[path = "support/test_database.rs"]
mod test_database;

const ADMIN_CLIENT_ID: &str = "private-acme-dns-grant-admin";
const ADMIN_CLIENT_SECRET: &str = "PrivateAcmeDnsGrantAdmin#123";
const ACME_ENABLED_ENV: &str = "KEYLO_PRIVATE_ACME_ENABLED";
const ACME_DIRECTORY_ENV: &str = "KEYLO_PRIVATE_ACME_DIRECTORY_URL";
const ACME_DOMAIN_ENV: &str = "KEYLO_PRIVATE_ACME_TRUST_DOMAIN_ID";
const AUDIT_EVENT: &str = "private_acme.dns_grant.created";

struct RestoredEnvironment {
    values: [(&'static str, Option<OsString>); 3],
}

impl RestoredEnvironment {
    fn capture() -> Self {
        Self {
            values: [
                (ACME_ENABLED_ENV, std::env::var_os(ACME_ENABLED_ENV)),
                (ACME_DIRECTORY_ENV, std::env::var_os(ACME_DIRECTORY_ENV)),
                (ACME_DOMAIN_ENV, std::env::var_os(ACME_DOMAIN_ENV)),
            ],
        }
    }
}

impl Drop for RestoredEnvironment {
    fn drop(&mut self) {
        for (name, value) in &self.values {
            if let Some(value) = value {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
    }
}

fn pki_config(database_url: &str, suffix: &str) -> Config {
    let username = format!("private-acme-dns-admin-{suffix}");
    Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        mode: KeyloMode::StandalonePki,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some("PrivateAcmeDnsGrantHuman#123".to_owned()),
        mfa_secret_key: Some(Uuid::new_v4().simple().to_string()),
        mfa_require_for_admins: true,
        ..Config::default()
    }
}

fn grant_payload(setup: &grant_support::DomainSetup, name: &str, reference: &str) -> Value {
    let expires_at = (chrono::Utc::now() + chrono::Duration::hours(2))
        .with_nanosecond(0)
        .expect("timestamp can be rounded to seconds")
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    json!({
        "account_id": setup.account_id,
        "profile_id": setup.profile_id,
        "profile_version": setup.profile_version,
        "issuer_provider_id": setup.issuer_provider_id,
        "dns_name": name,
        "approval_reference": reference,
        "expires_at": expires_at,
    })
}

async fn human_token(server: &TestServer, username: &str) -> String {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": username,
            "client_secret": "PrivateAcmeDnsGrantHuman#123"
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human admin token")
        .to_owned()
}

fn machine_token(config: &Config) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        credential_version: None,
        sub: format!("client:{ADMIN_CLIENT_ID}"),
        uid: None,
        principal_id: None,
        principal_type: Some("client".to_owned()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        iss: config.jwt_issuer.clone(),
        aud: "keylo".to_owned(),
        scope: vec!["admin".to_owned()],
        role: vec!["admin".to_owned()],
        token_type: "access".to_owned(),
        password_change_required: false,
        exp: now + 600,
        iat: now,
        jti: Uuid::new_v4().to_string(),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(config.jwt_key_id.clone());
    encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(config.jwt_private_key_pem.as_bytes())
            .context("test JWT signing key must be valid")?,
    )
    .context("test machine JWT must be signed")
}

fn totp_code(seed: &str) -> Result<String> {
    totp_code_at_offset(seed, 0)
}

fn totp_code_at_offset(seed: &str, offset: u64) -> Result<String> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .context("TOTP seed from enrollment must be valid Base32")?;
    let totp = TOTP::new(
        TotpAlgorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".to_owned()),
        "verification".to_owned(),
    )
    .context("TOTP test profile must be valid")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock must be after the Unix epoch")?
        .as_secs();
    Ok(totp.generate(now + offset))
}

async fn audit_rows(pool: &PgPool, actor: &str) -> Result<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT event_type, detail FROM audit_logs WHERE event_type = $1 AND actor = $2",
    )
    .bind(AUDIT_EVENT)
    .bind(actor)
    .fetch_all(pool)
    .await?)
}

/// 登记因子后验证旧令牌和恢复码不能用于敏感操作。
async fn enroll_and_check_recovery(
    server: &TestServer,
    config: &Config,
    token: &str,
    path: &str,
    payload: &Value,
) -> Result<String> {
    let enrollment = server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    ensure!(enrollment.status_code() == StatusCode::OK);
    let enrollment_body = enrollment.json::<Value>();
    let seed = enrollment_body["data"]["manual_entry_key"]
        .as_str()
        .context("TOTP enrollment must return its user-owned seed")?;
    let code = totp_code(seed)?;
    let enabled = server
        .post("/v1/user/mfa/totp/verify")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({"code": code}))
        .await;
    ensure!(enabled.status_code() == StatusCode::OK);
    let recovery_code = enabled.json::<Value>()["data"]["recovery_codes"][0]
        .as_str()
        .context("TOTP verification must return recovery codes")?
        .to_owned();
    let no_recent_factor = server
        .post(path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(payload)
        .await;
    ensure!(no_recent_factor.status_code() == StatusCode::UNAUTHORIZED);
    let login = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": config.super_admin_username.as_deref().unwrap(),
            "client_secret": config.super_admin_password.as_deref().unwrap(),
            "totp_code": totp_code_at_offset(seed, 30)?
        }))
        .await;
    ensure!(login.status_code() == StatusCode::OK);
    let token = login.json::<Value>()["access_token"]
        .as_str()
        .context("missing TOTP login")?
        .to_owned();
    let recent_factor = server
        .post("/v1/user/mfa/verify")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({"recovery_code": recovery_code}))
        .await;
    ensure!(recent_factor.status_code() == StatusCode::BAD_REQUEST);

    Ok(token)
}

async fn exercise_enabled_routes(database_url: &str, suffix: &str) -> Result<()> {
    let _environment = RestoredEnvironment::capture();
    let db_pool = db::init_db_pool(database_url).await?;
    db::run_migrations(&db_pool).await?;
    let setup = grant_support::create_domain_setup(&db_pool, suffix).await?;
    let config = pki_config(database_url, suffix);
    std::env::set_var(ACME_ENABLED_ENV, "true");
    std::env::set_var(
        ACME_DIRECTORY_ENV,
        format!("https://acme-{suffix}.test/acme/directory"),
    );
    std::env::set_var(ACME_DOMAIN_ENV, &setup.trust_domain_id);
    let wrong_mode = PrivateAcmeServiceConfig::from_environment(&KeyloMode::StandaloneAdmin)
        .expect_err("enabled private ACME must reject other modes");
    ensure!(wrong_mode
        .to_string()
        .contains("requires KEYLO_MODE=standalone-pki"));

    let app = startup::init_app_router_with_db_and_admin(
        config.clone(),
        database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await?;
    let server = TestServer::new(app);
    let token = human_token(&server, config.super_admin_username.as_deref().unwrap()).await;
    let machine = machine_token(&config)?;
    let path = format!(
        "/v1/admin/private-ca/trust-domains/{}/acme/dns-grants",
        setup.trust_domain_id
    );

    let unauthenticated = server
        .post(&path)
        .json(&grant_payload(
            &setup,
            "api-private-acme.test",
            "approval-http-1",
        ))
        .await;
    ensure!(unauthenticated.status_code() == StatusCode::UNAUTHORIZED);

    let payload = grant_payload(&setup, "api-private-acme.test", "approval-http-1");
    let no_factor = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&payload)
        .await;
    ensure!(no_factor.status_code() == StatusCode::FORBIDDEN);
    ensure!(no_factor.json::<Value>()["error"] == "mfa_enrollment_required");

    let token = enroll_and_check_recovery(&server, &config, &token, &path, &payload).await?;

    let machine_write = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    ensure!(machine_write.status_code() == StatusCode::FORBIDDEN);

    let mut forged_actor_payload = payload.clone();
    forged_actor_payload["approved_by"] = json!("user:untrusted-client");
    let forged_actor = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&forged_actor_payload)
        .await;
    ensure!(forged_actor.status_code() == StatusCode::UNPROCESSABLE_ENTITY);

    sqlx::query(
        "ALTER TABLE audit_logs ADD CONSTRAINT private_acme_dns_grant_audit_acceptance_block
         CHECK (event_type <> 'private_acme.dns_grant.created')",
    )
    .execute(&db_pool)
    .await?;
    let blocked_payload = grant_payload(
        &setup,
        "rollback.private-acme.test",
        "approval-http-rollback",
    );
    let blocked_audit = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&blocked_payload)
        .await;
    sqlx::query(
        "ALTER TABLE audit_logs DROP CONSTRAINT private_acme_dns_grant_audit_acceptance_block",
    )
    .execute(&db_pool)
    .await?;
    ensure!(blocked_audit.status_code() == StatusCode::INTERNAL_SERVER_ERROR);
    let rolled_back: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_dns_grants
         WHERE trust_domain_id = $1 AND account_id = $2 AND dns_name = $3",
    )
    .bind(&setup.trust_domain_id)
    .bind(&setup.account_id)
    .bind("rollback.private-acme.test")
    .fetch_one(&db_pool)
    .await?;
    ensure!(rolled_back == 0, "audit failure must roll back the grant");

    let created = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&payload)
        .await;
    ensure!(created.status_code() == StatusCode::CREATED);
    let created_body = created.json::<Value>();
    let grant_id = created_body["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("create response must contain grant ID"))?;
    let actor = format!("user:{}", config.super_admin_username.as_deref().unwrap());
    ensure!(created_body["approved_by"] == actor);

    let replay = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&payload)
        .await;
    ensure!(replay.status_code() == StatusCode::OK);
    ensure!(replay.json::<Value>()["id"] == grant_id);
    let logs = audit_rows(&db_pool, &actor).await?;
    ensure!(
        logs.len() == 1,
        "exact grant replay must not add another audit"
    );
    ensure!(!logs[0].1.contains("api-private-acme.test"));
    ensure!(!logs[0].1.contains("approval-http-1"));
    for id in [
        &setup.account_id,
        &setup.trust_domain_id,
        &setup.profile_id,
        &setup.issuer_provider_id,
    ] {
        ensure!(logs[0].1.contains(id), "audit detail must bind {id}");
    }

    let read = server
        .get(&format!("{path}/{grant_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    ensure!(read.status_code() == StatusCode::OK);
    ensure!(read.json::<Value>()["id"] == grant_id);

    let changed_replay_payload = {
        let mut changed = payload.clone();
        changed["expires_at"] = json!((chrono::Utc::now() + chrono::Duration::hours(3))
            .with_nanosecond(0)
            .expect("timestamp can be rounded to seconds")
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        changed
    };
    let changed_replay = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&changed_replay_payload)
        .await;
    ensure!(changed_replay.status_code() == StatusCode::CONFLICT);
    ensure!(changed_replay
        .text()
        .contains("private_acme_dns_grant_approval_mismatch"));

    let wrong_domain = server
        .post("/v1/admin/private-ca/trust-domains/other-domain/acme/dns-grants")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&payload)
        .await;
    ensure!(wrong_domain.status_code() == StatusCode::NOT_FOUND);
    let unknown_grant = server
        .get(&format!("{path}/unknown-grant"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    ensure!(unknown_grant.status_code() == StatusCode::NOT_FOUND);

    let mut unknown_account_payload = payload.clone();
    unknown_account_payload["account_id"] = json!("unknown-account");
    let unknown_account = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&unknown_account_payload)
        .await;
    ensure!(unknown_account.status_code() == StatusCode::NOT_FOUND);

    let invalid_name = server
        .post(&path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&grant_payload(
            &setup,
            "Upper.private-acme.test",
            "approval-http-2",
        ))
        .await;
    ensure!(invalid_name.status_code() == StatusCode::BAD_REQUEST);
    ensure!(invalid_name
        .text()
        .contains("private_acme_dns_name_not_canonical"));

    std::env::set_var(ACME_ENABLED_ENV, "off");
    let disabled_app = startup::init_app_router_with_db_and_admin(
        config.clone(),
        database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await?;
    let disabled_server = TestServer::new(disabled_app);
    ensure!(
        disabled_server
            .post(&path)
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&payload)
            .await
            .status_code()
            == StatusCode::NOT_FOUND,
        "the default-off configuration must not mount DNS grant routes"
    );

    db_pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; run scripts/private_acme_dns_grant_http_acceptance.sh"]
async fn private_acme_dns_grant_http_requires_enabled_human_platform_admin() -> Result<()> {
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database("private_acme_dns_grant_http").await?;
    pool.close().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let result = exercise_enabled_routes(&database_url, &suffix).await;
    let cleanup = test_database::drop_database(
        &maintenance_url,
        "private_acme_dns_grant_http",
        &database_name,
    )
    .await;
    result?;
    cleanup?;
    Ok(())
}
