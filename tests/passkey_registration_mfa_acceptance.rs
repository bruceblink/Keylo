//! Passkey registration MFA acceptance through the real app router and PostgreSQL 17.
//!
//! A synthetic TOTP factor and token-bound verification exercise the
//! registration boundary. Invalid WebAuthn credentials stay on the failure path.

use anyhow::{ensure, Context};
use axum::http::StatusCode;
use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use totp_rs::{Algorithm as TotpAlgorithm, Secret, TOTP};
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_passkey_")
        .expect("only generated Enterprise Passkey databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn drop_database(maintenance_url: &str, database_name: &str) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_enterprise_passkey_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url_for_name(&configured_url, &database_name)?).await?;
    Ok((maintenance_url, database_name, pool))
}

fn registration_config(database_url: &str) -> Config {
    Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        oidc_public_issuer: Some("https://identity.example.test".to_owned()),
        enable_setup_wizard: false,
        mfa_secret_key: Some(Uuid::new_v4().simple().to_string()),
        mfa_require_for_admins: false,
        ..Config::default()
    }
}

async fn human_token(
    server: &TestServer,
    username: &str,
    password: &str,
) -> anyhow::Result<String> {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({"client_id": username, "client_secret": password}))
        .await;
    ensure!(response.status_code() == StatusCode::OK);
    response.json::<Value>()["access_token"]
        .as_str()
        .map(str::to_owned)
        .context("human access token must be returned")
}

fn totp_code(seed: &str, step: u64) -> anyhow::Result<String> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .context("TOTP seed must be valid Base32")?;
    let totp = TOTP::new(
        TotpAlgorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".to_owned()),
        "verification".to_owned(),
    )?;
    Ok(totp.generate(step * 30))
}

/// 每个登录令牌消费不同的验证码时间步。
async fn human_token_with_totp(
    server: &TestServer,
    username: &str,
    password: &str,
    seed: &str,
    last: &mut u64,
) -> anyhow::Result<String> {
    loop {
        let current = chrono::Utc::now().timestamp() as u64 / 30;
        let step = current.max(*last + 1);
        if step > current + 1 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        }
        let response = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id":username,"client_secret":password,"totp_code":totp_code(seed, step)?
            }))
            .await;
        ensure!(response.status_code() == StatusCode::OK);
        *last = step;
        return response.json::<Value>()["access_token"]
            .as_str()
            .map(str::to_owned)
            .context("missing TOTP login token");
    }
}

fn invalid_registration_payload(challenge_id: &str) -> Value {
    json!({
        "challenge_id": challenge_id,
        "name": "Synthetic invalid authenticator",
        "credential": {
            "id": "AQ",
            "rawId": "AQ",
            "type": "public-key",
            "response": {
                "attestationObject": "AA",
                "clientDataJSON": "AA"
            }
        }
    })
}

fn token_jti(token: &str) -> anyhow::Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .context("access token payload must exist")?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
    claims["jti"]
        .as_str()
        .map(str::to_owned)
        .context("access token jti must exist")
}

async fn passkey_challenge_count(pool: &PgPool, user_id: &str) -> anyhow::Result<i64> {
    let mut transaction = pool.begin().await?;
    db::set_user_scope(&mut transaction, user_id).await?;
    let count = sqlx::query_scalar("SELECT COUNT(*) FROM passkey_challenges WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(count)
}

async fn challenge_consumed_at(
    pool: &PgPool,
    user_id: &str,
    challenge_id: &str,
) -> anyhow::Result<Option<chrono::NaiveDateTime>> {
    let mut transaction = pool.begin().await?;
    db::set_user_scope(&mut transaction, user_id).await?;
    let consumed_at = sqlx::query_scalar(
        "SELECT consumed_at FROM passkey_challenges WHERE user_id = $1 AND id = $2",
    )
    .bind(user_id)
    .bind(challenge_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(consumed_at)
}

async fn deny_registration_without_consuming(
    server: &TestServer,
    pool: &PgPool,
    user_id: &str,
    token: &str,
    challenge_id: &str,
) -> anyhow::Result<()> {
    let count_before = passkey_challenge_count(pool, user_id).await?;
    let options = server
        .post("/v1/user/passkeys/registration/options")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    ensure!(options.status_code() == StatusCode::FORBIDDEN);
    ensure!(options.json::<Value>()["error"] == "forbidden");
    ensure!(passkey_challenge_count(pool, user_id).await? == count_before);

    let complete = server
        .post("/v1/user/passkeys/registration/complete")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&invalid_registration_payload(challenge_id))
        .await;
    ensure!(complete.status_code() == StatusCode::FORBIDDEN);
    ensure!(complete.json::<Value>()["error"] == "forbidden");
    ensure!(challenge_consumed_at(pool, user_id, challenge_id)
        .await?
        .is_none());
    Ok(())
}

async fn reject_invalid_registration(
    server: &TestServer,
    pool: &PgPool,
    user_id: &str,
    token: &str,
    challenge_id: &str,
) -> anyhow::Result<()> {
    let response = server
        .post("/v1/user/passkeys/registration/complete")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&invalid_registration_payload(challenge_id))
        .await;
    ensure!(response.status_code() == StatusCode::BAD_REQUEST);
    let body = response.json::<Value>();
    ensure!(body["error"] == "invalid_request");
    ensure!(body["message"] == "passkey_registration_invalid");
    ensure!(challenge_consumed_at(pool, user_id, challenge_id)
        .await?
        .is_some());
    ensure!(db::list_passkeys(pool, user_id).await?.is_empty());
    Ok(())
}

async fn expire_recent_verification(
    pool: &PgPool,
    user_id: &str,
    token_jti: &str,
) -> anyhow::Result<()> {
    let result = sqlx::query(
        "UPDATE mfa_recent_verifications
         SET expires_at = NOW() - INTERVAL '1 second'
         WHERE user_id = $1 AND token_jti = $2",
    )
    .bind(user_id)
    .bind(token_jti)
    .execute(pool)
    .await?;
    ensure!(result.rows_affected() == 1);
    Ok(())
}

async fn insert_synthetic_passkey(pool: &PgPool, user_id: &str) -> anyhow::Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_user_scope(&mut transaction, user_id).await?;
    sqlx::query(
        "INSERT INTO passkey_credentials (id, user_id, credential_id, credential, name)
         VALUES ($1, $2, $3, '{}'::jsonb, 'Synthetic enabled factor')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(format!("synthetic-{}", Uuid::new_v4()))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn exercise_totp_registration_checks(
    server: &TestServer,
    pool: &PgPool,
    user_id: &str,
    username: &str,
    password: &str,
) -> anyhow::Result<String> {
    let bootstrap_token = human_token(server, username, password).await?;
    let bootstrap_options = server
        .post("/v1/user/passkeys/registration/options")
        .add_header("Authorization", format!("Bearer {bootstrap_token}"))
        .await;
    ensure!(bootstrap_options.status_code() == StatusCode::OK);
    let first_challenge_id = bootstrap_options.json::<Value>()["data"]["challenge_id"]
        .as_str()
        .context("Passkey options must return a challenge id")?
        .to_owned();
    reject_invalid_registration(server, pool, user_id, &bootstrap_token, &first_challenge_id)
        .await?;
    let bootstrap_options = server
        .post("/v1/user/passkeys/registration/options")
        .add_header("Authorization", format!("Bearer {bootstrap_token}"))
        .await;
    ensure!(bootstrap_options.status_code() == StatusCode::OK);
    let challenge_id = bootstrap_options.json::<Value>()["data"]["challenge_id"]
        .as_str()
        .context("Passkey options must return a challenge id")?
        .to_owned();
    ensure!(passkey_challenge_count(pool, user_id).await? == 2);

    let enrollment = server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {bootstrap_token}"))
        .await;
    ensure!(
        enrollment.status_code() == StatusCode::OK,
        "TOTP enrollment response: {}",
        enrollment.text()
    );
    let enrollment_body = enrollment.json::<Value>();
    let seed = enrollment_body["data"]["manual_entry_key"]
        .as_str()
        .context("TOTP enrollment must return a synthetic seed")?;
    let mut last_step = (chrono::Utc::now().timestamp() as u64 / 30).saturating_sub(1);
    let enabled = server
        .post("/v1/user/mfa/totp/verify")
        .add_header("Authorization", format!("Bearer {bootstrap_token}"))
        .json(&json!({"code": totp_code(seed, last_step)?}))
        .await;
    ensure!(enabled.status_code() == StatusCode::OK);
    let enabled_body = enabled.json::<Value>();
    let recovery_codes = enabled_body["data"]["recovery_codes"]
        .as_array()
        .context("TOTP enrollment must return recovery codes")?;
    let stale_recovery_code = recovery_codes[0]
        .as_str()
        .context("first synthetic recovery code must exist")?
        .to_owned();
    let missing_token =
        human_token_with_totp(server, username, password, seed, &mut last_step).await?;
    expire_recent_verification(pool, user_id, &token_jti(&missing_token)?).await?;
    deny_registration_without_consuming(server, pool, user_id, &missing_token, &challenge_id)
        .await?;

    let stale_token =
        human_token_with_totp(server, username, password, seed, &mut last_step).await?;
    let stale_proof = server
        .post("/v1/user/mfa/verify")
        .add_header("Authorization", format!("Bearer {stale_token}"))
        .json(&json!({"recovery_code": stale_recovery_code}))
        .await;
    ensure!(stale_proof.status_code() == StatusCode::BAD_REQUEST);
    expire_recent_verification(pool, user_id, &token_jti(&stale_token)?).await?;
    deny_registration_without_consuming(server, pool, user_id, &stale_token, &challenge_id).await?;

    let verified_token =
        human_token_with_totp(server, username, password, seed, &mut last_step).await?;
    let current_options = server
        .post("/v1/user/passkeys/registration/options")
        .add_header("Authorization", format!("Bearer {verified_token}"))
        .await;
    ensure!(current_options.status_code() == StatusCode::OK);
    let complete_challenge_id = current_options.json::<Value>()["data"]["challenge_id"]
        .as_str()
        .context("recently verified Passkey options must return a challenge id")?
        .to_owned();
    let different_token =
        human_token_with_totp(server, username, password, seed, &mut last_step).await?;
    expire_recent_verification(pool, user_id, &token_jti(&different_token)?).await?;
    deny_registration_without_consuming(
        server,
        pool,
        user_id,
        &different_token,
        &complete_challenge_id,
    )
    .await?;

    reject_invalid_registration(server, pool, user_id, &verified_token, &challenge_id).await?;
    ensure!(challenge_consumed_at(pool, user_id, &complete_challenge_id)
        .await?
        .is_none());
    Ok(verified_token)
}

async fn exercise_passkey_only_registration_check(
    server: &TestServer,
    pool: &PgPool,
    user_id: &str,
    username: &str,
    password: &str,
    verified_token: &str,
) -> anyhow::Result<()> {
    let reset = server
        .post("/v1/user/mfa/totp/reset")
        .add_header("Authorization", format!("Bearer {verified_token}"))
        .await;
    ensure!(reset.status_code() == StatusCode::FORBIDDEN);
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM mfa_totp_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    insert_synthetic_passkey(pool, user_id).await?;
    ensure!(db::has_enabled_passkey(pool, user_id).await?);
    let passkey_only_token = human_token(server, username, password).await?;
    let challenge_count = passkey_challenge_count(pool, user_id).await?;
    let passkey_only_options = server
        .post("/v1/user/passkeys/registration/options")
        .add_header("Authorization", format!("Bearer {passkey_only_token}"))
        .await;
    ensure!(passkey_only_options.status_code() == StatusCode::FORBIDDEN);
    ensure!(passkey_challenge_count(pool, user_id).await? == challenge_count);
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Passkey API acceptance step"]
async fn passkey_registration_requires_token_bound_recent_mfa_after_factor_enrollment(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("passkey-mfa-{suffix}");
    let password = "SyntheticPasskeyMfa#123";

    let result = async {
        db::run_migrations(&pool).await?;
        let database_url = database_url_for_name(&maintenance_url, &database_name)?;
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some(password),
        )
        .await?;
        let config = registration_config(&database_url);
        let app = startup::init_app_router_with_db(config, &database_url).await?;
        let server = TestServer::new(app);
        let verified_token =
            exercise_totp_registration_checks(&server, &pool, &user.id, &username, password)
                .await?;
        exercise_passkey_only_registration_check(
            &server,
            &pool,
            &user.id,
            &username,
            password,
            &verified_token,
        )
        .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;

    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
