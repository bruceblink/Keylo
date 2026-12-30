//! Verify the initial administrator's MFA enrollment through a logical restore.

use super::{
    application::{runtime_database_for, Application},
    test_password, Enrollment,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{db, keylo_console::browser::SESSION_COOKIE, models};
use reqwest::{header, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};

const USERNAME: &str = "restore-initial-admin";

fn password() -> Result<String> {
    Ok(format!("Aa1!{}", test_password()?))
}

fn authenticator_seed() -> Result<String> {
    std::env::var("T7_BACKUP_TOTP_SEED").context("synthetic authenticator seed required")
}

fn encryption_key() -> Result<Vec<u8>> {
    let encoded = std::env::var("T7_BACKUP_MFA_KEY").context("MFA key required")?;
    let key = STANDARD
        .decode(encoded)
        .map_err(|_| anyhow::anyhow!("invalid MFA key"))?;
    ensure!(key.len() == 32, "invalid MFA key length");
    Ok(key)
}

fn totp(seed: &str) -> Result<TOTP> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid synthetic TOTP seed"))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        USERNAME.into(),
    )
    .map_err(|_| anyhow::anyhow!("invalid synthetic TOTP configuration"))
}

fn cookie(response: &reqwest::Response) -> Result<String> {
    response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .context("missing browser cookie")
        .map(str::to_owned)
}

async fn post(
    app: &Application,
    path: &str,
    cookie: &str,
    csrf: &str,
    body: Value,
) -> Result<reqwest::Response> {
    app.client
        .post(format!("{}{path}", app.base))
        .header(header::ORIGIN, &app.base)
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf)
        .json(&body)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("local Console request failed"))
}

async fn enrollment(pool: &PgPool) -> Result<(String, String)> {
    let user = db::get_user_by_username(pool, USERNAME)
        .await?
        .context("initial administrator missing")?;
    let credential = db::get_totp_credential(pool, &user.id)
        .await?
        .context("TOTP enrollment missing")?;
    ensure!(
        credential.enabled_at.is_some(),
        "TOTP enrollment not enabled"
    );
    Ok((user.id, credential.encrypted_seed))
}

/// Install through the source service before any other users are created.
pub(super) async fn seed(pool: &PgPool) -> Result<Enrollment> {
    encryption_key()?;
    let database = runtime_database_for(pool, "seed").await?;
    let app = Application::start_with_setup(&database, true).await?;
    println!("initial_admin_source={}", app.base);
    let bootstrap = app
        .client
        .get(format!("{}/api/v1/bootstrap", app.base))
        .header(header::ORIGIN, &app.base)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("bootstrap request failed"))?;
    ensure!(bootstrap.status() == StatusCode::OK, "bootstrap failed");
    let browser_cookie = cookie(&bootstrap)?;
    let body: Value = bootstrap
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid bootstrap response"))?;
    ensure!(
        body["installation"] == "setup_required" && body["mfa_setup_required"] == true,
        "MFA setup not required"
    );
    let csrf = body["csrf_token"]
        .as_str()
        .context("bootstrap CSRF missing")?;
    let seed = authenticator_seed()?;
    let now = chrono::Utc::now().timestamp() as u64;
    let credential = std::env::var("T7_BACKUP_INSTALL_CREDENTIAL")
        .context("installation credential required")?;
    let response = post(&app, "/api/v1/installation", &browser_cookie, csrf, json!({
        "installation_credential": credential, "mode": "platform", "deployment_mode": "saas-platform",
        "site_name": "Restore test", "public_url": app.base, "organization_name": "Restore initial organization",
        "administrator": {"username": USERNAME, "password": password()?},
        "totp": {"secret": seed, "code": totp(&seed)?.generate(now)}
    })).await?;
    ensure!(
        response.status() == StatusCode::CREATED,
        "source installation failed: {}",
        response.status()
    );
    let (user_id, ciphertext) = enrollment(pool).await?;
    ensure!(
        models::decrypt_totp_seed(&ciphertext, &encryption_key()?).is_ok_and(|value| value == seed),
        "source TOTP encryption failed"
    );
    Ok(Enrollment {
        user_id,
        username: USERNAME.into(),
        encrypted_seed_sha256: hex::encode(Sha256::digest(ciphertext.as_bytes())),
    })
}

async fn session_count(pool: &PgPool, user_id: &str, expected: i64) -> Result<()> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_browser_sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    ensure!(
        count == expected,
        "unexpected restored administrator session count"
    );
    Ok(())
}

/// Check the restored ciphertext and exercise the real login using the recovered key.
pub(super) async fn verify(pool: &PgPool, app: &Application, record: &Enrollment) -> Result<()> {
    println!("initial_admin_target={}", app.base);
    let (user_id, ciphertext) = enrollment(pool).await?;
    ensure!(
        record.username == USERNAME && record.user_id == user_id,
        "restored administrator identity changed"
    );
    ensure!(
        record.encrypted_seed_sha256 == hex::encode(Sha256::digest(ciphertext.as_bytes())),
        "restored TOTP ciphertext changed"
    );
    let seed = authenticator_seed()?;
    ensure!(
        models::decrypt_totp_seed(&ciphertext, &encryption_key()?).is_ok_and(|value| value == seed),
        "restored TOTP decryption failed"
    );
    session_count(pool, &user_id, 0).await?;
    let bootstrap = app
        .client
        .get(format!("{}/api/v1/bootstrap", app.base))
        .header(header::ORIGIN, &app.base)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("bootstrap request failed"))?;
    ensure!(
        bootstrap.status() == StatusCode::OK,
        "restored bootstrap failed"
    );
    let browser_cookie = cookie(&bootstrap)?;
    let body: Value = bootstrap
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid bootstrap response"))?;
    let csrf = body["csrf_token"]
        .as_str()
        .context("bootstrap CSRF missing")?;
    let login = post(
        app,
        "/api/v1/session",
        &browser_cookie,
        csrf,
        json!({"username": USERNAME, "password": password()?}),
    )
    .await?;
    ensure!(
        login.status() == StatusCode::ACCEPTED,
        "restored password did not require MFA"
    );
    ensure!(
        !login
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|value| value
                .to_str()
                .is_ok_and(|value| value.starts_with(&format!("{SESSION_COOKIE}=")))),
        "password issued a session cookie"
    );
    let body: Value = login
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid login response"))?;
    let verification = body["verification_id"]
        .as_str()
        .context("verification ID missing")?;
    let pending = app
        .client
        .get(format!("{}/api/v1/session", app.base))
        .header(header::COOKIE, &browser_cookie)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("pending session request failed"))?;
    ensure!(
        pending.status() == StatusCode::UNAUTHORIZED,
        "pending login accessed session"
    );
    session_count(pool, &user_id, 0).await?;
    let credential = db::get_totp_credential(pool, &user_id)
        .await?
        .context("TOTP enrollment missing")?;
    let now = chrono::Utc::now().timestamp() as u64;
    let step = (now / 30).max(credential.last_verified_step.unwrap_or(0) as u64 + 1);
    let response = post(
        app,
        "/api/v1/session/verification",
        &browser_cookie,
        csrf,
        json!({"verification_id": verification, "code": totp(&seed)?.generate(step * 30)}),
    )
    .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "restored MFA verification failed: {}",
        response.status()
    );
    let authenticated = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| {
            value.starts_with(&format!("{SESSION_COOKIE}=")) && value.contains("; HttpOnly")
        })
        .and_then(|value| value.split(';').next())
        .context("MFA did not issue an HttpOnly session cookie")?
        .to_owned();
    let body: Value = response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid MFA response"))?;
    ensure!(
        body["platform_permissions"]
            .as_array()
            .is_some_and(|permissions| permissions.iter().any(|p| p == "platform.accounts.read")),
        "restored administrator permissions missing"
    );
    let session = app
        .client
        .get(format!("{}/api/v1/session", app.base))
        .header(header::COOKIE, authenticated)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("restored session request failed"))?;
    ensure!(
        session.status() == StatusCode::OK,
        "restored session rejected"
    );
    let body: Value = session
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid session response"))?;
    ensure!(
        body["user"]["id"] == user_id,
        "restored session identity changed"
    );
    session_count(pool, &user_id, 1).await?;
    println!("restored_initial_admin_mfa ciphertext_preserved=1 password=202 pending=401 sessions_before=0 verification=200 session=200 sessions_after=1");
    Ok(())
}
