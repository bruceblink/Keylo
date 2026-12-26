//! Prepare a second organization and TOTP for one isolated browser-test account.
//! Run only after the browser has completed the first installation.

use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{
    db,
    models::{encrypt_totp_seed, verify_totp_code},
};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

fn required(name: &str) -> Result<String> {
    required_value(name, std::env::var(name).ok())
}

fn required_value(name: &str, value: Option<String>) -> Result<String> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("{name} is required"))
}

fn valid_suffix(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_username(username: &str) -> Result<()> {
    ensure!(
        username
            .strip_prefix("keylo-e2e-")
            .is_some_and(valid_suffix),
        "test username must match the synthetic naming convention"
    );
    Ok(())
}

/// Check the URL before connecting and check the actual database after connecting.
fn isolated_database(url: &str) -> Result<String> {
    let parsed = Url::parse(url).map_err(|_| anyhow!("invalid test database URL"))?;
    ensure!(
        matches!(parsed.scheme(), "postgres" | "postgresql"),
        "test database must use PostgreSQL"
    );
    let database = parsed.path().strip_prefix("/").unwrap_or_default();
    ensure!(
        database.strip_prefix("keylo02_").is_some_and(valid_suffix),
        "test database name must match the isolated naming convention"
    );
    Ok(database.to_owned())
}

fn encryption_key() -> Result<Vec<u8>> {
    let value = required("MFA_SECRET_KEY")?;
    let value = value.trim();
    if let Ok(key) = STANDARD.decode(value) {
        if key.len() == 32 {
            return Ok(key);
        }
    }
    ensure!(
        value.len() == 32,
        "MFA_SECRET_KEY must contain a 32-byte key"
    );
    Ok(value.as_bytes().to_vec())
}

/// Require the exact installed synthetic user and its original administrator binding.
async fn installed_account(pool: &PgPool, username: &str) -> Result<(String, String)> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start fixture check"))?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("cannot set fixture scope"))?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow!("cannot count users"))?;
    ensure!(count == 1, "fixture requires exactly one installed user");
    let account: Option<(String, String)> = sqlx::query_as(
        "SELECT u.id, p.id FROM users u
         JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user'
         WHERE u.username = $1 AND u.active AND p.active
           AND u.user_class = 'external_customer' AND NOT u.password_change_required
           AND EXISTS (SELECT 1 FROM system_settings
                       WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)
           AND EXISTS (SELECT 1 FROM organization_role_bindings b
               JOIN organization_memberships m ON m.organization_id = b.organization_id
                 AND m.principal_id = b.principal_id AND m.status = 'active'
               JOIN organizations o ON o.id = b.organization_id
               JOIN audit_logs a ON a.tenant_id = o.tenant_id AND a.actor = p.id
                 AND a.event_type = 'console.installation'
               WHERE b.principal_id = p.id AND b.role_id = 'keylo-console-org-admin')
           AND NOT EXISTS (SELECT 1 FROM mfa_totp_credentials WHERE user_id = u.id)
           AND (SELECT COUNT(*) FROM organization_memberships WHERE principal_id = p.id) = 1",
    )
    .bind(username)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| anyhow!("cannot verify installed account"))?;
    tx.commit()
        .await
        .map_err(|_| anyhow!("cannot finish fixture check"))?;
    account.ok_or_else(|| anyhow!("installed synthetic administrator does not match"))
}

/// Create a distinct tenant and bind only the ordinary member role to this account.
async fn add_member_organization(pool: &PgPool, principal: &str) -> Result<()> {
    let tenant = Uuid::new_v4().to_string();
    let organization = Uuid::new_v4().to_string();
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start organization setup"))?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("cannot set fixture scope"))?;
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Keylo E2E Member Tenant')")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow!("cannot create test tenant"))?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, tenant_id)
                 VALUES ($1, $1, 'Keylo E2E Member Organization', 'customer', $2)",
    )
    .bind(&organization)
    .bind(&tenant)
    .execute(&mut *tx)
    .await
    .map_err(|_| anyhow!("cannot create test organization"))?;
    sqlx::query(
        "INSERT INTO organization_memberships
                 (organization_id, principal_id, status, management_role)
                 VALUES ($1, $2, 'active', 'member')",
    )
    .bind(&organization)
    .bind(principal)
    .execute(&mut *tx)
    .await
    .map_err(|_| anyhow!("cannot create test membership"))?;
    sqlx::query(
        "INSERT INTO organization_role_bindings
                 (organization_id, principal_id, role_id, assigned_by)
                 VALUES ($1, $2, 'keylo-console-org-member', $2)",
    )
    .bind(&organization)
    .bind(principal)
    .execute(&mut *tx)
    .await
    .map_err(|_| anyhow!("cannot assign test member role"))?;
    tx.commit()
        .await
        .map_err(|_| anyhow!("cannot save test organization"))
}

async fn prepare() -> Result<()> {
    let url = required("TEST_DATABASE_URL")?;
    let database = isolated_database(&url)?;
    let username = required("KEYLO_E2E_USERNAME")?;
    validate_username(&username)?;
    let seed = required("KEYLO_E2E_TOTP_SEED")?;
    verify_totp_code(&seed, "000000", 0).map_err(|_| anyhow!("invalid test TOTP seed"))?;
    let encrypted = encrypt_totp_seed(&seed, &encryption_key()?)
        .map_err(|_| anyhow!("cannot encrypt test TOTP seed"))?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect(&url)
        .await
        .map_err(|_| anyhow!("cannot connect to isolated test database"))?;
    let current: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .map_err(|_| anyhow!("cannot verify database name"))?;
    ensure!(
        current == database,
        "connected database does not match the isolated URL"
    );
    // Serialize fixture runs so a second invocation cannot add another organization.
    let mut lock = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot lock fixture"))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(714221509821_i64)
        .execute(&mut *lock)
        .await
        .map_err(|_| anyhow!("cannot lock fixture"))?;
    let (user, principal) = installed_account(&pool, &username).await?;
    add_member_organization(&pool, &principal).await?;
    db::save_pending_totp_credential(&pool, &user, &encrypted)
        .await
        .map_err(|_| anyhow!("cannot save test TOTP enrollment"))?;
    // The first browser login must be able to use the current time step.
    ensure!(
        db::enable_totp_credential(&pool, &user, 0)
            .await
            .map_err(|_| anyhow!("cannot enable test TOTP"))?,
        "test TOTP enrollment was not enabled"
    );
    lock.commit()
        .await
        .map_err(|_| anyhow!("cannot finish fixture"))?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated database installed by the real browser test"]
async fn prepare_keylo_console_browser_fixture() -> Result<()> {
    prepare().await
}

#[test]
fn rejects_non_isolated_database_and_account_names() {
    let suffix = "0123456789abcdef0123456789abcdef";
    assert!(isolated_database(&format!("postgres://localhost/keylo02_{suffix}")).is_ok());
    assert!(isolated_database("postgres://localhost/keylo").is_err());
    assert!(isolated_database(&format!(
        "postgres://localhost/keylo02_{}",
        suffix.to_uppercase()
    ))
    .is_err());
    assert!(isolated_database(&format!("https://localhost/keylo02_{suffix}")).is_err());
    assert!(validate_username(&format!("keylo-e2e-{suffix}")).is_ok());
    assert!(validate_username("admin").is_err());
    assert!(validate_username(&format!("keylo-e2e-{}", suffix.to_uppercase())).is_err());
}

#[test]
fn rejects_missing_or_empty_inputs() {
    assert!(required_value("TEST_DATABASE_URL", None).is_err());
    assert!(required_value("KEYLO_E2E_USERNAME", Some(String::new())).is_err());
    assert!(required_value("MFA_SECRET_KEY", Some("synthetic".into())).is_ok());
}
