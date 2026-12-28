//! Prepare business identities after the real browser installs a fresh local test database.
//! Run the ignored test once. If preparation fails, discard the test database and install again.

use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{
    db,
    models::{encrypt_totp_seed, verify_totp_code},
    utils::validate_password_complexity,
};
use sqlx::{PgPool, Postgres, Transaction};
use url::Url;
use uuid::Uuid;

#[path = "support/real_keylo_console_dictionary_filter_fixture.rs"]
mod dictionary_filter_fixture;
#[path = "support/real_keylo_console_dictionary_health_fixture.rs"]
mod dictionary_health_fixture;
#[path = "support/real_keylo_console_owned_role_fixture.rs"]
mod owned_role_fixture;
#[path = "support/keylo_console_fixture_platform_audit.rs"]
mod platform_audit;

const PLATFORM_ADMIN: &str = "keylo-console-platform-admin";
const ORG_ADMIN: &str = "keylo-console-org-admin";
const ORG_MEMBER: &str = "keylo-console-org-member";
const ORG_AUDIT_READ: &str = "organization.audit.read";
const FIXTURE_LOCK: i64 = 714_221_509_822;

fn required_value(name: &str, value: Option<String>) -> Result<String> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("{name} is required"))
}

fn required(name: &str) -> Result<String> {
    required_value(name, std::env::var(name).ok())
}

/// The optional reader scenario changes only the isolated test database.
fn audit_reader_enabled(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(anyhow!("KEYLO_E2E_AUDIT_READER must be unset or 1")),
    }
}

fn audit_reader_opt_in() -> Result<bool> {
    let value = match std::env::var("KEYLO_E2E_AUDIT_READER") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(anyhow!("invalid KEYLO_E2E_AUDIT_READER"));
        }
    };
    audit_reader_enabled(value.as_deref())
}

fn platform_audit_opt_in() -> Result<bool> {
    platform_audit::enabled()
}

fn login_reader_opt_in() -> Result<bool> {
    match std::env::var_os("KEYLO_E2E_LOGIN_READER") {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        _ => Err(anyhow!("KEYLO_E2E_LOGIN_READER must be unset or 1")),
    }
}

fn dictionary_health_reader_opt_in() -> Result<bool> {
    let value = match std::env::var("KEYLO_E2E_DICTIONARY_HEALTH_READER") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(anyhow!("invalid KEYLO_E2E_DICTIONARY_HEALTH_READER"));
        }
    };
    dictionary_health_reader_enabled(value.as_deref())
}

fn dictionary_health_reader_enabled(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(anyhow!(
            "KEYLO_E2E_DICTIONARY_HEALTH_READER must be unset or 1"
        )),
    }
}

fn member_health_reader_opt_in() -> Result<bool> {
    match std::env::var_os("KEYLO_E2E_MEMBER_HEALTH_READER") {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        _ => Err(anyhow!("KEYLO_E2E_MEMBER_HEALTH_READER must be unset or 1")),
    }
}

fn valid_suffix(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_username(username: &str, prefix: &str) -> Result<()> {
    ensure!(
        username.strip_prefix(prefix).is_some_and(valid_suffix),
        "test username must match its synthetic naming convention"
    );
    Ok(())
}

/// Reject alternate hosts, ports and connection options before opening a connection.
fn isolated_database(url: &str) -> Result<String> {
    let parsed = Url::parse(url).map_err(|_| anyhow!("invalid test database URL"))?;
    let authority = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .and_then(|authority| authority.rsplit('@').next());
    ensure!(
        matches!(parsed.scheme(), "postgres" | "postgresql")
            && authority == Some("127.0.0.1:55432")
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.port() == Some(55432)
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "test database must use the exact local address and port without URL options"
    );
    let database = parsed.path().strip_prefix('/').unwrap_or_default();
    ensure!(
        database.strip_prefix("keylo04_").is_some_and(valid_suffix),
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

// Do not derive Debug: these values contain credentials.
struct Actor {
    username: String,
    password: String,
}

impl Actor {
    fn from_env(username_var: &str, password_var: &str, prefix: &str) -> Result<Self> {
        let username = required(username_var)?;
        validate_username(&username, prefix)?;
        let password = required(password_var)?;
        ensure!(
            password.len() <= 72 && validate_password_complexity(&password).is_ok(),
            "test password must satisfy the Keylo account policy"
        );
        Ok(Self { username, password })
    }

    /// Create a verified synthetic account through the normal database helper.
    async fn create(&self, pool: &PgPool, class: &str) -> Result<String> {
        let user = db::create_user_with_email_verified_as_class(
            pool,
            &self.username,
            &format!("{}@example.test", self.username),
            Some(&self.password),
            true,
            class,
        )
        .await
        .map_err(|_| anyhow!("cannot create synthetic user"))?;
        Ok(user.id)
    }
}

struct Actors {
    platform: Actor,
    member: Actor,
    mfa: Actor,
}

impl Actors {
    fn from_env() -> Result<Self> {
        Ok(Self {
            platform: Actor::from_env(
                "KEYLO_E2E_PLATFORM_USERNAME",
                "KEYLO_E2E_PLATFORM_PASSWORD",
                "platform-",
            )?,
            member: Actor::from_env(
                "KEYLO_E2E_MEMBER_USERNAME",
                "KEYLO_E2E_MEMBER_PASSWORD",
                "member-",
            )?,
            mfa: Actor::from_env("KEYLO_E2E_MFA_USERNAME", "KEYLO_E2E_MFA_PASSWORD", "mfa-")?,
        })
    }
}

struct Installed {
    principal: String,
    organization: String,
}

/// Accept only the untouched browser installation, including its audit record.
async fn installed_account(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
) -> Result<Installed> {
    let fresh: bool = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM users) = 1
           AND (SELECT count(*) FROM principals WHERE principal_type = 'user') = 1
           AND (SELECT count(*) FROM organizations) = 2
           AND EXISTS (SELECT 1 FROM organizations WHERE id = 'org-internal' AND kind = 'internal')
           AND (SELECT count(*) FROM tenants) = 2
           AND EXISTS (SELECT 1 FROM tenants WHERE id = 'tenant-default')
           AND (SELECT count(*) FROM organization_memberships) = 1
           AND (SELECT count(*) FROM organization_role_bindings) = 1
           AND NOT EXISTS (SELECT 1 FROM user_roles)
           AND NOT EXISTS (SELECT 1 FROM principal_roles)
           AND NOT EXISTS (SELECT 1 FROM mfa_totp_credentials)
           AND EXISTS (SELECT 1 FROM system_settings
                       WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot verify fresh test database"))?;
    ensure!(fresh, "fixture requires an untouched browser installation");

    let account: Option<(String, String)> = sqlx::query_as(
        "SELECT p.id, o.id FROM users u
         JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user'
         JOIN organization_memberships m ON m.principal_id = p.id AND m.status = 'active'
         JOIN organizations o ON o.id = m.organization_id
         JOIN tenants t ON t.id = o.tenant_id
         JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
         WHERE u.username = $1 AND u.active AND p.active AND u.password_hash IS NOT NULL
           AND u.user_class = 'external_customer' AND NOT u.password_change_required
           AND m.management_role = 'admin' AND b.role_id = 'keylo-console-org-admin'
           AND o.name = 'Keylo E2E Admin Organization' AND o.kind = 'customer'
           AND o.status = 'active' AND t.status = 'active' AND t.id <> 'tenant-default'
           AND EXISTS (SELECT 1 FROM audit_logs a WHERE a.tenant_id = t.id
                       AND a.actor = p.id AND a.event_type = 'console.installation')",
    )
    .bind(username)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot verify installed administrator"))?;
    let (principal, organization) =
        account.ok_or_else(|| anyhow!("installed synthetic administrator does not match"))?;

    let roles: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM roles WHERE system AND assignable_to = 'user'
         AND ((id = 'keylo-console-platform-admin' AND scope = 'platform')
           OR (id IN ('keylo-console-org-admin', 'keylo-console-org-member')
               AND scope = 'organization'))",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot verify fixture roles"))?;
    ensure!(roles == 3, "required console roles are unavailable");
    Ok(Installed {
        principal,
        organization,
    })
}

async fn principal(pool: &PgPool, user: &str) -> Result<String> {
    db::ensure_user_principal(pool, user)
        .await
        .map_err(|_| anyhow!("cannot resolve synthetic principal"))?
        .map(|principal| principal.id)
        .ok_or_else(|| anyhow!("synthetic principal is missing"))
}

async fn bind_organization_role(
    pool: &PgPool,
    organization: &str,
    principal: &str,
    role: &str,
    management_role: &str,
) -> Result<()> {
    db::upsert_organization_membership(
        pool,
        organization,
        principal,
        "active",
        None,
        Some(management_role),
    )
    .await
    .map_err(|_| anyhow!("cannot create synthetic membership"))?;
    db::assign_organization_role(pool, organization, principal, role, None)
        .await
        .map_err(|_| anyhow!("cannot assign synthetic organization role"))?;
    Ok(())
}

/// Create a separate tenant for the installed administrator's ordinary membership.
async fn member_organization(pool: &PgPool) -> Result<String> {
    let tenant = Uuid::new_v4().to_string();
    let organization = Uuid::new_v4().to_string();
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start synthetic organization setup"))?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("cannot set fixture scope"))?;
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Keylo E2E Member Tenant')")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow!("cannot create synthetic tenant"))?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, tenant_id)
         VALUES ($1, $1, 'Keylo E2E Member Organization', 'customer', $2)",
    )
    .bind(&organization)
    .bind(&tenant)
    .execute(&mut *tx)
    .await
    .map_err(|_| anyhow!("cannot create synthetic organization"))?;
    tx.commit()
        .await
        .map_err(|_| anyhow!("cannot save synthetic organization"))?;
    Ok(organization)
}

async fn create_actors(
    pool: &PgPool,
    installed: &Installed,
    actors: &Actors,
    encrypted_seed: &str,
    platform_audit: bool,
) -> Result<()> {
    let platform = actors.platform.create(pool, "internal_employee").await?;
    db::assign_role_to_user(pool, &platform, PLATFORM_ADMIN)
        .await
        .map_err(|_| anyhow!("cannot assign synthetic platform role"))?;
    if platform_audit {
        let platform_principal = principal(pool, &platform).await?;
        bind_organization_role(
            pool,
            &installed.organization,
            &platform_principal,
            ORG_ADMIN,
            "admin",
        )
        .await?;
    }

    let member = actors.member.create(pool, "external_customer").await?;
    let member = principal(pool, &member).await?;
    bind_organization_role(pool, &installed.organization, &member, ORG_MEMBER, "member").await?;

    let mfa = actors.mfa.create(pool, "external_customer").await?;
    let mfa_principal = principal(pool, &mfa).await?;
    bind_organization_role(
        pool,
        &installed.organization,
        &mfa_principal,
        ORG_ADMIN,
        "admin",
    )
    .await?;
    db::save_pending_totp_credential(pool, &mfa, encrypted_seed)
        .await
        .map_err(|_| anyhow!("cannot save synthetic TOTP enrollment"))?;
    ensure!(
        db::enable_totp_credential(pool, &mfa, 0)
            .await
            .map_err(|_| anyhow!("cannot enable synthetic TOTP"))?,
        "synthetic TOTP was not enabled"
    );

    let organization = member_organization(pool).await?;
    bind_organization_role(
        pool,
        &organization,
        &installed.principal,
        ORG_MEMBER,
        "member",
    )
    .await?;
    Ok(())
}

/// Grant one read permission to the fixture's ordinary member role. The role
/// remains manageable through the product API, allowing revoke and restore.
async fn enable_member_reader(pool: &PgPool, name: &str) -> Result<()> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start member reader setup"))?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("cannot set fixture scope"))?;
    let empty: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM role_permissions WHERE role_id = $1)")
            .bind(ORG_MEMBER)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| anyhow!("cannot check fixture member permissions"))?;
    ensure!(empty, "fixture member role must have no permissions");
    let permission: String = sqlx::query_scalar("SELECT id FROM permissions WHERE name = $1")
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow!("organization reader permission is unavailable"))?;
    tx.commit()
        .await
        .map_err(|_| anyhow!("cannot finish audit reader check"))?;
    db::assign_permission_to_role(pool, ORG_MEMBER, &permission)
        .await
        .map_err(|_| anyhow!("cannot grant fixture member reading"))
}

async fn prepare() -> Result<()> {
    let url = required("TEST_DATABASE_URL")?;
    let database = isolated_database(&url)?;
    let audit_reader = audit_reader_opt_in()?;
    let login_reader = login_reader_opt_in()?;
    let dictionary_health_reader = dictionary_health_reader_opt_in()?;
    let dictionary_filters = match std::env::var_os("KEYLO_E2E_DICTIONARY_FILTER_SEED") {
        None => false,
        Some(value) if value == "1" => true,
        _ => {
            return Err(anyhow!(
                "KEYLO_E2E_DICTIONARY_FILTER_SEED must be unset or 1"
            ))
        }
    };
    let member_health_reader = member_health_reader_opt_in()?;
    ensure!(
        usize::from(audit_reader)
            + usize::from(login_reader)
            + usize::from(dictionary_health_reader)
            + usize::from(member_health_reader)
            <= 1,
        "select only one member reader scenario"
    );
    let platform_audit = platform_audit_opt_in()?;
    let username = required("KEYLO_E2E_USERNAME")?;
    validate_username(&username, "keylo-e2e-")?;
    let actors = Actors::from_env()?;
    let seed = required("KEYLO_E2E_TOTP_SEED")?;
    verify_totp_code(&seed, "000000", 0).map_err(|_| anyhow!("invalid synthetic TOTP seed"))?;
    let encrypted = encrypt_totp_seed(&seed, &encryption_key()?)
        .map_err(|_| anyhow!("cannot encrypt synthetic TOTP seed"))?;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .map_err(|_| anyhow!("cannot connect to isolated test database"))?;
    let current: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .map_err(|_| anyhow!("cannot verify connected database"))?;
    ensure!(
        current == database,
        "connected database does not match test target"
    );

    // Hold the lock across helper transactions so a second preparation fails its preflight.
    let mut lock = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start fixture lock"))?;
    db::set_global_scope(&mut lock)
        .await
        .map_err(|_| anyhow!("cannot set fixture scope"))?;
    sqlx::query("SET LOCAL lock_timeout = '10s'")
        .execute(&mut *lock)
        .await
        .map_err(|_| anyhow!("cannot set fixture lock timeout"))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(FIXTURE_LOCK)
        .execute(&mut *lock)
        .await
        .map_err(|_| anyhow!("cannot acquire fixture lock"))?;
    let installed = installed_account(&mut lock, &username).await?;
    create_actors(&pool, &installed, &actors, &encrypted, platform_audit).await?;
    if dictionary_filters {
        dictionary_filter_fixture::seed(&pool, &installed.organization, &installed.principal)
            .await?;
    }
    if audit_reader {
        enable_member_reader(&pool, ORG_AUDIT_READ).await?;
    }
    if login_reader {
        enable_member_reader(&pool, "organization.login_statistics.read").await?;
    }
    if dictionary_health_reader {
        enable_member_reader(&pool, "organization.dictionary_job_statistics.read").await?;
        dictionary_health_fixture::seed(&pool, &installed.organization, &installed.principal)
            .await?;
    }
    if member_health_reader {
        enable_member_reader(&pool, "organization.members.read").await?;
        owned_role_fixture::seed(&pool, &installed.organization).await?;
    }
    lock.commit()
        .await
        .map_err(|_| anyhow!("cannot finish fixture preparation"))?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh isolated database installed by the real browser"]
async fn prepare_keylo_console_business_fixture() -> Result<()> {
    prepare()
        .await
        .context("If preparation changed the test database, discard it and install a new one")
}

#[tokio::test]
#[ignore = "requires the installed isolated test database and explicit revoke action"]
async fn revoke_platform_audit_fixture() -> Result<()> {
    platform_audit::run(platform_audit::Action::Revoke).await
}

#[tokio::test]
#[ignore = "requires the installed isolated test database and explicit restore action"]
async fn restore_platform_audit_fixture() -> Result<()> {
    platform_audit::run(platform_audit::Action::Restore).await
}

#[test]
fn rejects_database_targets_outside_the_local_test_namespace() {
    let suffix = "0123456789abcdef0123456789abcdef";
    let valid = format!("postgres://127.0.0.1:55432/keylo04_{suffix}");
    assert!(isolated_database(&valid).is_ok());
    assert!(isolated_database(&format!(
        "postgresql://test:synthetic@127.0.0.1:55432/keylo04_{suffix}"
    ))
    .is_ok());
    for target in [
        format!("postgres://localhost:55432/keylo04_{suffix}"),
        format!("postgres://127.1:55432/keylo04_{suffix}"),
        format!("postgres://127.0.0.1/keylo04_{suffix}"),
        format!("postgres://127.0.0.1:5432/keylo04_{suffix}"),
        format!(
            "postgres://127.0.0.1:55432/keylo04_{}",
            suffix.to_uppercase()
        ),
        format!("postgres://127.0.0.1:55432/keylo02_{suffix}"),
        format!("postgres://127.0.0.1:55432/keylo04_{suffix}?host=example.test"),
        format!("postgres://127.0.0.1:55432/keylo04_{suffix}#fragment"),
        format!("https://127.0.0.1:55432/keylo04_{suffix}"),
    ] {
        assert!(isolated_database(&target).is_err());
    }
}

#[test]
fn requires_distinct_synthetic_actor_names() {
    let suffix = "0123456789abcdef0123456789abcdef";
    assert!(validate_username(&format!("keylo-e2e-{suffix}"), "keylo-e2e-").is_ok());
    assert!(validate_username(&format!("platform-{suffix}"), "platform-").is_ok());
    assert!(validate_username(&format!("member-{suffix}"), "member-").is_ok());
    assert!(validate_username(&format!("mfa-{suffix}"), "mfa-").is_ok());
    assert!(validate_username("admin", "keylo-e2e-").is_err());
    assert!(validate_username(&format!("member-{suffix}"), "platform-").is_err());
    assert!(validate_username(&format!("mfa-{}", suffix.to_uppercase()), "mfa-").is_err());
}

#[test]
fn rejects_missing_or_empty_environment_values() {
    assert!(required_value("TEST_DATABASE_URL", None).is_err());
    assert!(required_value("KEYLO_E2E_MFA_PASSWORD", Some(String::new())).is_err());
    assert!(required_value("KEYLO_E2E_TOTP_SEED", Some("synthetic".into())).is_ok());
}

#[test]
fn audit_reader_requires_explicit_opt_in() {
    assert!(!audit_reader_enabled(None).unwrap());
    assert!(audit_reader_enabled(Some("1")).unwrap());
    for value in ["", "0", "true", " 1"] {
        assert!(audit_reader_enabled(Some(value)).is_err());
    }
}

#[test]
fn dictionary_health_reader_requires_explicit_opt_in() {
    assert!(!dictionary_health_reader_enabled(None).unwrap());
    assert!(dictionary_health_reader_enabled(Some("1")).unwrap());
    assert!(dictionary_health_reader_enabled(Some("true")).is_err());
    assert!(dictionary_health_reader_enabled(Some("0")).is_err());
}
