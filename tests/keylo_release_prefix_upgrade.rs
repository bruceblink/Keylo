//! 用真实 SQLx 历史迁移前缀验证已安装管理员升级。

#[allow(dead_code)]
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/rollback_rehearsal.rs"]
mod database;
#[allow(dead_code)]
#[path = "support/keylo_console_http.rs"]
mod http;
#[path = "support/keylo_release_prefix.rs"]
mod prefix;

use anyhow::{ensure, Context, Result};
use keylo::{db, keylo_console, models, state::AppState};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

const V302_LAST: i64 = 20261230190000;
const V303_LAST: i64 = 20270101030000;
const V304_LAST: i64 = 20270101110000;
const CURRENT_LAST: i64 = 20270101120000;
const USER: &str = "upgrade-prefix-admin";
const PRINCIPAL: &str = "upgrade-prefix-principal";

/// 按旧版安装顺序写入合成账号、旧平台绑定、验证因素和安装审计。
async fn seed_installation(
    pool: &PgPool,
    password: &str,
    seed: &str,
    key: &str,
    grants_exist: bool,
) -> Result<()> {
    let password_hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)
        .map_err(|_| anyhow::anyhow!("password hash failed"))?;
    let encrypted = models::encrypt_totp_seed(seed, key.as_bytes())
        .map_err(|_| anyhow::anyhow!("TOTP encryption failed"))?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, user_class, password_hash, active)
        VALUES ($1, 'prefix-admin', 'prefix-admin@example.test', 'internal_employee', $2, TRUE)",
    )
    .bind(USER)
    .bind(password_hash)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
        VALUES ($1, 'user', 'user:upgrade-prefix-admin', $2, 'Prefix administrator', TRUE)",
    )
    .bind(PRINCIPAL)
    .bind(USER)
    .execute(&mut *tx)
    .await?;
    let legacy_roles: bool =
        sqlx::query_scalar("SELECT to_regclass('public.user_roles') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    if legacy_roles {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, 'keylo-console-platform-admin')",
        )
        .bind(USER)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, 'keylo-console-platform-admin')")
            .bind(PRINCIPAL).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at) VALUES ($1, $2, NOW())")
        .bind(USER).bind(encrypted).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail)
        VALUES ('upgrade-prefix-install-audit', 'console.installation', $1, '{\"request_id\":\"prefix-test\"}')")
        .bind(PRINCIPAL).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('console.installation.completed', 'true'::jsonb)")
        .execute(&mut *tx).await?;
    if grants_exist {
        sqlx::query(
            "INSERT INTO console_installation_platform_grants (user_id, permission_id)
            SELECT $1, id FROM permissions WHERE name IN ('platform.identity_sources.write',
                'platform.private_ca.trust_domains.write', 'platform.private_ca.profiles.write',
                'platform.workload_identities.write')",
        )
        .bind(USER)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO system_settings (key, value) VALUES ('console.installation.platform_grants_migrated', 'true'::jsonb)")
            .execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// 比较身份、凭据及审计原记录。测试失败时不输出记录内容。
async fn snapshot(pool: &PgPool) -> Result<Value> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let snapshot = sqlx::query_scalar("SELECT jsonb_build_object(
        'user', (SELECT to_jsonb(u) - 'credential_version' FROM users u WHERE u.id = $1),
        'principal', (SELECT to_jsonb(p) FROM principals p WHERE p.id = $2),
        'totp', (SELECT to_jsonb(t) FROM mfa_totp_credentials t WHERE t.user_id = $1),
        'audit', (SELECT to_jsonb(a) FROM audit_logs a WHERE a.id = 'upgrade-prefix-install-audit'),
        'installed', (SELECT value FROM system_settings WHERE key = 'console.installation.completed'))")
        .bind(USER).bind(PRINCIPAL).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(snapshot)
}

async fn check_login(pool: &PgPool, password: &str, seed: &str, key: &str) -> Result<()> {
    let mut config = config::configuration(&Uuid::new_v4().to_string(), http::ORIGIN)?;
    config.mfa_secret_key = Some(key.into());
    config.mfa_require_for_admins = true;
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    let router = keylo_console::routes().with_state(state);
    let browser = http::Browser::from_bootstrap(&http::bootstrap(&router).await?)?;
    let login = browser
        .post(
            &router,
            "/api/v1/session",
            json!({"username":"prefix-admin", "password":password}),
        )
        .await?;
    ensure!(
        login.status == 202,
        "upgraded administrator did not require TOTP"
    );
    let id = login.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let bytes = Secret::Encoded(seed.into())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 0, 30, bytes, None, "test".into())
        .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let verified = browser
        .post(
            &router,
            "/api/v1/session/verification",
            json!({
                "verification_id": id, "code": totp.generate(chrono::Utc::now().timestamp() as u64)
            }),
        )
        .await?;
    ensure!(
        verified.status == 200 && verified.body["is_platform_admin"] == true,
        "upgraded platform login failed"
    );
    let permissions = verified.body["platform_permissions"]
        .as_array()
        .context("missing platform permissions")?;
    for name in [
        "platform.accounts.read",
        "platform.identity_sources.write",
        "platform.private_ca.trust_domains.write",
        "platform.private_ca.profiles.write",
        "platform.workload_identities.write",
    ] {
        ensure!(
            permissions.iter().any(|p| p == name),
            "upgraded administrator lacks a permission"
        );
    }
    Ok(())
}

async fn exercise(last: i64, count: usize, grants_exist: bool) -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        prefix::migrate_prefix(&pool, last, count).await?;
        let password = format!("Aa1!{}", Uuid::new_v4());
        let seed = models::generate_totp_seed();
        let key = Uuid::new_v4().simple().to_string();
        seed_installation(&pool, &password, &seed, &key, grants_exist).await?;
        let before = snapshot(&pool).await?;
        ensure!(before["user"].is_object() && before["totp"].is_object() && before["audit"].is_object(), "seed incomplete");
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool).await?;
        ensure!(snapshot(&pool).await? == before, "upgrade changed installed records");
        let (migrations, grants, roles, retired): (i64, i64, i64, bool) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM _sqlx_migrations WHERE success AND version <= $3),
                (SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1),
                (SELECT count(*) FROM principal_roles WHERE principal_id = $2 AND role_id = 'keylo-console-platform-admin'),
                to_regclass('public.user_roles') IS NULL AND to_regclass('public.sessions') IS NULL
                AND to_regclass('public.refresh_tokens') IS NULL")
            .bind(USER).bind(PRINCIPAL).bind(CURRENT_LAST).fetch_one(&pool).await?;
        ensure!((migrations, grants, roles, retired) == (166, 4, 1, true), "upgrade ledger or role grants mismatch");
        check_login(&pool, &password, &seed, &key).await
    }.await;
    pool.close().await;
    let cleanup = database::drop_database(&maintenance, &name).await;
    cleanup?;
    result
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn installed_v302_and_v303_upgrade_to_current() -> Result<()> {
    exercise(V302_LAST, 153, false)
        .await
        .context("v3.0.2 upgrade")?;
    exercise(V303_LAST, 157, true)
        .await
        .context("v3.0.3 upgrade")
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn installed_v304_upgrade_to_current() -> Result<()> {
    exercise(V304_LAST, 165, true)
        .await
        .context("v3.0.4 upgrade")
}

/// 历史补授必须尊重撤权审计及安装者身份的唯一性。
async fn check_historical_grant_backfill(scenario: &str, expected: i64) -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        prefix::migrate_prefix(&pool, V302_LAST, 153).await?;
        let seed = models::generate_totp_seed();
        let key = Uuid::new_v4().simple().to_string();
        seed_installation(&pool, &format!("Aa1!{}", Uuid::new_v4()), &seed, &key, false).await?;
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        match scenario {
            "permission" => {
                sqlx::query("INSERT INTO audit_logs (id, event_type, detail)
                    SELECT 'prefix-revocation', 'rbac.role.permission_revoked',
                    'role_id=keylo-console-platform-admin, permission_id=' || id FROM permissions
                    WHERE name = 'platform.identity_sources.write'")
                    .execute(&mut *tx).await?;
            }
            "role" => {
                sqlx::query("INSERT INTO audit_logs (id, event_type, detail)
                    VALUES ('prefix-revocation', 'rbac.user.role_revoked',
                            'target_user_id=upgrade-prefix-admin, role_id=keylo-console-platform-admin')")
                    .execute(&mut *tx).await?;
            }
            "duplicate" => {
                sqlx::query("INSERT INTO audit_logs (id, event_type) VALUES ('prefix-duplicate', 'console.installation')")
                    .execute(&mut *tx).await?;
            }
            _ => anyhow::bail!("unknown grant backfill scenario"),
        }
        tx.commit().await?;
        db::run_migrations(&pool).await?;
        let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1")
            .bind(USER).fetch_one(&pool).await?;
        ensure!(grants == expected, "historical installation grant backfill mismatch");
        db::run_migrations(&pool).await?;
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1")
            .bind(USER).fetch_one(&pool).await?;
        ensure!(after == grants, "repeated migration restored revoked grants");
        Ok::<_, anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = database::drop_database(&maintenance, &name).await;
    cleanup?;
    result
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn historical_installation_grants_respect_revocations() -> Result<()> {
    for (scenario, expected) in [("permission", 3), ("role", 0), ("duplicate", 0)] {
        check_historical_grant_backfill(scenario, expected)
            .await
            .context(scenario)?;
    }
    Ok(())
}

/// 在同一连接设置预期角色，运行生产预检 SQL 并清理连接状态。
async fn preflight(pool: &PgPool, expected_role: &str) -> Result<Value> {
    let mut connection = pool.acquire().await?;
    sqlx::query("SELECT set_config('keylo.preflight_expected_role', $1, false)")
        .bind(expected_role)
        .execute(&mut *connection)
        .await?;
    let result = sqlx::raw_sql(include_str!("../scripts/keylo_304_preflight.sql"))
        .fetch_all(&mut *connection)
        .await;
    // 失败会使显式事务进入中止状态。先回滚，再归还连接。
    if result.is_err() {
        sqlx::query("ROLLBACK").execute(&mut *connection).await?;
    }
    sqlx::query("RESET keylo.preflight_expected_role")
        .execute(&mut *connection)
        .await?;
    let rows = result?;
    ensure!(
        rows.len() == 1,
        "preflight did not return one aggregate row"
    );
    Ok(rows[0].try_get("aggregate_counts")?)
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn deployment_preflight_accepts_legacy_and_rejects_conflicts() -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        prefix::migrate_prefix(&pool, V303_LAST, 157).await?;
        let key = Uuid::new_v4().simple().to_string();
        seed_installation(&pool, &format!("Aa1!{}", Uuid::new_v4()), &models::generate_totp_seed(), &key, true).await?;
        let role: String = sqlx::query_scalar("SELECT current_user::text").fetch_one(&pool).await?;
        let counts = preflight(&pool, &role).await?;
        ensure!(counts["applied_migrations"] == 157 && counts["platform_admins_with_totp"] == 1,
            "preflight did not see the installed administrator");
        ensure!(preflight(&pool, "wrong-test-role").await.is_err(), "incorrect role passed preflight");

        // 仅在隔离测试库模拟损坏账本，随后恢复以继续检查。
        let changed = sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = $1")
            .bind(V303_LAST).execute(&pool).await?.rows_affected();
        ensure!(changed == 1, "could not simulate invalid migration ledger");
        ensure!(preflight(&pool, &role).await.is_err(), "failed migration ledger passed preflight");
        sqlx::query("UPDATE _sqlx_migrations SET success = true WHERE version = $1")
            .bind(V303_LAST).execute(&pool).await?;

        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("INSERT INTO users (id, username, email, user_class)
            VALUES ('preflight-orphan', 'preflight-orphan', 'preflight-orphan@example.test', 'internal_employee')")
            .execute(&mut *tx).await?;
        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ('preflight-orphan', 'keylo-console-platform-admin')")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        ensure!(preflight(&pool, &role).await.is_err(), "missing principal mapping passed preflight");

        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("INSERT INTO principals (id, principal_type, subject, ref_id, display_name)
            VALUES ('preflight-orphan-principal', 'user', 'user:preflight-orphan', 'preflight-orphan', 'Test')")
            .execute(&mut *tx).await?;
        sqlx::query("INSERT INTO principal_roles (principal_id, role_id)
            VALUES ('preflight-orphan-principal', 'keylo-console-platform-admin')")
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM user_roles WHERE user_id = 'preflight-orphan'")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        ensure!(preflight(&pool, &role).await.is_err(), "principal-only authority passed preflight");

        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("DELETE FROM principal_roles WHERE principal_id = 'preflight-orphan-principal'")
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1").bind(USER).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO organization_memberships (organization_id, principal_id, status, management_role)
            VALUES ('org-internal', $1, 'active', 'admin')")
            .bind(PRINCIPAL).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
            VALUES ('org-internal', $1, 'keylo-console-org-admin')")
            .bind(PRINCIPAL).execute(&mut *tx).await?;
        tx.commit().await?;
        ensure!(preflight(&pool, &role).await.is_err(), "organization-only administrator passed platform preflight");
        Ok::<_, anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = database::drop_database(&maintenance, &name).await;
    cleanup?;
    result
}
