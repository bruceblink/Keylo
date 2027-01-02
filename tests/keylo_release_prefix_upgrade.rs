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
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

const V302_LAST: i64 = 20261230190000;
const V303_LAST: i64 = 20270101030000;
const V304_LAST: i64 = 20270101110000;
const V31_RECOVERY_LAST: i64 = 20270101120000;
const CURRENT_LAST: i64 = 20270102124000;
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
        'user', (SELECT to_jsonb(u) - 'credential_version' - 'email_version'
            - 'recovery_email_verified_version' - 'recovery_email_verified_at'
            - 'recovery_email_verification_method' FROM users u WHERE u.id = $1),
        'principal', (SELECT to_jsonb(p) FROM principals p WHERE p.id = $2),
        'totp', (SELECT to_jsonb(t) FROM mfa_totp_credentials t WHERE t.user_id = $1),
        'recovery_codes', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]'::jsonb)
            FROM mfa_recovery_codes c WHERE c.user_id = $1),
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
        if last == V31_RECOVERY_LAST {
            seed_legacy_email_and_recovery_code(&pool).await?;
        }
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
        let classified: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM public.platform_account_markers WHERE user_id = $1)"
        ).bind(USER).fetch_one(&pool).await?;
        ensure!(classified, "installed administrator was not classified");
        let inferred: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM tenant_memberships)
                  + (SELECT count(*) FROM tenant_administrator_bindings)"
        ).fetch_one(&pool).await?;
        ensure!(inferred == 0, "upgrade inferred tenant membership or administration");
        ensure!((migrations, grants, roles, retired) == (174, 4, 1, true), "upgrade ledger or role grants mismatch");
        let email_state: (i64, Option<i64>, bool, Option<String>) = sqlx::query_as(
            "SELECT email_version, recovery_email_verified_version, recovery_email_verified_at IS NULL,
             recovery_email_verification_method FROM users WHERE id = $1"
        ).bind(USER).fetch_one(&pool).await?;
        ensure!(email_state == (0, None, true, None), "upgrade inferred email recovery eligibility");
        ensure!(db::issue_password_reset_token(&pool, "prefix-admin", 900).await?.is_none(),
            "legacy email flag granted recovery eligibility");
        check_login(&pool, &password, &seed, &key).await
    }.await;
    pool.close().await;
    let cleanup = database::drop_database(&maintenance, &name).await;
    cleanup?;
    result
}

/// 166 已有的离线码和管理员标记必须原样保留，标记不能成为恢复证据。
async fn seed_legacy_email_and_recovery_code(pool: &PgPool) -> Result<()> {
    let set = db::mfa::prepare_recovery_set().await?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    db::mfa::replace_recovery_set(&mut tx, USER, &set).await?;
    sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
        .bind(USER)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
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

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn installed_v31_recovery_upgrade_to_current() -> Result<()> {
    exercise(V31_RECOVERY_LAST, 166, true)
        .await
        .context("K31-01 upgrade")
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn email_collision_stops_upgrade_and_legacy_tokens_cannot_recover() -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        prefix::migrate_prefix(&pool, V31_RECOVERY_LAST, 166).await?;
        let key = Uuid::new_v4().simple().to_string();
        seed_installation(&pool, "Synthetic#12345", &models::generate_totp_seed(), &key, true).await?;
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("INSERT INTO users (id, username, email, user_class, active)
            VALUES ('collision-user', 'collision-user', 'PREFIX-ADMIN@example.test', 'internal_employee', TRUE)")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        ensure!(db::run_migrations(&pool).await.is_err(), "normalized collision must stop migration");
        let collision_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE lower(email) = 'prefix-admin@example.test'")
            .fetch_one(&pool).await?;
        ensure!(collision_count == 2, "failed migration modified identities");
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("DELETE FROM users WHERE id = 'collision-user'").execute(&mut *tx).await?;
        let verification = Uuid::new_v4().simple().to_string();
        let reset = Uuid::new_v4().simple().to_string();
        let digest = |value: &str| hex::encode(Sha256::digest(value.as_bytes()));
        sqlx::query("INSERT INTO email_verification_tokens (id, user_id, email_snapshot, token_hash, expires_at)
            VALUES ('legacy-email', $1, 'prefix-admin@example.test', $2, NOW() + INTERVAL '1 hour')")
            .bind(USER).bind(digest(&verification)).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO password_reset_tokens (id, user_id, email_snapshot, token_hash, expires_at)
            VALUES ('legacy-reset', $1, 'prefix-admin@example.test', $2, NOW() + INTERVAL '1 hour')")
            .bind(USER).bind(digest(&reset)).execute(&mut *tx).await?;
        tx.commit().await?;
        db::run_migrations(&pool).await?;
        ensure!(matches!(db::consume_email_verification_token(&pool, &verification).await?,
            db::ConsumeEmailVerificationTokenResult::Verified { .. }), "legacy email verification compatibility");
        ensure!(db::consume_password_reset_token(&pool, &reset, "NewSynthetic#12345").await?
            == db::ConsumePasswordResetTokenResult::Invalid, "legacy reset must be rejected");
        ensure!(db::issue_password_reset_token(&pool, "prefix-admin", 900).await?.is_none(),
            "legacy verification must not grant recovery eligibility");
        Ok(())
    }.await;
    pool.close().await;
    database::drop_database(&maintenance, &name).await?;
    result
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

/// U1：同址撤销不能只看版本号；地址改回后也不能复用原来的验证。
#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn email_proof_revocation_and_address_round_trip() -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("INSERT INTO users (id, username, email, email_verified, user_class, active)
                     VALUES ('proof-user','proof-user','first@example.test',TRUE,'external_customer',TRUE)")
            .execute(&mut *tx).await?;
        sqlx::query("UPDATE users SET recovery_email_verified_version=email_version,
            recovery_email_verified_at=now(), recovery_email_verification_method='email_link'
            WHERE id='proof-user'").execute(&mut *tx).await?;
        let initial: Option<i64> = sqlx::query_scalar("SELECT recovery_email_verified_version
            FROM users WHERE id='proof-user'").fetch_one(&mut *tx).await?;
        ensure!(initial == Some(0), "missing initial email proof");
        for (email, verified, expected) in [
            ("first@example.test", false, (0_i64,false,None::<i64>)),
            ("first@example.test", true, (0,true,None)),
            ("second@example.test", true, (1,false,None)),
            ("first@example.test", true, (2,false,None)),
        ] {
            let state: (i64,bool,Option<i64>) = sqlx::query_as(
                "UPDATE users SET email=$1, email_verified=$2 WHERE id='proof-user'
                 RETURNING email_version,email_verified,recovery_email_verified_version")
                .bind(email).bind(verified).fetch_one(&mut *tx).await?;
            ensure!(state == expected, "email proof state mismatch: {state:?}");
        }
        tx.rollback().await?;
        Ok(())
    }.await;
    pool.close().await;
    database::drop_database(&maintenance, &name).await?;
    result
}

/// U1：识别个人账号类型不表示旧的管理接口可以创建或改类。
#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn managed_account_writers_reject_individual() -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let username = "individual-probe";
        let email = "individual@example.test";
        let class = models::USER_CLASS_INDIVIDUAL;
        let errors = [
            db::create_user_with_email_verified_as_class(&pool, username, email, None, true, class)
                .await
                .err(),
            db::provision_user_with_roles_as_class(&pool, username, email, None, class, &[], &[])
                .await
                .err(),
            db::set_user_class(&pool, username, class, None).await.err(),
        ];
        for error in errors {
            ensure!(
                error.context("unexpected managed write")?.to_string() == "invalid_user_class",
                "expected rejection before storage"
            );
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE username=$1)")
                .bind(username)
                .fetch_one(&pool)
                .await?;
        ensure!(!exists, "partial account created");
        Ok(())
    }
    .await;
    pool.close().await;
    database::drop_database(&maintenance, &name).await?;
    result
}

/// U1：真实导入经过邮箱版本触发器，试运行和失败批次不应消耗版本。
#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test server in TEST_DATABASE_URL"]
async fn csv_email_version_round_trip() -> Result<()> {
    let (maintenance, name, _, pool) = database::fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query(
            "INSERT INTO users(id,username,email,email_verified,user_class,active)
            VALUES ('csv-probe','csv-probe','first@example.test',true,'external_customer',true)",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let row = |name: &str| models::TabularUserRow {
            id: "csv-probe".into(),
            username: "csv-probe".into(),
            email: format!("{name}@example.test"),
            active: true,
        };
        let mut missing = row("missing");
        missing.id = "csv-absent".into();
        let error = db::import_users_csv(&pool, &[row("other"), missing], false, "csv-probe")
            .await
            .err();
        ensure!(
            error.context("missing user accepted")?.to_string()
                == "tabular_user_not_found:csv-absent"
        );
        for (email, dry, expected, version, verified) in [
            ("other", true, "first", 0, true),
            ("first", false, "first", 0, true),
            ("other", false, "other", 1, false),
            ("first", false, "first", 2, false),
        ] {
            let summary = db::import_users_csv(&pool, &[row(email)], dry, "csv-probe").await?;
            ensure!(summary.updated == 1 && summary.dry_run == dry);
            let mut tx = pool.begin().await?;
            db::set_global_scope(&mut tx).await?;
            let state: (String, i64, bool) = sqlx::query_as(
                "SELECT email,email_version,email_verified FROM users WHERE id='csv-probe'",
            )
            .fetch_one(&mut *tx)
            .await?;
            ensure!(
                state == (row(expected).email, version, verified),
                "unexpected email version or verification state"
            );
            tx.rollback().await?;
        }
        Ok(())
    }
    .await;
    pool.close().await;
    database::drop_database(&maintenance, &name).await?;
    result
}
