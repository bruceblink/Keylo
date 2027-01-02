//! PostgreSQL acceptance for platform installation and TOTP login.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_http.rs"]
mod http;
#[path = "support/keylo_console_migration_preservation.rs"]
mod migration_preservation;

use anyhow::{ensure, Context, Result};
use axum::Router;
use http::{bootstrap, Browser, ORIGIN};
use keylo::{config::Config, keylo_console, models, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

fn totp(seed: &str) -> Result<TOTP> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "test".into(),
    )
    .map_err(|_| anyhow::anyhow!("could not create test TOTP"))
}

fn request(credential: &str, password: &str, seed: &str, code: &str) -> Value {
    json!({"installation_credential": credential, "mode": "platform",
        "deployment_mode": "standalone-admin", "site_name": "Test site",
        "public_url": "https://keylo.example.test", "administrator": {
            "username": "platform-admin", "password": password
        }, "totp": {"secret": seed, "code": code}, "recovery_codes": true})
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_installation_and_totp_login() -> Result<()> {
    let credential = models::generate_totp_seed();
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let seed = models::generate_totp_seed();
    let mut config = config::configuration(&credential, ORIGIN)?;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    config.mfa_secret_key = Some("01234567890123456789012345678901".into());
    config.mfa_require_for_admins = true;
    database::with_database(move |admin, runtime| async move {
        scenario(&admin, &runtime, config, &credential, &password, &seed).await
    })
    .await
}

async fn scenario(
    admin: &PgPool,
    runtime: &PgPool,
    config: Config,
    credential: &str,
    password: &str,
    seed: &str,
) -> Result<()> {
    let router = app(config.clone(), runtime)?;
    let initial = bootstrap(&router).await?;
    ensure!(
        initial.body["public_url"] == "https://keylo.example.test"
            && initial.body["mfa_setup_available"] == true
            && initial.body["mfa_setup_required"] == true,
        "incorrect bootstrap settings"
    );
    let browser = Browser::from_bootstrap(&initial)?;
    let totp = totp(seed)?;
    let now = chrono::Utc::now().timestamp() as u64;
    let body = request(credential, password, seed, &totp.generate(now));
    check_rollback(admin, &router, &browser, &body).await?;
    let tampered = browser
        .with_tampered_cookie()
        .post(&router, "/api/v1/installation", body.clone())
        .await?;
    ensure!(
        tampered.status.as_u16() == 403,
        "tampered browser cookie was accepted"
    );
    for (field, value) in [
        ("deployment_mode", json!("saas-platform")),
        ("public_url", json!("https://other.example.test")),
        ("totp", Value::Null),
    ] {
        let mut invalid = body.clone();
        invalid[field] = value;
        let reply = browser
            .post(&router, "/api/v1/installation", invalid)
            .await?;
        ensure!(
            reply.status.as_u16() == 400,
            "invalid platform request was accepted"
        );
    }
    let (a, b) = tokio::join!(
        browser.post(&router, "/api/v1/installation", body.clone()),
        browser.post(&router, "/api/v1/installation", body)
    );
    let (a, b) = (a?, b?);
    let (success, conflict) = if a.status.as_u16() == 201 {
        (a, b)
    } else {
        (b, a)
    };
    ensure!(
        success.status.as_u16() == 201 && conflict.status.as_u16() == 409,
        "concurrent platform installation did not produce one success"
    );
    ensure!(
        success.body["organization_id"].is_null(),
        "unexpected initial organization"
    );
    let user = success.body["administrator_id"]
        .as_str()
        .context("missing administrator")?;
    check_records(admin, user, seed).await?;
    let markers: Vec<String> = sqlx::query_scalar("SELECT user_id FROM platform_account_markers")
        .fetch_all(admin)
        .await?;
    ensure!(
        markers == [user],
        "fresh platform administrator missing isolation marker"
    );
    let rows = inventory(admin).await?;
    ensure!(rows.len() == 1 && rows[0]["user_id"] == user);
    ensure!(rows[0]["organization_id"].is_null());
    ensure!(rows[0]["independent_admin_candidates"].is_null());
    ensure!(rows[0]["platform_login_candidate"] == true);
    let ready = http::get(&router, "/api/v1/bootstrap").await?;
    ensure!(
        ready.body["installation"] == "ready" && ready.body["site_name"] == "Test site",
        "installation settings did not persist"
    );
    migration_preservation::check(admin, &config, user).await?;
    check_login(&router, &browser, &totp, now, password).await
}

async fn check_rollback(
    admin: &PgPool,
    router: &Router,
    browser: &Browser,
    body: &Value,
) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE FUNCTION keylo_test_platform_reject() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test failure'; END $$;
         CREATE TRIGGER keylo_test_platform_reject BEFORE INSERT ON system_settings FOR EACH ROW
         WHEN (NEW.key = 'console.installation.completed') EXECUTE FUNCTION keylo_test_platform_reject();",
    )).execute(admin).await?;
    let reply = browser
        .post(router, "/api/v1/installation", body.clone())
        .await?;
    ensure!(
        reply.status.as_u16() == 503,
        "injected failure did not reject installation"
    );
    let counts: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM principal_roles),
         (SELECT count(*) FROM mfa_totp_credentials),
         (SELECT count(*) FROM system_settings WHERE key LIKE 'console.installation.%'),
         (SELECT count(*) FROM audit_logs WHERE event_type = 'console.installation')",
    )
    .fetch_one(admin)
    .await?;
    ensure!(
        counts == (0, 0, 0, 0, 0),
        "failed platform installation left partial records"
    );
    let markers: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_account_markers")
        .fetch_one(admin)
        .await?;
    ensure!(markers == 0, "failed installation left an account marker");
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants")
            .fetch_one(admin)
            .await?;
    ensure!(grants == 0, "failed platform installation left permissions");
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "DROP TRIGGER keylo_test_platform_reject ON system_settings; DROP FUNCTION keylo_test_platform_reject();"
    )).execute(admin).await?;
    Ok(())
}

async fn check_records(admin: &PgPool, user: &str, seed: &str) -> Result<()> {
    let (class, role, organizations, encrypted): (String, String, i64, String) = sqlx::query_as(
        "SELECT u.user_class, r.name, (SELECT count(*) FROM organizations WHERE kind = 'customer'), t.encrypted_seed
         FROM users u JOIN principals p ON p.principal_type = 'user' AND p.ref_id = u.id
         JOIN principal_roles ur ON ur.principal_id = p.id JOIN roles r ON r.id = ur.role_id
         JOIN mfa_totp_credentials t ON t.user_id = u.id AND t.enabled_at IS NOT NULL WHERE u.id = $1")
        .bind(user).fetch_one(admin).await?;
    ensure!(
        class == "internal_employee"
            && role == "keylo_console_platform_admin"
            && organizations == 0,
        "incorrect platform identity or role"
    );
    ensure!(
        !encrypted.contains(seed),
        "TOTP seed was stored in plaintext"
    );
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM organization_memberships m
        JOIN principals p ON p.id = m.principal_id WHERE p.ref_id = $1 AND p.principal_type = 'user'")
        .bind(user).fetch_one(admin).await?;
    ensure!(
        memberships == 0,
        "platform account unexpectedly belongs to an organization"
    );
    let permission: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM principal_roles ur
        JOIN principals principal ON principal.id = ur.principal_id AND principal.principal_type = 'user'
        JOIN role_permissions rp ON rp.role_id = ur.role_id JOIN permissions p ON p.id = rp.permission_id
        WHERE principal.ref_id = $1 AND p.name = 'platform.accounts.read')")
        .bind(user).fetch_one(admin).await?;
    ensure!(permission, "platform role lacks its expected permission");
    Ok(())
}

async fn check_login(
    router: &Router,
    browser: &Browser,
    totp: &TOTP,
    now: u64,
    password: &str,
) -> Result<()> {
    let login = browser
        .post(
            router,
            "/api/v1/session",
            json!({"username":"platform-admin", "password":password}),
        )
        .await?;
    ensure!(login.status.as_u16() == 202, "login did not require TOTP");
    let id = login.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let reused = browser
        .post(
            router,
            "/api/v1/session/verification",
            json!({"verification_id":id,"code":totp.generate(now)}),
        )
        .await?;
    ensure!(
        reused.status.as_u16() != 200,
        "enrollment code was reusable"
    );
    let verified = browser
        .post(
            router,
            "/api/v1/session/verification",
            json!({"verification_id":id,"code":totp.generate((now / 30 + 1) * 30)}),
        )
        .await?;
    ensure!(
        verified.status.as_u16() == 200
            && verified.body["platform_permissions"]
                .as_array()
                .is_some_and(|permissions| permissions
                    .iter()
                    .any(|p| p == "platform.accounts.read")),
        "platform login did not return permissions"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn inventory_detects_platform_admin_as_only_saas_admin() -> Result<()> {
    let credential = models::generate_totp_seed();
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let seed = models::generate_totp_seed();
    let mut config = config::configuration(&credential, ORIGIN)?;
    config.mode = keylo::config::KeyloMode::SaasPlatform;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    config.mfa_secret_key = Some("01234567890123456789012345678901".into());
    config.mfa_require_for_admins = true;
    database::with_database(move |admin, runtime| async move {
        let router = app(config, &runtime)?;
        let browser = Browser::from_bootstrap(&bootstrap(&router).await?)?;
        let totp = totp(&seed)?;
        let now = chrono::Utc::now().timestamp() as u64;
        let mut body = request(&credential, &password, &seed, &totp.generate(now));
        body["deployment_mode"] = json!("saas-platform");
        body["organization_name"] = json!("Inventory customer");
        let reply = browser.post(&router, "/api/v1/installation", body).await?;
        ensure!(reply.status.as_u16() == 201, "SaaS installation failed");
        let org = reply.body["organization_id"]
            .as_str()
            .context("missing customer organization")?;
        let user = reply.body["administrator_id"]
            .as_str()
            .context("missing administrator")?;
        let denied = inventory(&runtime)
            .await
            .expect_err("runtime must not run inventory");
        ensure!(denied.to_string().contains("expected schema owner"));
        let rows = inventory(&admin).await?;
        ensure!(rows.len() == 1, "expected one customer overlap");
        let row = &rows[0];
        ensure!(row["user_id"] == user && row["organization_id"] == org);
        ensure!(row["platform_sources"] == json!(["keylo-console-platform-admin"]));
        ensure!(row["management_role"] == "admin" && row["console_admin"] == true);
        ensure!(
            row["independent_admin_candidates"] == 0 && row["platform_login_candidate"] == true
        );
        ensure!(inventory(&admin).await? == rows);
        check_login(&router, &browser, &totp, now, &password).await
    })
    .await
}

async fn inventory(pool: &PgPool) -> Result<Vec<Value>> {
    use sqlx::Row;
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('keylo.preflight_expected_role', current_user, true)")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
        "../scripts/keylo_31_install_inventory.sql"
    )))
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;
    rows.iter()
        .map(|row| Ok(row.try_get("inventory")?))
        .collect()
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn inventory_tracks_inherited_roles_and_separates_organizations() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        // Synthetic credential shape only. The candidate is not a verified successor.
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "INSERT INTO tenants (id, slug, name) VALUES ('test', 'test', 'Test');
             INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES
               ('a', 'a', 'A', 'customer', 'test'), ('b', 'b', 'B', 'customer', 'test');
             INSERT INTO users (id, username, email, user_class, password_hash) VALUES
               ('staff', 'staff', 'staff@example.test', 'internal_employee', NULL),
               ('customer', 'customer', 'customer@example.test', 'external_customer', '$2b$12$' || repeat('a', 53));
             INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at)
               VALUES ('customer', 'synthetic', NOW());
             INSERT INTO principals (id, principal_type, subject, ref_id, display_name) VALUES
               ('p1', 'user', 'user:staff', 'staff', 'Staff'),
               ('p2', 'user', 'user:customer', 'customer', 'Customer');
             INSERT INTO roles (id, name, assignable_to, system, scope)
               VALUES ('delegate', 'delegate', 'user', false, 'platform');
             INSERT INTO role_inheritances (parent_role_id, child_role_id)
               VALUES ('keylo-console-platform-admin', 'delegate');
             INSERT INTO principal_roles (principal_id, role_id) VALUES ('p1', 'delegate');
             INSERT INTO organization_memberships (organization_id, principal_id, status, management_role) VALUES
               ('org-internal', 'p1', 'active', 'owner'), ('a', 'p1', 'active', 'admin'),
               ('b', 'p1', 'active', 'admin'), ('a', 'p2', 'active', 'admin');
             INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
               VALUES ('a', 'p2', 'keylo-console-org-admin');",
        )).execute(&mut *tx).await?;
        tx.commit().await?;

        let rows = inventory(&admin).await?;
        // Simulate an upgrade with an inherited administrator and an unrelated employee.
        sqlx::query("INSERT INTO users (id, username, email, user_class)
            VALUES ('peer', 'peer', 'peer@example.test', 'internal_employee')")
            .execute(&admin).await?;
        let migration = include_str!("../migrations/20270102090000_classify_existing_platform_accounts.sql");
        let mut tx = admin.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration)).execute(&mut *tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration)).execute(&mut *tx).await?;
        tx.commit().await?;
        let markers: Vec<String> = sqlx::query_scalar("SELECT user_id FROM platform_account_markers")
            .fetch_all(&admin).await?;
        ensure!(markers == ["staff"], "classification did not match inherited platform roles");
        ensure!(inventory(&admin).await? == rows, "classification changed authorization");
        let mut tx = runtime.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_account_markers")
            .fetch_one(&mut *tx).await?;
        ensure!(visible == 0);
        ensure!(sqlx::query("DELETE FROM platform_account_markers").execute(&mut *tx).await?.rows_affected() == 0);
        let error = sqlx::query("INSERT INTO platform_account_markers (user_id) VALUES ('peer')")
            .execute(&mut *tx).await.expect_err("runtime cannot assign platform classification");
        ensure!(error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
        tx.rollback().await?;
        ensure!(rows.len() == 2, "internal org must not appear");
        ensure!(rows[0]["platform_sources"] == json!(["delegate"]));
        ensure!(rows[0]["effective_admin_roles"] == json!(["keylo_console_platform_admin"]));
        ensure!(rows[0]["platform_login_candidate"] == false);
        ensure!(rows[0]["management_role"] == "admin" && rows[0]["console_admin"] == false);
        ensure!(rows[0]["organization_id"] == "a" && rows[0]["independent_admin_candidates"] == 1);
        ensure!(rows[1]["organization_id"] == "b" && rows[1]["independent_admin_candidates"] == 0);
        ensure!(inventory(&admin).await?[0]["independent_admin_candidates"] == 1);
        sqlx::query("UPDATE users SET active = false WHERE id = 'customer'").execute(&admin).await?;
        ensure!(inventory(&admin).await?[0]["independent_admin_candidates"] == 0);
        sqlx::query("UPDATE users SET active = true WHERE id = 'customer'").execute(&admin).await?;
        ensure!(inventory(&admin).await?[0]["independent_admin_candidates"] == 1);
        // A former platform identity is not an independent successor.
        sqlx::query("INSERT INTO platform_account_markers (user_id) VALUES ('customer')")
            .execute(&admin).await?;
        ensure!(inventory(&admin).await?[0]["independent_admin_candidates"] == 0,
            "marked account counted as independent");
        sqlx::query("DELETE FROM platform_account_markers WHERE user_id = 'customer'")
            .execute(&admin).await?;
        ensure!(inventory(&admin).await?[0]["independent_admin_candidates"] == 0,
            "retained platform scope counted as an independent successor");
        sqlx::query("DELETE FROM principal_roles WHERE principal_id = 'p1' AND role_id = 'delegate'")
            .execute(&admin).await?;
        ensure!(inventory(&admin).await?.is_empty());
        let retained: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_account_markers WHERE user_id = 'staff')"
        ).fetch_one(&admin).await?;
        ensure!(retained, "revocation must not remove the isolation marker");
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn tenant_admin_binding_requires_exact_membership_and_is_closed_to_runtime() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "INSERT INTO tenants (id, slug, name) VALUES ('ta','ta','A'), ('tb','tb','B');
             INSERT INTO users (id, username, email, user_class)
             VALUES ('customer','customer','customer@example.test','external_customer');
             INSERT INTO principals (id, principal_type, subject, ref_id, display_name)
             VALUES ('cp','user','user:customer','customer','Customer');
             INSERT INTO tenant_memberships (tenant_id, principal_id) VALUES ('ta','cp');
             INSERT INTO tenant_administrator_bindings (tenant_id, principal_id, granted_by, grant_source)
             VALUES ('ta','cp','cp','fixture');"
        )).execute(&mut *tx).await?;
        tx.commit().await?;
        let repeated = sqlx::query("INSERT INTO tenant_administrator_bindings
            (tenant_id,principal_id,granted_by,grant_source) VALUES ('ta','cp','cp','fixture')")
            .execute(&admin).await.expect_err("only one current grant");
        ensure!(repeated.as_database_error().and_then(|e| e.code()).as_deref() == Some("23505"));
        sqlx::query("UPDATE tenant_administrator_bindings SET revoked_at=NOW(), revoked_by='cp'
            WHERE tenant_id='ta' AND principal_id='cp'").execute(&admin).await?;
        sqlx::query("INSERT INTO tenant_administrator_bindings
            (tenant_id,principal_id,granted_by,grant_source) VALUES ('ta','cp','cp','fixture')")
            .execute(&admin).await?;
        let retained: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_administrator_bindings
            WHERE tenant_id='ta' AND principal_id='cp'").fetch_one(&admin).await?;
        ensure!(retained == 2, "old grant must survive revocation");
        let wrong = sqlx::query("INSERT INTO tenant_administrator_bindings
            (tenant_id,principal_id,granted_by,grant_source) VALUES ('tb','cp','cp','fixture')")
            .execute(&admin).await.expect_err("cross-tenant membership cannot authorize a binding");
        ensure!(wrong.as_database_error().and_then(|e| e.code()).as_deref() == Some("23503"));
        let duplicate = sqlx::query("INSERT INTO tenant_memberships (tenant_id,principal_id)
            VALUES ('ta','cp')").execute(&admin).await.expect_err("duplicate member");
        ensure!(duplicate.as_database_error().and_then(|e| e.code()).as_deref() == Some("23505"));
        let mut tx = runtime.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let visible: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM tenant_memberships)
            + (SELECT count(*) FROM tenant_administrator_bindings)").fetch_one(&mut *tx).await?;
        ensure!(visible == 0);
        let denied = sqlx::query("INSERT INTO tenant_memberships (tenant_id,principal_id)
            VALUES ('tb','cp')").execute(&mut *tx).await.expect_err("runtime cannot self-enroll");
        ensure!(denied.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
        tx.rollback().await?;
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_markers_and_tenant_memberships_are_mutually_exclusive() -> Result<()> {
    database::with_database(|admin, _| async move {
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "INSERT INTO tenants (id,slug,name) VALUES ('ta','ta','A');
             INSERT INTO users (id,username,email,user_class)
             SELECT id,id,id || '@example.test','external_customer' FROM (VALUES ('one'),('two'),('three')) AS u(id);
             INSERT INTO principals (id,principal_type,subject,ref_id,display_name)
             SELECT 'p-' || id,'user','user:' || id,id,id FROM users WHERE id IN ('one','two','three');
             INSERT INTO tenant_memberships (tenant_id,principal_id) VALUES ('ta','p-one');
             INSERT INTO platform_account_markers (user_id) VALUES ('two');"
        )).execute(&mut *tx).await?;
        tx.commit().await?;
        for statement in [
            "INSERT INTO platform_account_markers (user_id) VALUES ('one')",
            "INSERT INTO tenant_memberships (tenant_id,principal_id) VALUES ('ta','p-two')",
        ] {
            let err = sqlx::query(sqlx::AssertSqlSafe(statement)).execute(&admin).await
                .expect_err("an account cannot belong to both scopes");
            ensure!(err.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"));
        }
        let (platform, customer) = tokio::join!(
            sqlx::query("INSERT INTO platform_account_markers (user_id) VALUES ('three')").execute(&admin),
            sqlx::query("INSERT INTO tenant_memberships (tenant_id,principal_id) VALUES ('ta','p-three')").execute(&admin),
        );
        let conflict = match (platform, customer) {
            (Ok(_), Err(err)) | (Err(err), Ok(_)) => err,
            _ => anyhow::bail!("exactly one concurrent classification must commit"),
        };
        ensure!(conflict.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"));
        let err = sqlx::query("UPDATE tenant_memberships SET member_user_id='two' WHERE principal_id='p-one'")
            .execute(&admin).await.expect_err("membership cannot reference a different user");
        ensure!(err.as_database_error().and_then(|e| e.code()).as_deref() == Some("23503"));
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn takeover_invitation_is_scoped_and_not_a_grant() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "INSERT INTO tenants (id,slug,name) VALUES ('ta','ta','A'),('tb','tb','B');
             INSERT INTO organizations (id,slug,name,kind,tenant_id)
             VALUES ('oa','oa','A','customer','ta');
             INSERT INTO users (id,username,email,user_class)
             VALUES ('issuer','issuer','issuer@example.test','internal_employee');
             INSERT INTO principals (id,principal_type,subject,ref_id,display_name)
             VALUES ('issuer-p','user','user:issuer','issuer','Issuer');",
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        const CREATE: &str = "INSERT INTO tenant_takeover_invitations
            (id,tenant_id,organization_id,recipient,credential_hash,issued_by,expires_at)
            VALUES ($1,$2,'oa','new@example.test',repeat($3,64),'issuer-p',
            statement_timestamp()+$4 * interval '1 hour')";
        for (id, tenant, digit, hours, expected) in [
            ("wrong", "tb", "1", 1, "23503"),
            ("expired", "ta", "2", -1, "23514"),
            ("valid", "ta", "3", 1, ""),
            ("reused", "ta", "3", 1, "23505"),
            ("second", "ta", "4", 1, "23505"),
        ] {
            let result = sqlx::query(CREATE)
                .bind(id)
                .bind(tenant)
                .bind(digit)
                .bind(hours as f64)
                .execute(&admin)
                .await;
            if expected.is_empty() {
                result?;
            } else {
                let err = result.expect_err("invalid invitation accepted");
                ensure!(
                    err.as_database_error().and_then(|e| e.code()).as_deref() == Some(expected)
                );
            }
        }
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_memberships WHERE tenant_id='ta'")
                .fetch_one(&admin)
                .await?;
        ensure!(count == 0);
        let mut tx = runtime.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_takeover_invitations")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(visible == 0);
        let denied = sqlx::query(CREATE)
            .bind("runtime")
            .bind("ta")
            .bind("4")
            .bind(1_f64)
            .execute(&mut *tx)
            .await
            .expect_err("runtime issued an invitation");
        ensure!(denied.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
        tx.rollback().await?;
        Ok(())
    })
    .await
}
