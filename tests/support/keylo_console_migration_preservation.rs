//! An installed platform must survive repeated execution of the migration command.

use anyhow::{ensure, Result};
use keylo::{config::Config, db};
use serde_json::Value;
use sqlx::PgPool;
use std::{process::Command, process::Stdio};
use uuid::Uuid;

/// Compare complete stored rows without printing credential or MFA material.
async fn snapshot(pool: &PgPool, user: &str) -> Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object(
           'clients', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM clients c
                       WHERE c.id IN ('web', 'migration-test-admin')),
           'user', (SELECT to_jsonb(u) FROM users u WHERE u.id = $1),
           'totp', (SELECT to_jsonb(t) FROM mfa_totp_credentials t WHERE t.user_id = $1),
           'roles', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.role_id) FROM principal_roles r
                     JOIN principals p ON p.id = r.principal_id AND p.principal_type = 'user' WHERE p.ref_id = $1),
           'grants', (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.permission_id)
                      FROM console_installation_platform_grants g WHERE g.user_id = $1)
         )",
    )
    .bind(user)
    .fetch_one(pool)
    .await?)
}

pub(crate) async fn check(pool: &PgPool, config: &Config, user: &str) -> Result<()> {
    let secret = Uuid::new_v4().to_string();
    db::upsert_client(pool, "web", &secret, "Existing web", Some("Preserve")).await?;
    db::upsert_client(
        pool,
        "migration-test-admin",
        &secret,
        "Existing admin",
        None,
    )
    .await?;
    sqlx::query(
        "UPDATE clients SET active = false, is_admin_client = (id = 'migration-test-admin')
                 WHERE id IN ('web', 'migration-test-admin')",
    )
    .execute(pool)
    .await?;
    let before = snapshot(pool, user).await?;
    ensure!(
        before["user"].is_object()
            && before["totp"].is_object()
            && before["roles"].is_array()
            && before["clients"]
                .as_array()
                .is_some_and(|clients| clients.len() == 2),
        "installed test records are missing"
    );

    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await?;
    let configured = std::env::var("TEST_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("test database URL is required"))?;
    let mut url =
        url::Url::parse(&configured).map_err(|_| anyhow::anyhow!("invalid test database URL"))?;
    url.set_path(&format!("/{database}"));
    let directory = std::env::temp_dir().join(format!("keylo-migrate-test-{}", Uuid::new_v4()));
    std::fs::create_dir(&directory)?;
    let result = async {
        for _ in 0..2 {
            let mut command = Command::new(env!("CARGO_BIN_EXE_keylo"));
            command
                .arg("migrate")
                .current_dir(&directory)
                .env_clear()
                .env("ENVIRONMENT", "test")
                .env("KEYLO_MODE", "standalone-admin")
                .env("DATABASE_URL", url.as_str())
                .env("RUN_DATABASE_MIGRATIONS", "true")
                .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "false")
                .env("ADMIN_CLIENT_ID", "migration-test-admin")
                .env("ADMIN_CLIENT_SECRET", Uuid::new_v4().to_string())
                .env("JWT_PRIVATE_KEY_PEM", &config.jwt_private_key_pem)
                .env("JWT_PUBLIC_KEY_PEM", &config.jwt_public_key_pem)
                .env(
                    "MFA_SECRET_KEY",
                    config.mfa_secret_key.as_deref().unwrap_or_default(),
                )
                .env("MFA_REQUIRE_FOR_ADMINS", "true")
                .env("LOG_TO_FILE", "false")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(password) = std::env::var_os("PGPASSWORD") {
                command.env("PGPASSWORD", password);
            }
            let status = command.status()?;
            ensure!(status.success(), "installed database migration failed");
            ensure!(
                snapshot(pool, user).await? == before,
                "migration changed installed records"
            );
        }
        Ok(())
    }
    .await;
    let cleanup = std::fs::remove_dir(&directory);
    result?;
    cleanup?;
    Ok(())
}
