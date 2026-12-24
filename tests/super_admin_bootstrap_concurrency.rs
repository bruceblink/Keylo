#![cfg(unix)]

//! Concurrent first startup must create one bootstrap role and user.

use anyhow::{ensure, Context, Result};
use keylo::db;
use sqlx::PgPool;
use std::{
    io::Read,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, Instant};

#[path = "support/keylo_test_process.rs"]
pub mod process;
#[path = "support/test_database.rs"]
mod test_database;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(config: &process::RuntimeConfig, port: u16) -> Result<ChildGuard> {
    Ok(ChildGuard(
        Command::new(&config.binary)
            .current_dir(&config.runtime_dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &config.runtime_dir)
            .env("ENVIRONMENT", "test")
            .env("KEYLO_MODE", "standalone-admin")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", port.to_string())
            .env("DATABASE_URL", &config.database_url)
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "true")
            .env("SUPER_ADMIN_USERNAME", &config.username)
            .env(
                "SUPER_ADMIN_EMAIL",
                format!("{}@example.test", config.username),
            )
            .env("SUPER_ADMIN_PASSWORD", process::ADMIN_PASSWORD)
            .env("ADMIN_CLIENT_ID", "bootstrap-race-test")
            .env("ADMIN_CLIENT_SECRET", "BootstrapRaceTest#123456")
            .env("OAUTH_STATE_BACKEND", "postgres")
            .env("SECURITY_STATE_BACKEND", "postgres")
            .env("MFA_REQUIRE_FOR_ADMINS", "false")
            .env("JWT_ISSUER", "bootstrap-race.test")
            .env("JWT_KEY_ID", &config.run_id)
            .env(
                "JWT_PRIVATE_KEY_PATH",
                config.runtime_dir.join("jwt-private.pem"),
            )
            .env(
                "JWT_PUBLIC_KEY_PATH",
                config.runtime_dir.join("jwt-public.pem"),
            )
            .env("LOG_TO_FILE", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("start Keylo")?,
    ))
}

async fn wait_for_blocked_bootstraps(pool: &PgPool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
             AND wait_event_type = 'Lock'
             AND (query LIKE '%INSERT INTO roles%' OR query LIKE '%pg_advisory_xact_lock%')",
        )
        .fetch_one(pool)
        .await?;
        if waiting >= 2 {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "both bootstraps did not reach the lock"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_ready(child: &mut ChildGuard, port: u16) -> Result<()> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.0.try_wait()? {
            let mut stderr = String::new();
            if let Some(mut output) = child.0.stderr.take() {
                output.read_to_string(&mut stderr)?;
            }
            let reason = ["roles_name_key", "users_username_key", "users_email_key"]
                .into_iter()
                .find(|reason| stderr.contains(reason))
                .unwrap_or("unclassified");
            anyhow::bail!("Keylo exited before readiness: {status}, reason={reason}");
        }
        if client
            .get(format!("http://127.0.0.1:{port}/readyz"))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "Keylo readiness timed out");
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a disposable PostgreSQL 17 database and the Keylo binary"]
async fn simultaneous_first_startup_preserves_bootstrap_identity() -> Result<()> {
    const PREFIX: &str = "keylo_bootstrap";
    let (maintenance, name, url, pool) = test_database::fresh_database(PREFIX).await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let config = process::runtime_config_for_local_database(url, PREFIX);
        let first_port = process::reserve_loopback_port();
        let mut second_port = process::reserve_loopback_port();
        while second_port == first_port {
            second_port = process::reserve_loopback_port();
        }
        // SELECT can proceed while INSERT waits. This makes both startup
        // attempts reach the contested bootstrap boundary before release.
        let mut lock = pool.begin().await?;
        sqlx::query("LOCK TABLE roles IN SHARE MODE").execute(&mut *lock).await?;
        let mut first = start(&config, first_port)?;
        let mut second = start(&config, second_port)?;
        wait_for_blocked_bootstraps(&pool).await?;
        lock.commit().await?;
        wait_ready(&mut first, first_port).await?;
        wait_ready(&mut second, second_port).await?;
        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT
                (SELECT count(*) FROM roles WHERE name = 'super_admin'),
                (SELECT count(*) FROM users WHERE username = $1 AND user_class = 'internal_employee'),
                (SELECT count(*) FROM user_roles ur JOIN users u ON u.id = ur.user_id
                 JOIN roles r ON r.id = ur.role_id WHERE u.username = $1 AND r.name = 'super_admin')",
        ).bind(&config.username).fetch_one(&pool).await?;
        ensure!(counts == (1, 1, 1), "bootstrap identity or role binding duplicated");
        Ok::<_, anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance, PREFIX, &name).await;
    result?;
    cleanup
}
