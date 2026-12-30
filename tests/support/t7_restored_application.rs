//! Exercise the restored database through a real Keylo process and a non-bypass role.

use super::{isolated_database_url, test_password, Manifest};
use anyhow::{ensure, Context, Result};
use keylo::db;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, Instant};
use url::Url;
use uuid::Uuid;

pub(super) struct Application {
    child: Child,
    pub(super) base: String,
    pub(super) client: Client,
}

impl Drop for Application {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Application {
    async fn start(database: &str) -> Result<Self> {
        Self::start_with_setup(database, false).await
    }

    pub(super) async fn start_with_setup(database: &str, setup: bool) -> Result<Self> {
        let directory = PathBuf::from(
            std::env::var_os("T7_BACKUP_RUNTIME_DIR").context("runtime directory required")?,
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let base = format!("http://127.0.0.1:{port}");
        let mut command = Command::new(env!("CARGO_BIN_EXE_keylo"));
        command
            .current_dir(&directory)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("ENVIRONMENT", "test")
            .env("KEYLO_MODE", "saas-platform")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", port.to_string())
            .env("OIDC_PUBLIC_ISSUER", &base)
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("DATABASE_URL", database)
            .env("RUN_DATABASE_MIGRATIONS", "false")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", setup.to_string())
            .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env(
                "MFA_SECRET_KEY",
                std::env::var("T7_BACKUP_MFA_KEY")
                    .unwrap_or_else(|_| "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            )
            .env("MFA_REQUIRE_FOR_ADMINS", setup.to_string())
            .env("CORS_ALLOWED_ORIGINS", &base)
            .env("JWT_KEY_ID", "t7-restored-application")
            .env("JWT_PRIVATE_KEY_PATH", directory.join("jwt-private.pem"))
            .env("JWT_PUBLIC_KEY_PATH", directory.join("jwt-public.pem"))
            .env("LOG_TO_FILE", "false")
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if setup {
            command.env(
                "KEYLO_INSTALLATION_CREDENTIAL",
                std::env::var("T7_BACKUP_INSTALL_CREDENTIAL")
                    .context("installation credential required")?,
            );
        }
        let child = command.spawn().context("start restored Keylo")?;
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let mut app = Self {
            child,
            base,
            client,
        };
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            ensure!(
                app.child.try_wait()?.is_none(),
                "restored Keylo exited before readiness"
            );
            let probe = if setup { "/healthz" } else { "/readyz" };
            if let Ok(response) = app.client.get(format!("{}{probe}", app.base)).send().await {
                if response.status() == StatusCode::OK {
                    if setup {
                        return Ok(app);
                    }
                    let body: Value = response.json().await?;
                    ensure!(body["checks"]["database"] == "ok", "database not ready");
                    return Ok(app);
                }
            }
            sleep(Duration::from_millis(250)).await;
        }
        anyhow::bail!("restored Keylo did not become ready")
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        ensure!(
            response.status() == expected,
            "{path} returned {}, expected {expected}",
            response.status()
        );
        Ok(response.json().await?)
    }
}

/// Recreate a login role because pg_dump does not include cluster roles or ACLs.
pub(super) async fn runtime_database_for(pool: &PgPool, stage: &str) -> Result<String> {
    let source = isolated_database_url(stage)?;
    let mut url = Url::parse(&source)?;
    let role = format!("t7_restore_app_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    let statement = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await?;
    db::grant_runtime_database_permissions(pool, &role).await?;
    url.set_username(&role)
        .map_err(|_| anyhow::anyhow!("invalid role"))?;
    url.set_password(Some(&password))
        .map_err(|_| anyhow::anyhow!("invalid password"))?;
    Ok(url.into())
}

async fn runtime_database(pool: &PgPool) -> Result<String> {
    runtime_database_for(pool, "verify").await
}

async fn login(app: &Application, manifest: &Manifest, organization: &str) -> Result<String> {
    let password = test_password()?;
    let response = app.request(
        reqwest::Method::POST,
        "/v1/auth/token",
        None,
        Some(json!({"client_id": manifest.username, "client_secret": password, "organization_id": organization})),
        StatusCode::OK,
    ).await?;
    Ok(response["access_token"]
        .as_str()
        .context("access token missing")?
        .to_owned())
}

async fn assert_audit(pool: &PgPool, application_id: &str, actor: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'application.created' AND actor = $1 AND detail LIKE '%' || $2 || '%'",
    ).bind(actor).bind(application_id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    ensure!(
        count == 1,
        "restored application write did not produce exactly one audit record"
    );
    Ok(())
}

#[cfg(unix)]
pub async fn verify_pitr(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (in_recovery, marker_absent, source_event_present): (bool, bool, bool) = sqlx::query_as(
        "SELECT pg_is_in_recovery(), to_regclass('public.keylo_pitr_after_target') IS NULL,
                EXISTS (SELECT 1 FROM audit_logs WHERE event_type = 'restore.after_snapshot')",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(!in_recovery, "PITR target is still in recovery");
    ensure!(marker_absent, "post-target marker appeared in PITR target");
    ensure!(
        source_event_present,
        "pre-target source audit missing from PITR target"
    );

    let database = runtime_database(pool).await?;
    let app = Application::start(&database).await?;
    super::private_ca_cross_cluster::verify_pitr(&database, &app).await
}

pub async fn verify(pool: &PgPool, manifest: &Manifest) -> Result<()> {
    let after_user = format!("after-{}", manifest.username);
    ensure!(
        db::get_user_by_username(pool, &after_user).await?.is_none(),
        "post-snapshot source user appeared in target"
    );
    let database = runtime_database(pool).await?;
    let app = Application::start(&database).await?;
    #[cfg(unix)]
    if std::env::var_os("T7_BACKUP_REQUIRE_MFA").is_some() {
        let enrollment = manifest
            .initial_admin_mfa
            .as_ref()
            .context("restored initial administrator enrollment missing")?;
        super::mfa_restore::verify(pool, &app, enrollment).await?;
    }
    #[cfg(unix)]
    super::private_ca_cross_cluster::verify(&database, &app).await?;
    let token = login(&app, manifest, &manifest.organizations[0]).await?;
    let own = format!(
        "/v1/organizations/{}/applications",
        manifest.organizations[0]
    );
    let other = format!(
        "/v1/organizations/{}/applications",
        manifest.organizations[1]
    );
    app.request(
        reqwest::Method::GET,
        &own,
        Some(&token),
        None,
        StatusCode::OK,
    )
    .await?;
    app.request(
        reqwest::Method::GET,
        &other,
        Some(&token),
        None,
        StatusCode::FORBIDDEN,
    )
    .await?;
    app.request(reqwest::Method::POST, "/v1/auth/token", None,
        Some(json!({"client_id": manifest.username, "client_secret": test_password()?, "organization_id": manifest.organizations[1]})),
        StatusCode::FORBIDDEN).await?;
    let payload = json!({"slug": "restored-app", "name": "Restored application", "kind": "api"});
    app.request(
        reqwest::Method::POST,
        &other,
        Some(&token),
        Some(payload.clone()),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let created = app
        .request(
            reqwest::Method::POST,
            &own,
            Some(&token),
            Some(payload),
            StatusCode::OK,
        )
        .await?;
    let id = created["data"]["id"]
        .as_str()
        .context("created application ID missing")?;
    assert_audit(pool, id, &manifest.principals[0]).await?;
    drop(app);
    let restarted = Application::start(&database).await?;
    let token = login(&restarted, manifest, &manifest.organizations[0]).await?;
    let list = restarted
        .request(
            reqwest::Method::GET,
            &own,
            Some(&token),
            None,
            StatusCode::OK,
        )
        .await?;
    ensure!(
        list["data"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["id"] == id)),
        "new application was not retained after restart"
    );
    Ok(())
}
