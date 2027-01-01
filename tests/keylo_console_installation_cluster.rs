#![cfg(unix)]

//! Real two-process installation and MFA acceptance against isolated PostgreSQL.

#[path = "support/keylo_cluster_process.rs"]
mod process;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Context, Result};
use futures_util::FutureExt;
use keylo::{db, keylo_console::browser::SESSION_COOKIE, models};
use reqwest::{header, Client, StatusCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    panic::AssertUnwindSafe,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, timeout, Instant};
use totp_rs::{Algorithm, Secret, TOTP};
use url::Url;
use uuid::Uuid;

const PREFIX: &str = "keylo_cluster_install";
const ORIGIN: &str = "https://console.example.test";

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Browser {
    client: Client,
    base: String,
    cookie: String,
    csrf: String,
}

fn session_cookie(headers: &header::HeaderMap) -> Option<&str> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| {
            value
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .is_some_and(|(name, _)| name == SESSION_COOKIE)
        })
}

impl Browser {
    /// Send the same browser state to the other Keylo instance.
    fn at(&self, other: &Self) -> Self {
        Self {
            client: self.client.clone(),
            base: other.base.clone(),
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
        }
    }

    async fn open(client: &Client, port: u16) -> Result<Self> {
        let base = format!("http://127.0.0.1:{port}");
        let response = client
            .get(format!("{base}/api/v1/bootstrap"))
            .header(header::ORIGIN, ORIGIN)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("bootstrap request failed"))?;
        ensure!(
            response.status() == StatusCode::OK,
            "bootstrap status failed"
        );
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .context("bootstrap did not set a browser cookie")?
            .to_owned();
        let body: Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid bootstrap response"))?;
        ensure!(
            body["installation"] == "setup_required" && body["mfa_setup_required"] == true,
            "unexpected initial bootstrap state"
        );
        let csrf = body["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("bootstrap did not return CSRF token")?
            .to_owned();
        Ok(Self {
            client: client.clone(),
            base,
            cookie,
            csrf,
        })
    }

    async fn post(&self, path: &str, body: Value) -> Result<(StatusCode, Value)> {
        let response = self.post_response(path, body).await?;
        let status = response.status();
        let body = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid browser response"))?;
        Ok((status, body))
    }

    async fn post_response(&self, path: &str, body: Value) -> Result<reqwest::Response> {
        self.client
            .post(format!("{}{path}", self.base))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("browser request failed"))
    }

    async fn session(&self) -> Result<reqwest::Response> {
        self.client
            .get(format!("{}/api/v1/session", self.base))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("browser session request failed"))
    }

    async fn authenticated(&self, response: reqwest::Response) -> Result<Self> {
        ensure!(
            response.status() == StatusCode::OK,
            "MFA verification failed"
        );
        let cookie = session_cookie(response.headers())
            .filter(|value| value.contains("; HttpOnly"))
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
                .is_some_and(|permissions| permissions
                    .iter()
                    .any(|p| p == "platform.accounts.read")),
            "MFA did not return platform permissions"
        );
        let csrf = body["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("missing session CSRF")?
            .to_owned();
        Ok(Self {
            client: self.client.clone(),
            base: self.base.clone(),
            cookie,
            csrf,
        })
    }

    async fn ready(&self) -> Result<()> {
        let response = self
            .client
            .get(format!("{}/api/v1/bootstrap", self.base))
            .header(header::ORIGIN, ORIGIN)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("bootstrap request failed"))?;
        ensure!(
            response.status() == StatusCode::OK,
            "bootstrap status failed"
        );
        let body: Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid bootstrap response"))?;
        ensure!(
            body["installation"] == "ready",
            "installation not ready on both instances"
        );
        Ok(())
    }
}

struct Candidate {
    username: String,
    password: String,
    seed: String,
    step: u64,
    totp: TOTP,
}

impl Candidate {
    fn new(name: &str) -> Result<Self> {
        let seed = models::generate_totp_seed();
        let secret = Secret::Encoded(seed.clone())
            .to_bytes()
            .map_err(|_| anyhow::anyhow!("invalid synthetic TOTP seed"))?;
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            30,
            secret,
            Some("Keylo".into()),
            name.into(),
        )
        .map_err(|_| anyhow::anyhow!("could not create synthetic TOTP"))?;
        Ok(Self {
            username: name.into(),
            password: format!("Aa1!{}", Uuid::new_v4().simple()),
            seed,
            step: chrono::Utc::now().timestamp() as u64 / 30,
            totp,
        })
    }

    fn request(&self, credential: &str) -> Value {
        json!({"installation_credential": credential, "mode": "platform",
            "deployment_mode": "standalone-admin", "site_name": "Cluster test",
            "public_url": ORIGIN, "administrator": {"username": self.username, "password": self.password},
            "totp": {"secret": self.seed, "code": self.totp.generate(self.step * 30)}, "recovery_codes": true})
    }
}

fn start_server(
    config: &process::RuntimeConfig,
    port: u16,
    database: &str,
    database_user: &str,
    database_password: &str,
    credential: &str,
    mfa: &str,
) -> Result<Server> {
    let child = Command::new(&config.binary)
        .current_dir(&config.runtime_dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &config.runtime_dir)
        .env("ENVIRONMENT", "test")
        .env("KEYLO_MODE", "standalone-admin")
        .env("SERVER_ADDR", "127.0.0.1")
        .env("SERVER_PORT", port.to_string())
        .env("DATABASE_URL", database)
        .env("PGUSER", database_user)
        .env("PGPASSWORD", database_password)
        .env("RUN_DATABASE_MIGRATIONS", "false")
        .env("ALLOW_IN_MEMORY_FALLBACK", "false")
        .env("ENABLE_SETUP_WIZARD", "true")
        .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "false")
        .env("OIDC_PUBLIC_ISSUER", ORIGIN)
        .env("CORS_ALLOWED_ORIGINS", ORIGIN)
        .env("KEYLO_INSTALLATION_CREDENTIAL", credential)
        .env("MFA_REQUIRE_FOR_ADMINS", "true")
        .env("MFA_SECRET_KEY", mfa)
        .env("JWT_KEY_ID", format!("cluster-{}", config.run_id))
        .env("JWT_PRIVATE_KEY_PEM", &config.private_pem)
        .env("JWT_PUBLIC_KEY_PEM", &config.public_pem)
        .env("LOG_TO_FILE", "false")
        .env("MAIL_PROVIDER", "disabled")
        .env("RUST_LOG", "error")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start isolated Keylo process")?;
    Ok(Server(child))
}

async fn wait_for_server(server: &mut Server, client: &Client, port: u16) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        ensure!(
            server.0.try_wait()?.is_none(),
            "Keylo exited before startup"
        );
        if client
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
        {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "Keylo startup timed out");
        sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_installers(pool: &PgPool) -> Result<()> {
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
             AND wait_event_type = 'Lock' AND wait_event = 'advisory'
             AND query LIKE '%pg_advisory_xact_lock%'",
        )
        .fetch_one(pool)
        .await?;
        if waiting >= 2 {
            return Ok(());
        }
        sleep(Duration::from_millis(25)).await;
    }
}

async fn check_records(pool: &PgPool, winner: &Candidate) -> Result<()> {
    let counts: (i64, i64, i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users),
         (SELECT count(*) FROM principal_roles ur JOIN roles r ON r.id = ur.role_id
          WHERE r.name = 'keylo_console_platform_admin'),
         (SELECT count(*) FROM mfa_totp_credentials WHERE enabled_at IS NOT NULL),
         (SELECT count(*) FROM audit_logs WHERE event_type = 'console.installation'),
         EXISTS (SELECT 1 FROM system_settings WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)",
    ).fetch_one(pool).await?;
    ensure!(
        counts == (1, 1, 1, 1, true),
        "installation records were not unique and complete"
    );
    let username: String = sqlx::query_scalar("SELECT username FROM users")
        .fetch_one(pool)
        .await?;
    ensure!(
        username == winner.username,
        "installed identity differs from successful request"
    );
    Ok(())
}

async fn check_session_count(pool: &PgPool, expected: i64) -> Result<()> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM console_browser_sessions")
        .fetch_one(pool)
        .await?;
    ensure!(
        count == expected,
        "unexpected number of authenticated sessions"
    );
    Ok(())
}

async fn check_mfa_login(
    pool: &PgPool,
    a: &Browser,
    b: &Browser,
    winner: &Candidate,
) -> Result<()> {
    let login = a
        .post_response(
            "/api/v1/session",
            json!({"username": winner.username, "password": winner.password}),
        )
        .await?;
    ensure!(
        login.status() == StatusCode::ACCEPTED,
        "password login did not require MFA"
    );
    ensure!(
        session_cookie(login.headers()).is_none(),
        "password login issued a cookie"
    );
    let body: Value = login
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid login response"))?;
    let verification = body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let pending_on_b = a.at(b);
    for browser in [a, &pending_on_b] {
        ensure!(
            browser.session().await?.status() == StatusCode::UNAUTHORIZED,
            "pending login accessed a session"
        );
    }
    check_session_count(pool, 0).await?;
    let (reused, _) = pending_on_b.post("/api/v1/session/verification",
        json!({"verification_id": verification, "code": winner.totp.generate(winner.step * 30)})).await?;
    ensure!(
        reused == StatusCode::UNAUTHORIZED,
        "enrollment code was not rejected"
    );
    let response = pending_on_b.post_response("/api/v1/session/verification",
        json!({"verification_id": verification, "code": winner.totp.generate((winner.step + 1) * 30)})).await?;
    let authenticated = pending_on_b.authenticated(response).await?;
    let authenticated_on_a = authenticated.at(a);
    for browser in [&authenticated, &authenticated_on_a] {
        let response = browser.session().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "authenticated session was not accepted"
        );
        let session: Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid session response"))?;
        ensure!(
            session["user"]["name"] == winner.username,
            "session returned a different user"
        );
    }
    check_session_count(pool, 1).await?;
    println!("initial_admin_mfa password=202 pending_sessions=401,401 reused=401 authenticated_sessions=200,200 persisted_sessions=1");
    Ok(())
}

async fn scenario(
    pool: &PgPool,
    database: &str,
    database_user: &str,
    database_password: &str,
) -> Result<()> {
    let config = process::RuntimeConfig::new()?;
    let credential = models::generate_totp_seed();
    let mfa = Uuid::new_v4().simple().to_string();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()?;
    let first_port = process::reserve_loopback_port();
    let mut second_port = process::reserve_loopback_port();
    while second_port == first_port {
        second_port = process::reserve_loopback_port();
    }
    println!("initial_admin_keylo_ports={first_port},{second_port}");
    let mut first = start_server(
        &config,
        first_port,
        database,
        database_user,
        database_password,
        &credential,
        &mfa,
    )?;
    let mut second = start_server(
        &config,
        second_port,
        database,
        database_user,
        database_password,
        &credential,
        &mfa,
    )?;
    wait_for_server(&mut first, &client, first_port).await?;
    wait_for_server(&mut second, &client, second_port).await?;
    let a = Browser::open(&client, first_port).await?;
    let b = Browser::open(&client, second_port).await?;
    let candidates = [
        Candidate::new("cluster-admin-a")?,
        Candidate::new("cluster-admin-b")?,
    ];
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(db::SETUP_INITIALIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;
    let (first_reply, second_reply, gate) = tokio::join!(
        a.post("/api/v1/installation", candidates[0].request(&credential)),
        b.post("/api/v1/installation", candidates[1].request(&credential)),
        async {
            let observed = timeout(Duration::from_secs(3), wait_for_installers(pool)).await;
            lock.commit().await?;
            observed.context("both installations did not reach the shared lock in time")?
        }
    );
    gate?;
    let (first_status, _) = first_reply?;
    let (second_status, _) = second_reply?;
    let winner = match (first_status, second_status) {
        (StatusCode::CREATED, StatusCode::CONFLICT) => &candidates[0],
        (StatusCode::CONFLICT, StatusCode::CREATED) => &candidates[1],
        _ => anyhow::bail!("expected one successful installation and one conflict, got {first_status} and {second_status}"),
    };
    a.ready().await?;
    b.ready().await?;
    check_records(pool, winner).await?;
    check_mfa_login(pool, &a, &b, winner).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated PostgreSQL 17; run scripts/t7_dual_process_acceptance.sh"]
async fn concurrent_console_installation_across_real_instances() -> Result<()> {
    let (maintenance, name, url, pool) = test_database::fresh_database(PREFIX).await?;
    let role = format!("keylo_cluster_rt_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    let mut created = false;
    let result = AssertUnwindSafe(async {
        let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
            .fetch_one(&pool).await?;
        ensure!((170_000..180_000).contains(&version), "PostgreSQL 17 required");
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
        ))).execute(&pool).await?;
        created = true;
        db::grant_runtime_database_permissions(&pool, &role).await?;
        let mut runtime = Url::parse(&url)?;
        runtime.set_password(None).map_err(|_| anyhow::anyhow!("invalid runtime URL"))?;
        runtime.set_username("").map_err(|_| anyhow::anyhow!("invalid runtime URL"))?;
        scenario(&pool, runtime.as_str(), &role, &password).await
    }).catch_unwind().await;
    pool.close().await;
    let cleanup = async {
        test_database::drop_database(&maintenance, PREFIX, &name).await?;
        if created {
            let admin = db::init_db_pool(&maintenance).await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE \"{role}\"")))
                .execute(&admin)
                .await?;
            admin.close().await;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    match result {
        Ok(outcome) => {
            cleanup?;
            outcome
        }
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("isolated cleanup failed: {error}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}
