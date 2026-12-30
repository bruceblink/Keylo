#![cfg(unix)]

//! Real four-mode readiness and existing Console sessions across a normal PostgreSQL restart.

#[path = "support/keylo_console_config.rs"]
pub mod console_config;
#[path = "support/keylo_test_process.rs"]
pub mod process;
#[path = "support/t7_failover_runtime_role.rs"]
pub mod restricted_role;
#[path = "support/test_database.rs"]
pub mod test_database;

use process::{KeyloProcess, RuntimeConfig, ADMIN_PASSWORD};
use reqwest::{header, Client, Response, StatusCode};
use restricted_role::RestrictedRole;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    process::Command,
    time::Duration,
};
use tokio::time::Instant;
use url::Url;

const MODES: [&str; 4] = [
    "standalone-admin",
    "standalone-iam",
    "saas-platform",
    "standalone-pki",
];
const ORIGIN: &str = "http://localhost:5173";

struct ModeRun {
    mode: &'static str,
    process: KeyloProcess,
    config: RuntimeConfig,
    role: RestrictedRole,
    pool: PgPool,
    browser: BrowserSession,
    session_row: (String, String),
}

// Keep cookie and CSRF values out of diagnostic output.
struct BrowserSession {
    cookie: String,
    csrf: String,
    user: String,
}

impl BrowserSession {
    async fn login(client: &Client, port: u16, username: &str) -> Self {
        let bootstrap = client
            .get(endpoint(port, "/api/v1/bootstrap"))
            .send()
            .await
            .expect("request local Console bootstrap");
        let (cookie, body) = cookie_response(bootstrap).await;
        let csrf = csrf_token(&body);
        let login = client
            .post(endpoint(port, "/api/v1/session"))
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, ORIGIN)
            .header("x-csrf-token", &csrf)
            .json(&json!({"username": username, "password": ADMIN_PASSWORD}))
            .send()
            .await
            .expect("submit local Console login");
        let (cookie, body) = cookie_response(login).await;
        let rotated = csrf_token(&body);
        assert!(rotated != csrf, "login must rotate CSRF");
        let user = body["user"]["id"]
            .as_str()
            .expect("login must identify the administrator")
            .to_owned();
        Self {
            cookie,
            csrf: rotated,
            user,
        }
    }

    async fn verify(&self, client: &Client, port: u16) {
        let response = client
            .get(endpoint(port, "/api/v1/session"))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await
            .expect("read original Console session");
        let body = successful_json(response).await;
        assert!(
            body["user"]["id"] == self.user && body["csrf_token"] == self.csrf,
            "the original Console session must remain valid"
        );
    }
}

async fn successful_json(response: Response) -> Value {
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "local HTTP request failed"
    );
    response.json().await.expect("decode local HTTP response")
}

async fn cookie_response(response: Response) -> (String, Value) {
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .expect("Console must issue a cookie")
        .to_owned();
    assert!(
        cookie.starts_with("__Host-keylo-session="),
        "unexpected cookie name"
    );
    (cookie, successful_json(response).await)
}

fn csrf_token(body: &Value) -> String {
    body["csrf_token"]
        .as_str()
        .filter(|token| !token.is_empty())
        .expect("Console must return CSRF")
        .to_owned()
}

fn endpoint(port: u16, path: &str) -> String {
    format!("http://127.0.0.1:{port}{path}")
}

async fn session_row(pool: &PgPool, user: &str) -> (String, String) {
    sqlx::query_as("SELECT id, token_hash FROM console_browser_sessions WHERE user_id = $1")
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("read persisted original browser session")
}

impl ModeRun {
    async fn start(mode: &'static str, database_url: &str, client: &Client) -> Self {
        let pool = sqlx::PgPool::connect(database_url)
            .await
            .unwrap_or_else(|_| panic!("connect to isolated {mode} database"));
        let mut config =
            process::runtime_config_for_local_database(database_url.to_owned(), "keylo_t7");
        let role = RestrictedRole::prepare(&pool, &mut config).await;
        let port = process::reserve_loopback_port();
        let mut process = KeyloProcess::spawn_for_mode(&config, port, mode);
        process.wait_ready(client).await;
        role.verify(&pool, &config).await;
        verify_mode(client, port, mode).await;
        let browser = BrowserSession::login(client, port, &config.username).await;
        browser.verify(client, port).await;
        let session_row = session_row(&pool, &browser.user).await;
        Self {
            mode,
            process,
            config,
            role,
            pool,
            browser,
            session_row,
        }
    }

    async fn verify_recovery(&self, client: &Client) {
        let port = self.process.port;
        verify_mode(client, port, self.mode).await;
        self.browser.verify(client, port).await;
        let row = session_row(&self.pool, &self.browser.user).await;
        assert!(row == self.session_row, "original session row changed");
        self.role.verify(&self.pool, &self.config).await;
    }
}

async fn verify_mode(client: &Client, port: u16, mode: &str) {
    let response = client
        .get(endpoint(port, "/v1/platform/mode"))
        .send()
        .await
        .expect("read local mode manifest");
    assert_eq!(successful_json(response).await["mode"], mode);
}

// The runner creates a unique Compose project and supplies its local-only database URL.
struct Compose {
    project: String,
    file: PathBuf,
}

impl Compose {
    fn from_runner() -> Self {
        let project =
            std::env::var("T7_MODE_RECOVERY_PROJECT").expect("use the isolated recovery runner");
        let suffix = project
            .strip_prefix("keylo-t7-mode-recovery-")
            .expect("unexpected Compose project prefix");
        assert!(suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        let file = PathBuf::from(
            std::env::var_os("T7_MODE_RECOVERY_COMPOSE_FILE").expect("missing Compose file"),
        );
        let expected =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/t7/compose.yaml");
        assert_eq!(
            file.canonicalize().expect("resolve Compose file"),
            expected.canonicalize().expect("resolve test fixture")
        );
        Self { project, file }
    }

    fn run(&self, args: &[&str]) -> String {
        let output = Command::new("docker")
            .args(["compose", "--project-name", &self.project, "--file"])
            .arg(&self.file)
            .args(args)
            .output()
            .expect("run isolated Compose operation");
        assert!(output.status.success(), "isolated Compose operation failed");
        String::from_utf8(output.stdout)
            .expect("decode Compose output")
            .trim()
            .to_owned()
    }

    fn container(&self) -> String {
        let id = self.run(&["ps", "--all", "--quiet", "postgres"]);
        assert!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected one PostgreSQL container"
        );
        let output = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{index .Config.Labels \"com.docker.compose.project\"}}",
                &id,
            ])
            .output()
            .expect("inspect isolated PostgreSQL container");
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), self.project);
        id
    }
}

async fn wait_status(client: &Client, port: u16, expected: StatusCode) {
    let deadline = Instant::now() + Duration::from_secs(40);
    while Instant::now() < deadline {
        if let Ok(response) = client.get(endpoint(port, "/readyz")).send().await {
            if response.status() == expected {
                let body: Value = response.json().await.expect("read readiness response");
                if expected == StatusCode::SERVICE_UNAVAILABLE {
                    assert_eq!(body["error_code"], "database_not_ready");
                } else {
                    assert_eq!(body["checks"]["database"], "ok");
                }
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("readiness did not reach {expected} on local port {port}");
}

async fn assert_session_unavailable(client: &Client, run: &ModeRun) {
    let response = client
        .get(endpoint(run.process.port, "/api/v1/session"))
        .header(header::COOKIE, &run.browser.cookie)
        .send()
        .await
        .expect("bounded request for original session during PostgreSQL outage");
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "session must fail closed during outage"
    );
}

async fn system_identifier(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT system_identifier::text FROM pg_control_system()")
        .fetch_one(pool)
        .await
        .expect("read isolated PostgreSQL cluster identifier")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run scripts/t7_four_mode_postgres_recovery.sh with an isolated Compose project"]
async fn four_modes_recover_after_postgres_restart() {
    let compose = Compose::from_runner();
    let database_url = std::env::var("TEST_DATABASE_URL").expect("missing isolated database URL");
    let url = Url::parse(&database_url).expect("parse isolated database URL");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert_eq!(url.username(), "keylo_t7");
    assert_eq!(
        compose.run(&["port", "postgres", "5432"]),
        format!("127.0.0.1:{}", url.port().expect("database port"))
    );
    let container = compose.container();
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()
        .expect("build local HTTP client");
    let mut runs = Vec::new();
    let mut databases = Vec::new();
    for mode in MODES {
        let (maintenance, name, url, pool) = test_database::fresh_database("keylo_t7")
            .await
            .expect("create isolated mode database");
        pool.close().await;
        runs.push(ModeRun::start(mode, &url, &client).await);
        databases.push((maintenance, name));
    }
    let cluster = system_identifier(&runs[0].pool).await;
    let stop = Instant::now();
    compose.run(&["stop", "--timeout", "15", "postgres"]);
    assert_eq!(compose.container(), container);
    for run in &mut runs {
        run.process.assert_running();
    }
    futures_util::future::join_all(runs.iter().map(|run| async {
        wait_status(&client, run.process.port, StatusCode::SERVICE_UNAVAILABLE).await;
        println!(
            "mode={} stop_to_503_observed_ms={}",
            run.mode,
            stop.elapsed().as_millis()
        );
        let live = client
            .get(endpoint(run.process.port, "/healthz"))
            .send()
            .await
            .expect("check liveness during outage");
        assert_eq!(
            live.status(),
            StatusCode::OK,
            "{0} must remain live",
            run.mode
        );
        assert_session_unavailable(&client, run).await;
    }))
    .await;
    let restart = Instant::now();
    compose.run(&["start", "postgres"]);
    assert_eq!(compose.container(), container);
    futures_util::future::join_all(runs.iter().map(|run| async {
        wait_status(&client, run.process.port, StatusCode::OK).await;
        println!(
            "mode={} start_to_200_observed_ms={}",
            run.mode,
            restart.elapsed().as_millis()
        );
    }))
    .await;
    for run in &mut runs {
        run.process.assert_running();
        assert!(
            system_identifier(&run.pool).await == cluster,
            "PostgreSQL cluster changed"
        );
        run.verify_recovery(&client).await;
        println!(
            "mode={} original_session=1 persisted_session=1 restricted_role=1 ledger_unchanged=1",
            run.mode
        );
    }
    for (mut run, (maintenance, name)) in runs.into_iter().zip(databases) {
        let port = run.process.port;
        run.process.stop();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        assert!(
            TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_err(),
            "the task-owned Keylo port must close"
        );
        println!("mode={} keylo_port={} closed=1", run.mode, port);
        run.pool.close().await;
        test_database::drop_database(&maintenance, "keylo_t7", &name)
            .await
            .expect("remove isolated mode database");
    }
    println!(
        "four_mode_postgres_recovery=passed postgres_port={} same_cluster=1 same_container=1",
        url.port().expect("database port")
    );
}
