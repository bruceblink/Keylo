use keylo::db;
use reqwest::{Client, Response, StatusCode};
use rsa::{
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
    rand_core::OsRng,
    RsaPrivateKey, RsaPublicKey,
};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

pub const ADMIN_PASSWORD: &str = "T7DualProcess#Acceptance123";
pub const MACHINE_CLIENT_ID: &str = "t7-dual-process-machine";
pub const MACHINE_CLIENT_SECRET: &str = "T7DualProcessMachine#Acceptance123";

pub struct RuntimeConfig {
    pub binary: PathBuf,
    pub database_url: String,
    pub runtime_dir: PathBuf,
    pub run_id: String,
    pub username: String,
    email: String,
    jwt_key_id: String,
}

impl Drop for RuntimeConfig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

pub struct KeyloProcess {
    child: Option<Child>,
    pub port: u16,
}

impl KeyloProcess {
    pub fn spawn(config: &RuntimeConfig, port: u16) -> Self {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let child = Command::new(&config.binary)
            .current_dir(&config.runtime_dir)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &config.runtime_dir)
            .env("ENVIRONMENT", "test")
            .env("KEYLO_MODE", "standalone-admin")
            .env("DATABASE_URL", &config.database_url)
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", port.to_string())
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "true")
            .env("SUPER_ADMIN_USERNAME", &config.username)
            .env("SUPER_ADMIN_EMAIL", &config.email)
            .env("SUPER_ADMIN_PASSWORD", ADMIN_PASSWORD)
            .env("ADMIN_CLIENT_ID", MACHINE_CLIENT_ID)
            .env("ADMIN_CLIENT_SECRET", MACHINE_CLIENT_SECRET)
            .env("MFA_REQUIRE_FOR_ADMINS", "false")
            .env("OAUTH_STATE_BACKEND", "postgres")
            .env("SECURITY_STATE_BACKEND", "postgres")
            .env("JWT_ISSUER", "t7-dual-process.test")
            .env("JWT_KEY_ID", &config.jwt_key_id)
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
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the real Keylo binary");
        Self {
            child: Some(child),
            port,
        }
    }

    pub async fn wait_ready(&mut self, client: &Client) {
        let deadline = Instant::now() + Duration::from_secs(90);
        let url = endpoint(self.port, "/readyz");
        while Instant::now() < deadline {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().expect("check Keylo process state") {
                    panic!("Keylo exited before readiness with {status}");
                }
            }
            if let Ok(response) = client.get(&url).send().await {
                if response.status() == StatusCode::OK {
                    let body: Value = response.json().await.expect("read readiness JSON");
                    assert_eq!(body["status"], "ok");
                    assert_eq!(body["checks"]["database"], "ok");
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("Keylo did not become ready on loopback port {}", self.port);
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let status = match child.try_wait().expect("check Keylo process before stop") {
                Some(status) => status,
                None => {
                    child.kill().expect("stop the Keylo test process");
                    child.wait().expect("reap the Keylo test process")
                }
            };
            assert!(
                !status.success(),
                "forced stop should terminate the test process"
            );
        }
    }
}

impl Drop for KeyloProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub struct RunningAcceptance {
    pub first: KeyloProcess,
    pub second: KeyloProcess,
    pub client: Client,
    pub pool: PgPool,
    pub config: RuntimeConfig,
}

pub async fn start() -> RunningAcceptance {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("T7 dual-process acceptance requires TEST_DATABASE_URL");
    let config = runtime_config(database_url.clone());
    let pool = test_pool(&database_url).await;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build local-only HTTP client");
    let first_port = reserve_loopback_port();
    let mut second_port = reserve_loopback_port();
    while second_port == first_port {
        second_port = reserve_loopback_port();
    }

    let mut first = KeyloProcess::spawn(&config, first_port);
    first.wait_ready(&client).await;
    let mut second = KeyloProcess::spawn(&config, second_port);
    second.wait_ready(&client).await;
    RunningAcceptance {
        first,
        second,
        client,
        pool,
        config,
    }
}

fn endpoint(port: u16, path: &str) -> String {
    format!("http://127.0.0.1:{port}{path}")
}

fn reserve_loopback_port() -> u16 {
    TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("reserve a loopback port")
        .local_addr()
        .expect("read reserved loopback port")
        .port()
}

fn runtime_config(database_url: String) -> RuntimeConfig {
    let url = Url::parse(&database_url).expect("test database URL must parse");
    assert!(matches!(url.scheme(), "postgres" | "postgresql"));
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert_eq!(url.username(), "keylo_t7");
    assert!(url.path().trim_start_matches('/').starts_with("keylo_t7_"));
    assert!(url.query().is_none() && url.fragment().is_none());

    let run_id = Uuid::new_v4().simple().to_string();
    let runtime_dir = std::env::temp_dir().join(format!("keylo-t7-dual-{run_id}"));
    fs::create_dir(&runtime_dir).expect("create private test runtime directory");
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
        .expect("restrict test runtime directory permissions");
    create_shared_jwt_keys(&runtime_dir);

    RuntimeConfig {
        binary: PathBuf::from(env!("CARGO_BIN_EXE_keylo")),
        database_url,
        runtime_dir,
        run_id: run_id.clone(),
        username: format!("t7-dual-admin-{run_id}"),
        email: format!("t7-dual-admin-{run_id}@example.test"),
        jwt_key_id: format!("t7-dual-{run_id}"),
    }
}

fn create_shared_jwt_keys(runtime_dir: &std::path::Path) {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).expect("generate synthetic JWT key");
    let public_key = RsaPublicKey::from(&private_key);
    let private_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode synthetic private key");
    let public_pem = public_key
        .to_public_key_pem(LineEnding::LF)
        .expect("encode synthetic public key");
    let private_path = runtime_dir.join("jwt-private.pem");
    let public_path = runtime_dir.join("jwt-public.pem");
    fs::write(&private_path, private_pem.as_bytes()).expect("write test JWT private key");
    fs::write(&public_path, public_pem.as_bytes()).expect("write test JWT public key");
    fs::set_permissions(private_path, fs::Permissions::from_mode(0o600))
        .expect("restrict test JWT private key permissions");
    fs::set_permissions(public_path, fs::Permissions::from_mode(0o600))
        .expect("restrict test JWT public key permissions");
}

async fn test_pool(database_url: &str) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(database_url)
        .await
        .expect("connect to the isolated PostgreSQL 17 database");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pool)
        .await
        .expect("read PostgreSQL server version");
    assert!(
        (170_000..180_000).contains(&version),
        "expected PostgreSQL 17"
    );
    let users_table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.users')::text")
            .fetch_one(&pool)
            .await
            .expect("check that the isolated database has not been initialized");
    assert!(users_table.is_none(), "test database must be fresh");
    pool
}

pub async fn login(client: &Client, port: u16, username: &str) -> String {
    let response = client
        .post(endpoint(port, "/v1/auth/token"))
        .json(&json!({ "client_id": username, "client_secret": ADMIN_PASSWORD }))
        .send()
        .await
        .expect("submit named administrator login");
    let body = json_response(response, StatusCode::OK, "named administrator login").await;
    body["access_token"]
        .as_str()
        .expect("login must return an access token")
        .to_owned()
}

pub async fn post_json(
    client: &Client,
    port: u16,
    path: &str,
    token: Option<&str>,
    body: &Value,
    expected: StatusCode,
    label: &str,
) -> Value {
    let mut request = client.post(endpoint(port, path)).json(body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("submit local HTTP request");
    json_response(response, expected, label).await
}

pub async fn get_json(
    client: &Client,
    port: u16,
    path: &str,
    token: Option<&str>,
    expected: StatusCode,
    label: &str,
) -> Value {
    let mut request = client.get(endpoint(port, path));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("submit local HTTP request");
    json_response(response, expected, label).await
}

async fn json_response(response: Response, expected: StatusCode, label: &str) -> Value {
    let status = response.status();
    assert_eq!(status, expected, "{label} returned {status}");
    response.json().await.expect("response body must be JSON")
}

pub async fn create_organization_rows(pool: &PgPool, run_id: &str) -> (String, String) {
    let tenant_a = format!("t7-dual-tenant-a-{run_id}");
    let tenant_b = format!("t7-dual-tenant-b-{run_id}");
    let organization_a = format!("t7-dual-org-a-{run_id}");
    let organization_b = format!("t7-dual-org-b-{run_id}");
    let mut transaction = pool
        .begin()
        .await
        .expect("start organization fixture transaction");
    db::set_global_scope(&mut transaction)
        .await
        .expect("set global database scope for local test fixtures");
    for (tenant, organization, label) in [
        (&tenant_a, &organization_a, "a"),
        (&tenant_b, &organization_b, "b"),
    ] {
        sqlx::query(
            "INSERT INTO tenants (id, slug, name, status)
             VALUES ($1, $2, $3, 'active')",
        )
        .bind(tenant)
        .bind(format!("{tenant}-slug"))
        .bind(format!("T7 dual-process tenant {label}"))
        .execute(&mut *transaction)
        .await
        .expect("insert synthetic tenant fixture");
        sqlx::query(
            "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
             VALUES ($1, $2, $3, 'customer', 'active', $4)",
        )
        .bind(organization)
        .bind(format!("{organization}-slug"))
        .bind(format!("T7 dual-process organization {label}"))
        .bind(tenant)
        .execute(&mut *transaction)
        .await
        .expect("insert synthetic organization fixture");
    }
    transaction
        .commit()
        .await
        .expect("commit synthetic tenant fixtures");
    (organization_a, organization_b)
}

pub async fn global_scalar<T>(pool: &PgPool, query: &str, bind: &str) -> T
where
    for<'r> T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres> + Send + Unpin,
{
    let mut transaction: Transaction<'_, Postgres> = pool.begin().await.expect("begin test query");
    db::set_global_scope(&mut transaction)
        .await
        .expect("set global scope for test query");
    let value = sqlx::query_scalar::<_, T>(sqlx::AssertSqlSafe(query.to_owned()))
        .bind(bind)
        .fetch_one(&mut *transaction)
        .await
        .expect("read isolated business state");
    transaction.commit().await.expect("commit read-only query");
    value
}
