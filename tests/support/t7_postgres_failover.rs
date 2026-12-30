use reqwest::Client;
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::{Command, Output},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use url::Url;

#[path = "keylo_console_config.rs"]
mod console_config;
#[path = "keylo_test_process.rs"]
mod process;
#[path = "t7_failover_runtime_role.rs"]
mod restricted_role;
pub use process::{KeyloProcess, RuntimeConfig, ADMIN_PASSWORD};
use restricted_role::RestrictedRole;

pub struct RunningAcceptance {
    pub process: KeyloProcess,
    pub client: Client,
    pub pool: PgPool,
    pub standby_pool: PgPool,
    pub config: RuntimeConfig,
    pub proxy: LocalTcpProxy,
    pub keylo_port: u16,
    pub primary_port: u16,
    pub standby_port: u16,
    pub replacement_port: u16,
    restricted_role: RestrictedRole,
    project_name: String,
    compose_file: String,
    replacement_url: String,
}

pub struct LocalTcpProxy {
    address: SocketAddr,
    target: Arc<RwLock<SocketAddr>>,
    task: JoinHandle<()>,
}

impl LocalTcpProxy {
    pub async fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the private loopback PostgreSQL entry point");
        let address = listener
            .local_addr()
            .expect("read the PostgreSQL entry point address");
        let target = Arc::new(RwLock::new(target));
        let task_target = Arc::clone(&target);
        let task = tokio::spawn(async move {
            loop {
                let (mut client, _) = listener
                    .accept()
                    .await
                    .expect("accept a local PostgreSQL connection");
                let target = *task_target
                    .read()
                    .expect("read the active local PostgreSQL target");
                tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                        let _ = copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });
        Self {
            address,
            target,
            task,
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn set_target(&self, target: SocketAddr) {
        *self
            .target
            .write()
            .expect("update the active local PostgreSQL target") = target;
    }
}

impl Drop for LocalTcpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningAcceptance {
    pub async fn start() -> Self {
        let primary_url = env::var("T7_PRIMARY_DATABASE_URL")
            .expect("T7_PRIMARY_DATABASE_URL must point to the isolated primary");
        let standby_url = env::var("T7_STANDBY_DATABASE_URL")
            .expect("T7_STANDBY_DATABASE_URL must point to the isolated standby");
        let replacement_url = env::var("T7_REPLACEMENT_DATABASE_URL")
            .expect("T7_REPLACEMENT_DATABASE_URL must point to the replacement standby");
        let primary_address = database_address(&primary_url);
        let standby_address = database_address(&standby_url);
        let replacement_address = database_address(&replacement_url);
        assert!(
            primary_address != standby_address
                && primary_address != replacement_address
                && standby_address != replacement_address,
            "database ports must be distinct"
        );
        let proxy = LocalTcpProxy::start(primary_address).await;
        let database_url = url_through_proxy(&primary_url, proxy.address().port());
        let pool = test_pool(&database_url).await;
        let standby_pool = test_pool(&standby_url).await;
        let mut config = process::runtime_config_for_local_database(database_url, "keylo_t7");
        let restricted_role = RestrictedRole::prepare(&pool, &mut config).await;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .expect("build local-only HTTP client");
        let server_port = process::reserve_loopback_port();
        let mut keylo = KeyloProcess::spawn_for_mode(&config, server_port, "standalone-admin");
        keylo.wait_ready(&client).await;
        restricted_role.verify(&pool, &config).await;

        Self {
            process: keylo,
            client,
            pool,
            standby_pool,
            config,
            proxy,
            keylo_port: server_port,
            primary_port: primary_address.port(),
            standby_port: standby_address.port(),
            replacement_port: replacement_address.port(),
            restricted_role,
            project_name: env::var("T7_FAILOVER_PROJECT")
                .expect("T7_FAILOVER_PROJECT must name the isolated Compose project"),
            compose_file: env::var("T7_FAILOVER_COMPOSE_FILE")
                .expect("T7_FAILOVER_COMPOSE_FILE must name the isolated Compose file"),
            replacement_url,
        }
    }

    pub async fn verify_runtime(&self) {
        self.restricted_role.verify(&self.pool, &self.config).await;
    }

    pub async fn verify_ledger(&self, pool: &PgPool) {
        self.restricted_role.verify_ledger(pool).await;
    }

    pub async fn has_runtime_session(&self, pool: &PgPool) -> bool {
        self.restricted_role.has_session(pool).await
    }

    pub fn stop_primary(&self) {
        self.compose(["stop", "--timeout", "5", "primary"]);
        self.assert_stopped("primary");
    }

    pub fn promote_standby(&self) {
        self.promote("standby");
    }

    pub async fn start_replacement(&self) -> PgPool {
        self.assert_stopped("primary");
        self.compose([
            "up",
            "--detach",
            "--wait",
            "--wait-timeout",
            "180",
            "--no-deps",
            "replacement",
        ]);
        self.assert_stopped("primary");
        PgPoolOptions::new()
            .max_connections(4)
            .connect(&self.replacement_url)
            .await
            .expect("connect to the replacement standby")
    }

    pub fn stop_standby(&self) {
        self.compose(["stop", "--timeout", "5", "standby"]);
        self.assert_stopped("standby");
        self.assert_stopped("primary");
    }

    pub fn promote_replacement(&self) {
        self.assert_stopped("primary");
        self.assert_stopped("standby");
        self.promote("replacement");
    }

    fn promote(&self, service: &str) {
        self.compose([
            "exec",
            "-T",
            "--user",
            "postgres",
            service,
            "pg_ctl",
            "-D",
            "/var/lib/postgresql/data",
            "-w",
            "promote",
        ]);
    }

    fn assert_stopped(&self, service: &str) {
        let output = Command::new("docker")
            .arg("compose")
            .arg("--project-name")
            .arg(&self.project_name)
            .arg("--file")
            .arg(&self.compose_file)
            .args(["ps", "--status", "running", "--quiet", service])
            .output()
            .expect("inspect isolated Compose service state");
        assert!(output.status.success(), "inspect {service} state");
        assert!(output.stdout.is_empty(), "{service} must remain stopped");
    }

    fn compose<const N: usize>(&self, args: [&str; N]) {
        let output = Command::new("docker")
            .arg("compose")
            .arg("--project-name")
            .arg(&self.project_name)
            .arg("--file")
            .arg(&self.compose_file)
            .args(args)
            .output()
            .expect("run an isolated Docker Compose failover operation");
        assert_compose_success(output, args);
    }
}

pub async fn login(client: &Client, port: u16, username: &str) -> String {
    let response = client
        .post(endpoint(port, "/v1/auth/token"))
        .json(&serde_json::json!({
            "client_id": username,
            "client_secret": process::ADMIN_PASSWORD
        }))
        .send()
        .await
        .expect("submit the synthetic administrator login");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response
        .json::<serde_json::Value>()
        .await
        .expect("read the synthetic administrator token response");
    body["access_token"]
        .as_str()
        .expect("administrator login must return an access token")
        .to_owned()
}

pub async fn wait_for_status(
    client: &Client,
    port: u16,
    expected: reqwest::StatusCode,
    timeout: Duration,
) -> Duration {
    let started = tokio::time::Instant::now();
    let deadline = started + timeout;
    let url = endpoint(port, "/readyz");
    while tokio::time::Instant::now() < deadline {
        if let Ok(response) = client.get(&url).send().await {
            if response.status() == expected {
                return started.elapsed();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("Keylo did not return {expected} from /readyz within {timeout:?}");
}

pub async fn global_scalar<T>(pool: &PgPool, query: &str, bind: &str) -> T
where
    for<'r> T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres> + Send + Unpin,
{
    let mut transaction: Transaction<'_, Postgres> = pool.begin().await.expect("begin test query");
    keylo::db::set_global_scope(&mut transaction)
        .await
        .expect("set global scope for synthetic acceptance query");
    let value = sqlx::query_scalar::<_, T>(sqlx::AssertSqlSafe(query.to_owned()))
        .bind(bind)
        .fetch_one(&mut *transaction)
        .await
        .expect("read synthetic acceptance state");
    transaction
        .commit()
        .await
        .expect("finish synthetic acceptance query");
    value
}

pub async fn postgres_major(pool: &PgPool) -> i32 {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(pool)
        .await
        .expect("read PostgreSQL server version");
    assert!(
        (170_000..180_000).contains(&version),
        "expected PostgreSQL 17"
    );
    version
}

pub async fn is_in_recovery(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT pg_is_in_recovery()")
        .fetch_one(pool)
        .await
        .expect("read PostgreSQL recovery state")
}

pub async fn is_streaming(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_stat_replication WHERE state = 'streaming')",
    )
    .fetch_one(pool)
    .await
    .expect("read the primary replication state")
}

pub fn endpoint(port: u16, path: &str) -> String {
    format!("http://127.0.0.1:{port}{path}")
}

async fn test_pool(database_url: &str) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(database_url)
        .await
        .expect("connect to the isolated PostgreSQL 17 server");
    let users_table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.users')::text")
            .fetch_one(&pool)
            .await
            .expect("check that the isolated database is fresh");
    assert!(
        users_table.is_none(),
        "acceptance requires a fresh database"
    );
    pool
}

fn database_address(database_url: &str) -> SocketAddr {
    let url = Url::parse(database_url).expect("isolated PostgreSQL URL must parse");
    assert_eq!(url.scheme(), "postgres");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(!url.username().is_empty());
    assert!(url.path().trim_start_matches('/').starts_with("keylo_t7_"));
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        url.port()
            .expect("isolated PostgreSQL URL must include a port"),
    )
}

fn url_through_proxy(database_url: &str, proxy_port: u16) -> String {
    let mut url = Url::parse(database_url).expect("isolated PostgreSQL URL must parse");
    url.set_port(Some(proxy_port))
        .expect("set the local PostgreSQL proxy port");
    url.to_string()
}

fn assert_compose_success<const N: usize>(output: Output, args: [&str; N]) {
    assert!(
        output.status.success(),
        "docker compose {args:?} failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
