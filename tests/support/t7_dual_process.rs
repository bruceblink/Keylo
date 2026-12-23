use keylo::db;
use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use std::time::Duration;
use url::Url;

#[path = "keylo_test_process.rs"]
mod process;
pub use process::{reserve_loopback_port, KeyloProcess, RuntimeConfig, ADMIN_PASSWORD};

pub const MACHINE_CLIENT_ID: &str = "t7-dual-process-machine";
pub const MACHINE_CLIENT_SECRET: &str = "T7DualProcessMachine#Acceptance123";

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

    let mut first = KeyloProcess::spawn_for_mode(&config, first_port, "standalone-admin");
    first.wait_ready(&client).await;
    let mut second = KeyloProcess::spawn_for_mode(&config, second_port, "standalone-admin");
    second.wait_ready(&client).await;
    RunningAcceptance {
        first,
        second,
        client,
        pool,
        config,
    }
}

fn runtime_config(database_url: String) -> RuntimeConfig {
    let url = Url::parse(&database_url).expect("test database URL must parse");
    assert_eq!(url.username(), "keylo_t7");
    process::runtime_config_for_local_database(database_url, "keylo_t7")
}

fn endpoint(port: u16, path: &str) -> String {
    format!("http://127.0.0.1:{port}{path}")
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
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    let error_code = stable_error_code(&body).unwrap_or("none");
    assert_eq!(
        status, expected,
        "{label} returned {status}; stable_error_code={error_code}"
    );
    body
}

fn stable_error_code(body: &Value) -> Option<&str> {
    [
        body.get("error").and_then(Value::as_str),
        body.get("code").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .find(|value| {
        !value.is_empty()
            && value.len() <= 64
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte)
            })
    })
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
