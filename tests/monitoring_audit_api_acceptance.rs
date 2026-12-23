//! Enterprise monitoring and business-audit API acceptance against PostgreSQL 17.
//!
//! The ignored HTTP test uses a disposable database so that audit rows, RLS
//! scope and administrator middleware are exercised together.

use anyhow::Context;
use axum_test::TestServer;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-monitor-admin";
const ADMIN_CLIENT_SECRET: &str = "K7MonitorAdmin#123";

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_monitor_")
        .expect("only generated Enterprise databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_enterprise_monitor_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_name, pool))
}

async fn drop_database(maintenance_url: &str, database_name: &str) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

async fn test_server(database_url: &str) -> anyhow::Result<TestServer> {
    let config = Config {
        environment: "test".to_string(),
        database_url: database_url.to_string(),
        redis_url: None,
        oauth_state_backend: "postgres".to_string(),
        security_state_backend: "postgres".to_string(),
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await?;
    Ok(TestServer::new(app))
}

async fn admin_token(server: &TestServer) -> String {
    let response = server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET,
        }))
        .await;
    assert_eq!(response.status_code(), 200);
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("admin access token")
        .to_string()
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn monitoring_and_business_audit_api_enforce_scope_redaction_and_pagination() {
    let (maintenance_url, database_name, pool) = fresh_database().await.expect("fresh database");
    let database_url = database_url_for_name(
        &std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL"),
        &database_name,
    )
    .expect("database URL");
    let result = async {
        db::run_migrations(&pool).await.expect("migrations");
        db::create_audit_log_in_global_scope(
            &pool,
            "enterprise.monitor.login",
            Some("enterprise-monitor-actor"),
            Some(r#"{"password":"secret-value","action":"login"}"#),
        )
        .await
        .expect("insert audit event");
        db::create_audit_log_in_global_scope(
            &pool,
            "enterprise.monitor.other",
            Some("enterprise-monitor-other"),
            Some("safe=true"),
        )
        .await
        .expect("insert second audit event");

        let server = test_server(&database_url).await.expect("database router");
        let token = admin_token(&server).await;
        let response = server
            .get("/v1/admin/monitoring/audit-logs?event_type=enterprise.monitor.login&limit=1")
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(response.status_code(), 200);
        let body = response.json::<Value>();
        assert_eq!(body["data"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["data"][0]["actor"], "enterprise-monitor-actor");
        let detail = body["data"][0]["detail"]
            .as_str()
            .expect("redacted audit detail string");
        assert!(detail.contains("[REDACTED]"));
        assert!(!body.to_string().contains("secret-value"));

        let no_match = server
            .get("/v1/admin/monitoring/audit-logs?organization_id=unknown-enterprise-org")
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(no_match.status_code(), 200);
        assert!(no_match.json::<Value>()["data"]
            .as_array()
            .is_some_and(Vec::is_empty));

        let summary = server
            .get("/v1/admin/monitoring/summary")
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(summary.status_code(), 200);
        let summary_body = summary.json::<Value>();
        assert!(summary_body["database"]["audit_events_24h"]
            .as_i64()
            .is_some_and(|count| count >= 2));
        assert!(summary_body["runtime_metrics"].is_object());

        let unauthorized = server.get("/v1/admin/monitoring/summary").await;
        assert_eq!(unauthorized.status_code(), 401);
    }
    .await;

    pool.close().await;
    drop_database(&maintenance_url, &database_name)
        .await
        .expect("drop disposable database");
    result
}
