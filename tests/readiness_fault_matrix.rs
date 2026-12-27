//! Readiness fault matrix for the Rust handler and an isolated PostgreSQL 17.
//!
//! The non-ignored test cases exercise the deterministic handler branches for
//! a missing database, an unavailable connection, a disabled SaaS fallback,
//! and an invalid mode. The ignored case uses `TEST_DATABASE_URL`
//! for the healthy PostgreSQL 17 result. The real service runner separately
//! stops and restarts its PostgreSQL 17 container to provide actual outage and
//! recovery evidence.

use axum::extract::State;
use axum::http::StatusCode;
use keylo::config::{Config, KeyloMode};
use keylo::db;
use keylo::handlers::readyz;
use keylo::state::AppState;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

fn readiness_config(mode: KeyloMode, database_url: &str, allow_in_memory_fallback: bool) -> Config {
    Config {
        database_url: database_url.to_owned(),
        environment: "test".to_owned(),
        mode,
        redis_url: None,
        oauth_state_backend: "local".to_owned(),
        security_state_backend: "local".to_owned(),
        allow_in_memory_fallback,
        enable_setup_wizard: false,
        ..Config::default()
    }
}

async fn probe(config: Config, pool: Option<PgPool>) -> (StatusCode, Value) {
    let state = AppState::new(config, pool.map(Arc::new)).expect("readiness state must initialize");
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), readyz(State(state)))
        .await
        .expect("readiness probe must remain bounded");
    (status, body.0)
}

fn dependency<'a>(body: &'a Value, key: &str) -> &'a Value {
    body["checks"]["mode_dependencies"]["dependencies"]
        .as_array()
        .expect("readiness must expose mode dependencies")
        .iter()
        .find(|dependency| dependency["key"] == key)
        .unwrap_or_else(|| panic!("readiness must expose dependency {key}"))
}

#[tokio::test]
async fn readiness_fault_matrix_reports_missing_unavailable_saas_fallback_and_invalid_mode() {
    let (status, body) = probe(
        readiness_config(KeyloMode::StandaloneAdmin, "", false),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error_code"], "database_not_configured");
    assert_eq!(dependency(&body, "postgresql")["state"], "not_configured");

    // This is a deterministic connection-refusal branch test. Actual
    // PostgreSQL outage evidence is collected by the real-service runner.
    let unavailable_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_fault")
        .expect("unavailable PostgreSQL URL must parse");
    let (status, body) = probe(
        readiness_config(
            KeyloMode::StandaloneAdmin,
            "postgres://keylo:keylo@127.0.0.1:1/keylo_fault",
            false,
        ),
        Some(unavailable_pool),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error_code"], "database_not_ready");
    assert_eq!(dependency(&body, "postgresql")["state"], "not_ready");
    assert!(!body.to_string().contains("keylo:keylo@127.0.0.1:1"));

    let (status, body) = probe(readiness_config(KeyloMode::SaasPlatform, "", true), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["checks"]["database"], "disabled");
    assert_eq!(dependency(&body, "scheduler-catalog")["state"], "ready");
    assert_eq!(dependency(&body, "scheduler-catalog")["available"], true);
    assert_eq!(dependency(&body, "scheduler-catalog")["ready"], true);
    assert_eq!(body["checks"]["mode_dependencies"]["ready"], true);

    let (status, body) = probe(
        readiness_config(KeyloMode::Invalid("unknown".to_owned()), "", true),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error_code"], "invalid_mode");
    assert!(body["checks"]["mode_dependencies"]["dependencies"]
        .as_array()
        .expect("invalid mode must expose dependency states")
        .iter()
        .all(|dependency| dependency["state"] == "invalid_mode"));
}

#[tokio::test]
async fn standalone_pki_readiness_rejects_explicit_in_memory_fallback() {
    let (status, body) = probe(
        readiness_config(KeyloMode::parse("standalone-pki"), "", true),
        None,
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["checks"]["database"], "disabled");
    assert_eq!(dependency(&body, "postgresql")["state"], "disabled");
    assert_eq!(dependency(&body, "postgresql")["required"], true);
    assert_eq!(dependency(&body, "postgresql")["ready"], false);
    assert_eq!(body["checks"]["mode_dependencies"]["ready"], false);
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database in TEST_DATABASE_URL"]
async fn readiness_fault_matrix_reports_healthy_postgresql_17() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set for PostgreSQL");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect to the isolated PostgreSQL 17 database");
    let (status, body) = probe(
        readiness_config(KeyloMode::StandaloneAdmin, &database_url, false),
        Some(pool.clone()),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["checks"]["database"], "ok");
    assert_eq!(body["checks"]["mode_dependencies"]["ready"], true);
    assert_eq!(dependency(&body, "postgresql")["state"], "ready");
    assert_eq!(dependency(&body, "postgresql")["ready"], true);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh isolated PostgreSQL 17 database in TEST_DATABASE_URL"]
async fn readiness_requires_console_installation_on_a_fresh_database() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = db::init_db_pool(&url)
        .await
        .expect("connect to isolated PostgreSQL");
    db::run_migrations(&pool)
        .await
        .expect("migrate isolated database");
    let mut config = readiness_config(KeyloMode::StandaloneAdmin, &url, false);
    config.enable_setup_wizard = true;
    let (status, body) = probe(config, Some(pool.clone())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error_code"], "setup_incomplete");
    let action = body["next_action"].as_str().expect("setup guidance");
    assert!(action.contains("Keylo Console /setup"));
    assert!(action.contains("POST /api/v1/installation"));
    pool.close().await;
}
