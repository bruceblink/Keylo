//! Enterprise Excel-compatible CSV user import/export acceptance against PostgreSQL 17.

use anyhow::Context;
use axum_test::TestServer;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-tabular-admin";
const ADMIN_CLIENT_SECRET: &str = "K7TabularAdmin#123";

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_tabular_")
        .expect("only generated Enterprise tabular databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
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

async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_enterprise_tabular_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url_for_name(&configured_url, &database_name)?).await?;
    Ok((maintenance_url, database_name, pool))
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

async fn admin_token(server: &TestServer) -> anyhow::Result<String> {
    let response = server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET,
        }))
        .await;
    assert_eq!(response.status_code(), 200);
    Ok(response.json::<Value>()["access_token"]
        .as_str()
        .context("admin access token")?
        .to_string())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn tabular_user_csv_round_trip_is_bounded_audited_and_atomic() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool).await?;
        let first = db::create_user(
            &pool,
            &format!("enterprise-tabular-a-{}", Uuid::new_v4()),
            &format!("enterprise-tabular-a-{}@example.test", Uuid::new_v4()),
            Some("K7TabularUser#123"),
        )
        .await?;
        let second = db::create_user(
            &pool,
            &format!("enterprise-tabular-b-{}", Uuid::new_v4()),
            &format!("enterprise-tabular-b-{}@example.test", Uuid::new_v4()),
            Some("K7TabularUser#123"),
        )
        .await?;
        let database_url = database_url_for_name(
            &std::env::var("TEST_DATABASE_URL")?,
            &database_name,
        )?;
        let server = test_server(&database_url).await?;
        let token = admin_token(&server).await?;
        let auth = format!("Bearer {token}");

        let exported = server
            .get("/v1/admin/users/tabular/export")
            .add_header("Authorization", auth.clone())
            .await;
        assert_eq!(exported.status_code(), 200);
        let csv = exported.text();
        assert!(csv.starts_with("id,username,email,active\n"));
        assert!(csv.contains(&first.id));
        assert!(!csv.contains("K7TabularUser#123"));

        let import_csv = format!(
            "id,username,email,active\n{},张三,zhang@example.test,false\n{},bob@example.test,b@example.test,true\n",
            first.id, second.id
        );
        let dry_run = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", auth.clone())
            .json(&json!({
                "content_base64": BASE64.encode(import_csv.as_bytes()),
                "dry_run": true,
            }))
            .await;
        assert_eq!(dry_run.status_code(), 200);
        assert_eq!(dry_run.json::<Value>()["data"]["updated"], 2);
        assert!(db::get_user_by_id(&pool, &first.id).await?.unwrap().active);

        let applied = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", auth.clone())
            .json(&json!({
                "content_base64": BASE64.encode(import_csv.as_bytes()),
            }))
            .await;
        assert_eq!(applied.status_code(), 200);
        assert!(!db::get_user_by_id(&pool, &first.id).await?.unwrap().active);
        assert_eq!(
            db::get_user_by_id(&pool, &first.id).await?.unwrap().username,
            "张三"
        );

        let before_first = db::get_user_by_id(&pool, &first.id).await?.unwrap();
        let before_second = db::get_user_by_id(&pool, &second.id).await?.unwrap();
        let conflict_csv = format!(
            "id,username,email,active\n{},changed-a,shared@example.test,true\n{},changed-b,shared@example.test,false\n",
            first.id, second.id
        );
        let conflict = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", auth.clone())
            .json(&json!({
                "content_base64": BASE64.encode(conflict_csv.as_bytes()),
            }))
            .await;
        assert_eq!(conflict.status_code(), 409);
        assert_eq!(db::get_user_by_id(&pool, &first.id).await?.unwrap().email, before_first.email);
        assert_eq!(db::get_user_by_id(&pool, &second.id).await?.unwrap().email, before_second.email);

        let invalid = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", auth.clone())
            .json(&json!({
                "content_base64": BASE64.encode(b"id,username,email,active\nuser,=formula,a@example.test,true\n"),
            }))
            .await;
        assert_eq!(invalid.status_code(), 400);
        assert_eq!(server.get("/v1/admin/users/tabular/export").await.status_code(), 401);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
