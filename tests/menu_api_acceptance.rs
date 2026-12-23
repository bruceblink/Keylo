//! Enterprise menu read API acceptance against a fresh PostgreSQL 17 database.

use anyhow::Context;
use axum_test::TestServer;
use keylo::{
    config::Config,
    db::{self, CreateResourceParams},
    startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-menu-admin";
const ADMIN_CLIENT_SECRET: &str = "K7MenuAdmin#123";
const USER_PASSWORD: &str = "K7MenuUser#123";

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_menu_")
        .expect("only generated Enterprise menu databases may be modified");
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
    let database_name = format!("keylo_enterprise_menu_{}", Uuid::new_v4().simple());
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

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn user_menus_filter_by_effective_permission_and_reject_anonymous_requests(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let user = db::create_user(
            &pool,
            &format!("enterprise-menu-user-{suffix}"),
            &format!("enterprise-menu-user-{suffix}@example.test"),
            Some(USER_PASSWORD),
        )
        .await?;
        let hidden = db::create_resource(
            &pool,
            CreateResourceParams {
                app: "keylo",
                resource_type: "menu",
                code: &format!("hidden-{suffix}"),
                name: "Hidden menu",
                parent_id: None,
                display_order: 99,
                description: None,
                metadata: None,
                permission_ids: &[],
            },
        )
        .await?;
        assert!(hidden.active);

        let configured_url = std::env::var("TEST_DATABASE_URL")?;
        let database_url = database_url_for_name(&configured_url, &database_name)?;
        let server = test_server(&database_url).await?;
        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": user.username,
                "client_secret": USER_PASSWORD,
            }))
            .await;
        assert_eq!(login.status_code(), 200);
        let token = login.json::<Value>()["access_token"]
            .as_str()
            .context("menu user access token")?
            .to_string();

        let response = server
            .get("/v1/user/menus")
            .add_header("Authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(response.status_code(), 200);
        let body = response.json::<Value>();
        let codes = body["data"]
            .as_array()
            .context("menu response data")?
            .iter()
            .filter_map(|node| node["resource"]["code"].as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"dashboard"));
        assert!(codes.contains(&"profile"));
        assert!(codes.contains(&"sessions"));
        assert!(!codes.contains(&hidden.code.as_str()));

        let anonymous = server.get("/v1/user/menus").await;
        assert_eq!(anonymous.status_code(), 401);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
