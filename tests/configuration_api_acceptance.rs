//! Enterprise-D2 platform-global configuration entry acceptance.
//!
//! The test creates a disposable PostgreSQL database.  It stays ignored by
//! default because it requires PostgreSQL 17 and a database role allowed to
//! create and drop databases.

use anyhow::Context;
use keylo::api_registry::AccessType;
use keylo::db;
use keylo::models::{ConfigEntryListQuery, CreateConfigEntryRequest, UpdateConfigEntryRequest};
use keylo::operation_pdp::{evaluate, OperationPdpError, OperationRequest};
use sqlx::PgPool;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_config_")
        .expect("only generated Enterprise databases may be modified");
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
    let database_name = format!("keylo_enterprise_config_{}", uuid::Uuid::new_v4().simple());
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

fn non_sensitive_request(key: &str, value: &str) -> CreateConfigEntryRequest {
    CreateConfigEntryRequest {
        key: key.to_owned(),
        name: key.to_owned(),
        value: Some(value.to_owned()),
        description: Some("Enterprise config test".to_owned()),
        enabled: Some(true),
        mutable: Some(true),
        sensitive: Some(false),
        secret_ref: None,
        allowed_values: Some(vec!["safe".to_owned(), "strict".to_owned()]),
    }
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn config_entries_cover_migration_crud_redaction_and_boundaries() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("migration rerun must be idempotent")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261223130000_add_config_entries.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("config entry migration body must be safe to rerun")?;
        let status = db::migration_status(&pool).await?;
        anyhow::ensure!(
            status.current,
            "migration ledger must be current after rerun"
        );

        let mut request = non_sensitive_request("enterprise.config.mode", "safe");
        let entry = db::create_config_entry_for_platform_with_actor(
            &pool,
            &request,
            Some("enterprise-test-actor"),
        )
        .await?;
        assert_eq!(entry.value.as_deref(), Some("safe"));
        assert_eq!(entry.version, 1);
        assert_eq!(entry.allowed_values, serde_json::json!(["safe", "strict"]));

        request.value = Some("invalid".to_owned());
        let error = db::create_config_entry_for_platform(&pool, &request)
            .await
            .expect_err("allowed_values must reject unknown values");
        assert_eq!(error.to_string(), "config_entry_value_not_allowed");

        let updated = db::update_config_entry_for_platform_with_actor(
            &pool,
            "enterprise.config.mode",
            &UpdateConfigEntryRequest {
                value: Some("strict".to_owned()),
                expected_version: Some(1),
                ..Default::default()
            },
            Some("enterprise-test-actor"),
        )
        .await?
        .expect("updated config entry must exist");
        assert_eq!(updated.value.as_deref(), Some("strict"));
        assert_eq!(updated.version, 2);
        let conflict = db::update_config_entry_for_platform(
            &pool,
            "enterprise.config.mode",
            &UpdateConfigEntryRequest {
                value: Some("safe".to_owned()),
                expected_version: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect_err("stale expected_version must conflict");
        assert_eq!(conflict.to_string(), "config_entry_version_conflict");

        let sensitive_error = db::create_config_entry_for_platform(
            &pool,
            &CreateConfigEntryRequest {
                key: "enterprise.config.secret.invalid".to_owned(),
                name: "Invalid secret".to_owned(),
                value: Some("do-not-store".to_owned()),
                description: None,
                enabled: None,
                mutable: None,
                sensitive: Some(true),
                secret_ref: Some("secret/enterprise/invalid".to_owned()),
                allowed_values: None,
            },
        )
        .await
        .expect_err("sensitive values must reject a naked value");
        assert_eq!(
            sensitive_error.to_string(),
            "config_entry_sensitive_value_forbidden"
        );

        let sensitive = db::create_config_entry_for_platform_with_actor(
            &pool,
            &CreateConfigEntryRequest {
                key: "enterprise.config.secret".to_owned(),
                name: "Enterprise secret".to_owned(),
                value: None,
                description: None,
                enabled: Some(true),
                mutable: Some(true),
                sensitive: Some(true),
                secret_ref: Some("secret/enterprise/config".to_owned()),
                allowed_values: None,
            },
            Some("enterprise-test-actor"),
        )
        .await?;
        assert!(sensitive.value.is_none());
        assert_eq!(
            sensitive.secret_ref.as_deref(),
            Some("secret/enterprise/config")
        );

        let mut global = pool.begin().await?;
        db::set_global_scope(&mut global).await?;
        let stored_value: Option<String> = sqlx::query_scalar(
            "SELECT value FROM config_entries WHERE key = 'enterprise.config.secret'",
        )
        .fetch_one(&mut *global)
        .await?;
        assert!(stored_value.is_none(), "sensitive value must not be stored");
        let audit_details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type LIKE 'config.%' AND actor = 'enterprise-test-actor'
             ORDER BY created_at",
        )
        .fetch_all(&mut *global)
        .await?;
        global.commit().await?;
        assert!(!audit_details.is_empty());
        assert!(audit_details.iter().all(|detail| {
            !detail.contains("do-not-store") && !detail.contains("secret/enterprise/config")
        }));

        let deactivated = db::deactivate_config_entry_for_platform_with_actor(
            &pool,
            "enterprise.config.mode",
            Some("enterprise-test-actor"),
        )
        .await?
        .expect("entry must exist before deactivation");
        assert!(!deactivated.enabled);
        assert!(
            !db::get_config_entry_for_platform(&pool, "enterprise.config.mode")
                .await?
                .expect("deactivated entries remain queryable")
                .enabled
        );
        let (deleted_rows, _) = db::list_config_entries_for_platform(
            &pool,
            &ConfigEntryListQuery {
                include_deleted: Some(true),
                ..Default::default()
            },
            50,
            0,
        )
        .await?;
        assert!(deleted_rows
            .iter()
            .any(|row| row.key == "enterprise.config.mode"));
        db::delete_config_entry_for_platform_with_actor(
            &pool,
            "enterprise.config.secret",
            Some("enterprise-test-actor"),
        )
        .await?
        .expect("secret entry must exist before soft delete");

        assert!(matches!(
            evaluate(OperationRequest {
                method: keylo::api_registry::HttpMethod::Get,
                path: "/v1/admin/config/entries",
                access_type: None,
                application_scope: Some("admin"),
                organization_id: None,
                permissions: &[],
            }),
            Err(OperationPdpError::AccessTypeRequired)
        ));
        assert!(matches!(
            evaluate(OperationRequest {
                method: keylo::api_registry::HttpMethod::Post,
                path: "/v1/admin/config/entries",
                access_type: Some(AccessType::PlatformAdmin),
                application_scope: Some("admin"),
                organization_id: None,
                permissions: &["platform.config.entries.read"],
            }),
            Err(OperationPdpError::PermissionRequired(_))
        ));
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
