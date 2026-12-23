//! Enterprise backup and restore acceptance against a fresh PostgreSQL 17 service.
//!
//! The repository does not ship a production backup command. This test uses
//! PostgreSQL's isolated `CREATE DATABASE ... TEMPLATE ...` snapshot path as a
//! restore-equivalent. It verifies that Enterprise rows and file bytes survive a
//! database-level restore and that a failed restore preflight leaves an
//! existing target untouched. Production backup scheduling, external object
//! storage and multi-node recovery remain deployment responsibilities.

use anyhow::Context;
use keylo::db;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn owned_database_name(name: &str) -> &str {
    let suffix = name
        .strip_prefix("keylo_enterprise_backup_")
        .expect("only generated Enterprise backup databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    name
}

fn owned_role_name(name: &str) -> &str {
    let suffix = name
        .strip_prefix("enterprise_backup_runtime_")
        .expect("only generated Enterprise backup roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    name
}

async fn create_database(pool: &PgPool, database_name: &str) -> anyhow::Result<()> {
    owned_database_name(database_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn create_database_from_template(
    pool: &PgPool,
    database_name: &str,
    template_name: &str,
) -> anyhow::Result<()> {
    owned_database_name(database_name);
    owned_database_name(template_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\" TEMPLATE \"{template_name}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn drop_database(pool: &PgPool, database_name: &str) -> anyhow::Result<()> {
    owned_database_name(database_name);
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(pool)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn drop_role(pool: &PgPool, role_name: &str) -> anyhow::Result<()> {
    owned_role_name(role_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role_name}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn global_transaction(pool: &PgPool) -> anyhow::Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

async fn insert_enterprise_rows(pool: &PgPool) -> anyhow::Result<(String, String, String, String)> {
    let user = db::create_user(
        pool,
        &format!("enterprise-backup-user-{}", Uuid::new_v4()),
        &format!("enterprise-backup-{}@example.test", Uuid::new_v4()),
        Some("K7Backup#123"),
    )
    .await?;
    let organization_id = "org-internal";
    let tenant_id: String = sqlx::query_scalar(
        "SELECT tenant_id FROM organizations WHERE id = $1 AND status = 'active'",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await?;
    let department_id = Uuid::new_v4().to_string();
    let post_id = Uuid::new_v4().to_string();
    let notice_id = Uuid::new_v4().to_string();
    let dictionary_type_id = Uuid::new_v4().to_string();
    let dictionary_data_id = Uuid::new_v4().to_string();
    let file_id = Uuid::new_v4().to_string();
    let content = b"Enterprise backup restore bytes";
    let digest = hex::encode(Sha256::digest(content));
    let mut transaction = global_transaction(pool).await?;
    sqlx::query(
        "INSERT INTO departments
            (id, tenant_id, organization_id, code, name, active, sort_order)
         VALUES ($1, $2, $3, $4, $5, TRUE, 10)",
    )
    .bind(&department_id)
    .bind(&tenant_id)
    .bind(organization_id)
    .bind("enterprise-backup-department")
    .bind("Enterprise Backup Department")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO posts
            (id, tenant_id, organization_id, code, name, active, sort_order)
         VALUES ($1, $2, $3, $4, $5, TRUE, 20)",
    )
    .bind(&post_id)
    .bind(&tenant_id)
    .bind(organization_id)
    .bind("enterprise-backup-post")
    .bind("Enterprise Backup Post")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO dictionary_types
            (id, code, name, label, status, enabled)
         VALUES ($1, $2, $3, $4, 'active', TRUE)",
    )
    .bind(&dictionary_type_id)
    .bind("enterprise_backup_type")
    .bind("Enterprise Backup Type")
    .bind("Enterprise Backup Type")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO dictionary_data
            (id, dictionary_type_id, code, name, label, value, enabled, status)
         VALUES ($1, $2, $3, $4, $5, $6, TRUE, 'active')",
    )
    .bind(&dictionary_data_id)
    .bind(&dictionary_type_id)
    .bind("enterprise_backup_value")
    .bind("Enterprise Backup Value")
    .bind("Enterprise Backup Value")
    .bind("backup-safe")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO config_entries
            (key, name, value, description, enabled, mutable, sensitive, allowed_values)
         VALUES ($1, $2, $3, $4, TRUE, TRUE, FALSE, '[]'::jsonb)",
    )
    .bind("enterprise.backup.restore")
    .bind("Enterprise Backup Restore")
    .bind("enabled")
    .bind("Enterprise backup manifest fixture")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO notices
            (id, title, content, status, publish_at, created_by, updated_by)
         VALUES ($1, $2, $3, 'published', NOW(), $4, $4)",
    )
    .bind(&notice_id)
    .bind("Enterprise Backup Notice")
    .bind("Enterprise backup content")
    .bind(&user.id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO user_notifications (notice_id, user_id)
         VALUES ($1, $2)",
    )
    .bind(&notice_id)
    .bind(&user.id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO platform_files
            (id, file_name, content_type, size_bytes, sha256, content, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&file_id)
    .bind("enterprise-backup.txt")
    .bind("text/plain")
    .bind(content.len() as i64)
    .bind(&digest)
    .bind(content.as_slice())
    .bind(&user.id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    db::create_audit_log_in_global_scope(
        pool,
        "enterprise.backup.restore.fixture",
        Some(&user.id),
        Some("manifest=enterprise-backup;file_sha256=recorded"),
    )
    .await?;
    Ok((user.id, notice_id, file_id, digest))
}

async fn table_count(pool: &PgPool, table: &str) -> anyhow::Result<i64> {
    let mut transaction = global_transaction(pool).await?;
    let query = format!("SELECT COUNT(*) FROM {table}");
    let count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(query))
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(count)
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn enterprise_database_snapshot_restore_preserves_key_tables_files_and_acl(
) -> anyhow::Result<()> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    let source_name = format!("keylo_enterprise_backup_{}", Uuid::new_v4().simple());
    let restored_name = format!("keylo_enterprise_backup_{}", Uuid::new_v4().simple());
    let guard_name = format!("keylo_enterprise_backup_{}", Uuid::new_v4().simple());
    let runtime_role = format!("enterprise_backup_runtime_{}", Uuid::new_v4().simple());
    create_database(&maintenance, &source_name).await?;
    let source_url = database_url_for_name(&configured_url, &source_name)?;
    let source = db::init_db_pool(&source_url).await?;
    let result = async {
        db::run_migrations(&source).await?;
        db::run_migrations(&source)
            .await
            .context("source migrations must be replayable")?;
        let (user_id, notice_id, file_id, file_digest) = insert_enterprise_rows(&source).await?;
        let manifest = json!({
            "schema_version": 1,
            "tables": {
                "users": table_count(&source, "users").await?,
                "departments": table_count(&source, "departments").await?,
                "posts": table_count(&source, "posts").await?,
                "dictionary_types": table_count(&source, "dictionary_types").await?,
                "dictionary_data": table_count(&source, "dictionary_data").await?,
                "config_entries": table_count(&source, "config_entries").await?,
                "notices": table_count(&source, "notices").await?,
                "user_notifications": table_count(&source, "user_notifications").await?,
                "platform_files": table_count(&source, "platform_files").await?,
            },
            "file": {"id": file_id, "sha256": file_digest},
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = hex::encode(Sha256::digest(&manifest_bytes));
        assert_eq!(manifest_digest.len(), 64);
        assert!(!manifest_bytes
            .windows(b"K7Backup#123".len())
            .any(|window| window == b"K7Backup#123"));
        source.close().await;

        create_database_from_template(&maintenance, &restored_name, &source_name).await?;
        let restored_url = database_url_for_name(&configured_url, &restored_name)?;
        let restored = db::init_db_pool(&restored_url).await?;
        assert!(db::migration_status(&restored).await?.current);
        for (name, expected) in [
            ("platform_files", "platform_files"),
            ("notices", "notices"),
            ("user_notifications", "user_notifications"),
            ("config_entries", "config_entries"),
            ("dictionary_types", "dictionary_types"),
            ("dictionary_data", "dictionary_data"),
            ("departments", "departments"),
            ("posts", "posts"),
        ] {
            assert_eq!(
                table_count(&restored, name).await?,
                manifest["tables"][expected]
                    .as_i64()
                    .expect("manifest table count")
            );
        }
        let restored_file =
            sqlx::query("SELECT sha256, size_bytes, content FROM platform_files WHERE id = $1")
                .bind(&file_id)
                .fetch_one(&restored)
                .await?;
        assert_eq!(restored_file.get::<String, _>("sha256"), file_digest);
        assert_eq!(
            restored_file.get::<i64, _>("size_bytes"),
            b"Enterprise backup restore bytes".len() as i64
        );
        assert_eq!(
            restored_file.get::<Vec<u8>, _>("content"),
            b"Enterprise backup restore bytes"
        );
        let notification_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM user_notifications
                 WHERE notice_id = $1 AND user_id = $2
             )",
        )
        .bind(&notice_id)
        .bind(&user_id)
        .fetch_one(&restored)
        .await?;
        assert!(notification_exists);
        let audit_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM audit_logs
                 WHERE event_type = 'enterprise.backup.restore.fixture'
             )",
        )
        .fetch_one(&restored)
        .await?;
        assert!(audit_exists);
        let (rls_enabled, rls_forced): (bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity
             FROM pg_class
             WHERE oid = 'public.platform_files'::regclass",
        )
        .fetch_one(&restored)
        .await?;
        assert!(rls_enabled && rls_forced);
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{runtime_role}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;
             GRANT USAGE ON SCHEMA public TO \"{runtime_role}\";
             GRANT SELECT ON public.platform_files TO \"{runtime_role}\";"
        )))
        .execute(&restored)
        .await?;
        let mut no_scope = restored.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{runtime_role}\""
        )))
        .execute(&mut *no_scope)
        .await?;
        let hidden: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM platform_files")
            .fetch_one(&mut *no_scope)
            .await?;
        assert_eq!(
            hidden, 0,
            "restored RLS must hide global rows without scope"
        );
        no_scope.rollback().await?;
        restored.close().await;
        drop_database(&maintenance, &restored_name).await?;
        drop_role(&maintenance, &runtime_role).await?;

        create_database(&maintenance, &guard_name).await?;
        let guard_url = database_url_for_name(&configured_url, &guard_name)?;
        let guard = db::init_db_pool(&guard_url).await?;
        sqlx::query("CREATE TABLE restore_guard (marker TEXT NOT NULL)")
            .execute(&guard)
            .await?;
        sqlx::query("INSERT INTO restore_guard (marker) VALUES ('untouched')")
            .execute(&guard)
            .await?;
        guard.close().await;
        let preflight_error =
            create_database_from_template(&maintenance, &guard_name, &source_name)
                .await
                .expect_err("restore into an existing database must fail before mutation");
        assert!(preflight_error.to_string().contains("already exists"));
        let guard = db::init_db_pool(&guard_url).await?;
        let marker: String = sqlx::query_scalar("SELECT marker FROM restore_guard")
            .fetch_one(&guard)
            .await?;
        assert_eq!(marker, "untouched");
        guard.close().await;
        drop_database(&maintenance, &guard_name).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if !source.is_closed() {
        source.close().await;
    }
    let _ = drop_database(&maintenance, &restored_name).await;
    let _ = drop_database(&maintenance, &guard_name).await;
    let _ = drop_role(&maintenance, &runtime_role).await;
    let _ = drop_database(&maintenance, &source_name).await;
    maintenance.close().await;
    result
}
