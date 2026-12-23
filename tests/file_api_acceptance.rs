//! Enterprise platform file import/export acceptance.
//!
//! The test uses a disposable PostgreSQL 17 database.  The file content is
//! stored in PostgreSQL, so a database backup includes the imported object.

use anyhow::Context;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use keylo::db;
use keylo::models::PlatformFileListQuery;
use sha2::Digest;
use sqlx::PgPool;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_file_")
        .expect("only generated Enterprise databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_generated_role_name(name: &str) {
    let suffix = name
        .strip_prefix("enterprise_file_runtime_")
        .expect("only generated Enterprise roles may be modified");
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

async fn drop_role(maintenance_url: &str, role_name: &str) -> anyhow::Result<()> {
    assert_generated_role_name(role_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role_name}\""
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
    let database_name = format!("keylo_enterprise_file_{}", uuid::Uuid::new_v4().simple());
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

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn platform_files_cover_import_export_acl_integrity_and_soft_delete() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let runtime_role = format!("enterprise_file_runtime_{}", uuid::Uuid::new_v4().simple());
    assert_generated_role_name(&runtime_role);
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("migration rerun must be idempotent")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261223150000_add_platform_files.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("file migration body must be safe to rerun")?;

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{runtime_role}\" NOSUPERUSER NOBYPASSRLS NOINHERIT;
             GRANT USAGE ON SCHEMA public TO \"{runtime_role}\";
             GRANT SELECT, INSERT, UPDATE, DELETE ON public.platform_files TO \"{runtime_role}\";
             GRANT SELECT, INSERT ON public.audit_logs TO \"{runtime_role}\";"
        )))
        .execute(&pool)
        .await
        .context("runtime role must receive file DML privileges")?;

        let mut no_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{runtime_role}\""
        )))
        .execute(&mut *no_scope)
        .await?;
        let no_scope_count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM platform_files")
            .fetch_one(&mut *no_scope)
            .await
            .context("missing scope read must complete under the RLS filter")?;
        assert_eq!(
            no_scope_count, 0,
            "missing scope must hide global file rows"
        );
        let no_scope_write = sqlx::query(
            "INSERT INTO platform_files (
                 id, file_name, content_type, size_bytes, sha256, content
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind("enterprise-file-rls-no-scope")
        .bind("probe.txt")
        .bind("text/plain")
        .bind(4_i64)
        .bind("0000000000000000000000000000000000000000000000000000000000000000")
        .bind(b"test".as_slice())
        .execute(&mut *no_scope)
        .await
        .expect_err("missing scope must reject platform file writes");
        assert!(no_scope_write.to_string().contains("row-level security"));
        no_scope.rollback().await?;

        let mut global_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{runtime_role}\""
        )))
        .execute(&mut *global_scope)
        .await?;
        db::set_global_scope(&mut global_scope).await?;
        sqlx::query(
            "INSERT INTO platform_files (
                 id, file_name, content_type, size_bytes, sha256, content
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind("enterprise-file-rls-probe")
        .bind("probe.txt")
        .bind("text/plain")
        .bind(4_i64)
        .bind("0000000000000000000000000000000000000000000000000000000000000000")
        .bind(b"test".as_slice())
        .execute(&mut *global_scope)
        .await
        .context("explicit global scope must allow platform file writes")?;
        let visible: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM platform_files")
            .fetch_one(&mut *global_scope)
            .await?;
        assert_eq!(visible, 1);
        global_scope.rollback().await?;

        let content = b"Enterprise import/export content";
        let digest = hex::encode(sha2::Sha256::digest(content));
        let file = db::create_platform_file(
            &pool,
            "tenant-export.json",
            "application/json",
            content,
            &digest,
            Some("enterprise-file-actor"),
        )
        .await?;
        assert_eq!(file.size_bytes, content.len() as i64);
        assert_eq!(file.sha256, digest);

        let (listed, has_more) =
            db::list_platform_files(&pool, &PlatformFileListQuery::default(), 50, 0).await?;
        assert!(!has_more);
        assert_eq!(listed.iter().filter(|item| item.id == file.id).count(), 1);

        let (metadata, exported) = db::get_platform_file_content(&pool, &file.id)
            .await?
            .expect("active file must be downloadable");
        assert_eq!(metadata.id, file.id);
        assert_eq!(exported, content);
        assert_eq!(BASE64.encode(&exported), BASE64.encode(content));

        let audit_details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type = 'platform.file.created' AND actor = 'enterprise-file-actor'",
        )
        .fetch_all(&pool)
        .await?;
        assert_eq!(audit_details.len(), 1);
        assert!(audit_details[0].contains(&file.id));
        assert!(!audit_details[0].contains("Enterprise import/export content"));

        db::delete_platform_file(&pool, &file.id, Some("enterprise-file-actor"))
            .await?
            .expect("active file must be deletable");
        assert!(db::get_platform_file(&pool, &file.id).await?.is_none());
        assert!(db::get_platform_file_content(&pool, &file.id)
            .await?
            .is_none());
        assert!(
            db::delete_platform_file(&pool, &file.id, Some("enterprise-file-actor"))
                .await?
                .is_none()
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    drop_role(&maintenance_url, &runtime_role).await?;
    result
}
