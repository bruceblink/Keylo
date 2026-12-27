//! Seed a closed dictionary task matrix for a disposable browser database.

use anyhow::{anyhow, Result};
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

struct Seed<'a> {
    kind: &'a str,
    status: &'a str,
    error: Option<&'a str>,
    file_id: Option<&'a str>,
}

/// Seed completed rows so the service worker cannot change browser assertions.
pub(crate) async fn seed(pool: &PgPool, organization: &str, principal: &str) -> Result<()> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow!("cannot start dictionary health data setup"))?;
    db::set_tenant_context_for_organization(&mut tx, principal, organization)
        .await
        .map_err(|_| anyhow!("cannot set dictionary health organization scope"))?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(organization)
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow!("cannot set dictionary health query scope"))?;
    let actor: String = sqlx::query_scalar("SELECT ref_id FROM principals WHERE id = $1")
        .bind(principal)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow!("cannot read synthetic administrator identity"))?;
    let file = file(&mut tx, organization).await?;
    let created_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT clock_timestamp() - INTERVAL '1 hour'")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| anyhow!("cannot read dictionary task fixture time"))?;

    for row in [
        Seed {
            kind: "dictionary_csv_export",
            status: "succeeded",
            error: None,
            file_id: None,
        },
        Seed {
            kind: "dictionary_csv_export",
            status: "failed",
            error: Some("source_changed"),
            file_id: None,
        },
        Seed {
            kind: "dictionary_csv_export",
            status: "cancelled",
            error: None,
            file_id: None,
        },
        Seed {
            kind: "dictionary_csv_import",
            status: "failed",
            error: Some("invalid_import_file"),
            file_id: Some(&file),
        },
    ] {
        insert_job(&mut tx, organization, &actor, principal, created_at, row).await?;
    }
    tx.commit()
        .await
        .map_err(|_| anyhow!("cannot finish dictionary health data setup"))
}

async fn file(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization: &str,
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO console_files
         (id, tenant_id, organization_id, name, media_type, size_bytes, content)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, 'health.csv', 'text/csv', 1, $3)",
    )
    .bind(&id)
    .bind(organization)
    .bind(b"x".as_slice())
    .execute(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot seed dictionary health file reference"))?;
    Ok(id)
}

async fn insert_job(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization: &str,
    actor: &str,
    principal: &str,
    created_at: chrono::DateTime<chrono::Utc>,
    row: Seed<'_>,
) -> Result<()> {
    let id = Uuid::new_v4().to_string();
    let attempt_count = i32::from(!matches!(row.status, "queued" | "cancelled"));
    let content: Option<&[u8]> =
        (row.status == "succeeded" && row.kind == "dictionary_csv_export").then_some(b"x");
    sqlx::query(
        "INSERT INTO console_dictionary_jobs
         (id, tenant_id, organization_id, actor_id, principal_id, dictionary_code,
          source_version, status, attempt_count, content, error_code, kind,
          file_id, created_at, updated_at)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, 'browser_health',
                 1, $5, $6, $7, $8, $9, $10, $11, $11)",
    )
    .bind(id)
    .bind(organization)
    .bind(actor)
    .bind(principal)
    .bind(row.status)
    .bind(attempt_count)
    .bind(content)
    .bind(row.error)
    .bind(row.kind)
    .bind(row.file_id)
    .bind(created_at)
    .execute(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot seed dictionary health task status"))?;
    Ok(())
}
