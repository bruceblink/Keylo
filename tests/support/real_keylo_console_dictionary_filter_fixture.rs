//! Stable dictionary and job rows for the opt-in browser filter scenario.

use anyhow::{anyhow, Result};
use keylo::db;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Seed only the explicitly selected disposable browser test database.
pub(crate) async fn seed(pool: &PgPool, organization: &str, principal: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    for number in 1..=21 {
        let code = format!("filter_match_{number:02}");
        let name = format!("Filter Match {number:02}");
        sqlx::query(
            "INSERT INTO console_dictionaries (scope_type, scope_id, code, name, enabled, is_public)
             VALUES ('platform', '', $1, $2, true, true)",
        )
        .bind(code)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO console_dictionaries (scope_type, scope_id, code, name, enabled, is_public)
         VALUES ('platform', '', 'filter_other', 'Filter Other', false, false)",
    )
    .execute(&mut *tx)
    .await?;
    db::set_tenant_context_for_organization(&mut tx, principal, organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    let actor: String = sqlx::query_scalar("SELECT ref_id FROM principals WHERE id = $1")
        .bind(principal)
        .fetch_one(&mut *tx)
        .await?;
    for number in 1..=21 {
        let code = format!("filter_match_{number:02}");
        let name = format!("Filter Match {number:02}");
        insert_dictionary(&mut tx, organization, &code, &name, true).await?;
        insert_job(
            &mut tx,
            organization,
            &actor,
            principal,
            &code,
            ("dictionary_csv_export", "succeeded", None),
        )
        .await?;
    }
    insert_dictionary(&mut tx, organization, "filter_other", "Filter Other", false).await?;
    insert_job(
        &mut tx,
        organization,
        &actor,
        principal,
        "filter_other",
        ("dictionary_csv_export", "cancelled", None),
    )
    .await?;
    let file = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO console_files (id, tenant_id, organization_id, name, media_type, size_bytes, content)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, 'filter.csv', 'text/csv', 1, $3)",
    )
    .bind(&file)
    .bind(organization)
    .bind(b"x".as_slice())
    .execute(&mut *tx)
    .await?;
    insert_job(
        &mut tx,
        organization,
        &actor,
        principal,
        "filter_other",
        ("dictionary_csv_import", "failed", Some(&file)),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn insert_dictionary(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    code: &str,
    name: &str,
    enabled: bool,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO console_dictionaries
         (scope_type, scope_id, tenant_id, code, name, enabled, is_public)
         VALUES ('organization', $1, current_setting('keylo.tenant_id'), $2, $3, $4, $4)",
    )
    .bind(organization)
    .bind(code)
    .bind(name)
    .bind(enabled)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn insert_job(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    actor: &str,
    principal: &str,
    code: &str,
    (kind, status, file): (&str, &str, Option<&str>),
) -> Result<()> {
    let id = Uuid::new_v4().to_string();
    let succeeded = status == "succeeded";
    let failed = status == "failed";
    let content: Option<&[u8]> = succeeded.then_some(b"csv");
    sqlx::query(
        "INSERT INTO console_dictionary_jobs
         (id, tenant_id, organization_id, actor_id, principal_id, dictionary_code,
          source_version, kind, status, attempt_count, content, error_code, file_id)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, 1, $6, $7, $8, $9, $10, $11)",
    )
    .bind(id)
    .bind(organization)
    .bind(actor)
    .bind(principal)
    .bind(code)
    .bind(kind)
    .bind(status)
    .bind(i32::from(succeeded || failed))
    .bind(content)
    .bind(failed.then_some("source_changed"))
    .bind(file)
    .execute(&mut **tx)
    .await
    .map_err(|_| anyhow!("cannot seed synthetic dictionary task"))?;
    Ok(())
}
