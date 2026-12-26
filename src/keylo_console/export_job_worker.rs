//! Process organization dictionary exports and recover expired claims.

use super::{
    business_write::BusinessScope,
    dictionary, export_csv,
    export_job_claim::{self as claims, Claim, JobClaim},
    sessions,
};
use crate::db;
use anyhow::Result;
use sqlx::{PgPool, Postgres, Transaction};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

/// Process at most one job. A failed transaction leaves the claim for recovery.
pub async fn run_once(pool: &PgPool) -> Result<bool> {
    match claims::claim(pool).await? {
        None => Ok(false),
        Some(Claim::Exhausted) => {
            tracing::warn!("Console export job exhausted its processing attempts");
            Ok(true)
        }
        Some(Claim::Work(claim)) => process(pool, &claim).await,
    }
}

/// Stop an in-flight transaction on shutdown. Its claim can be recovered later.
pub async fn run(pool: Arc<PgPool>, mut shutdown: watch::Receiver<bool>) {
    tracing::info!("Console export worker started");
    loop {
        if *shutdown.borrow() {
            break;
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            result = run_once(&pool) => result,
        };
        match result {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => log_failure(&error),
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
    tracing::info!("Console export worker stopped");
}

/// Report database error codes without recording query contents or connection details.
fn log_failure(error: &anyhow::Error) {
    if let Some(sqlx::Error::Database(database)) = error.downcast_ref::<sqlx::Error>() {
        tracing::warn!(
            sqlstate = database.code().as_deref().unwrap_or("unknown"),
            "Console export worker database operation failed"
        );
    } else {
        tracing::warn!("Console export worker could not process a job");
    }
}

async fn process(pool: &PgPool, claim: &JobClaim) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::raw_sql("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '25s'")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("SELECT set_config('keylo.console_export_worker', 'off', true)")
        .execute(&mut *tx)
        .await?;
    if !authorize(&mut tx, claim).await? {
        let changed = fail(&mut tx, claim, "permission_denied").await?;
        tx.commit().await?;
        return Ok(changed);
    }
    let dictionary = dictionary::load(
        &mut tx,
        BusinessScope::Organization(&claim.organization),
        &claim.code,
    )
    .await?;
    let Some(dictionary) = dictionary.filter(|row| row.version == claim.version) else {
        let changed = fail(&mut tx, claim, "source_changed").await?;
        tx.commit().await?;
        return Ok(changed);
    };
    let content = export_csv::encode(&dictionary.into_dictionary());
    let published = claims::finish(&mut tx, claim, Some(&content), None).await?;
    tx.commit().await?;
    if published {
        tracing::info!(job_id = %claim.id, attempt = claim.attempt, "Console export completed");
    }
    Ok(published)
}

/// Recheck the requester and current permissions without retaining a browser token.
async fn authorize(tx: &mut Transaction<'_, Postgres>, claim: &JobClaim) -> Result<bool> {
    let organization: Option<String> = sqlx::query_scalar(
        "SELECT o.id FROM organizations o JOIN tenants t ON t.id = o.tenant_id
         WHERE o.id = $1 AND o.tenant_id = $2 AND o.status = 'active' AND t.status = 'active'
         FOR NO KEY UPDATE OF o",
    )
    .bind(&claim.organization)
    .bind(&claim.tenant)
    .fetch_optional(&mut **tx)
    .await?;
    if organization.is_none() {
        return Ok(false);
    }
    let Some(account) = sessions::lock_account(tx, &claim.actor).await? else {
        return Ok(false);
    };
    if account.principal_id != claim.principal {
        return Ok(false);
    }
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_memberships
         WHERE organization_id = $1 AND principal_id = $2 AND status = 'active')",
    )
    .bind(&claim.organization)
    .bind(&claim.principal)
    .fetch_one(&mut **tx)
    .await?;
    if !member {
        return Ok(false);
    }
    db::set_tenant_context_for_organization(tx, &claim.principal, &claim.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&claim.organization)
        .execute(&mut **tx)
        .await?;
    let permissions =
        sessions::organization_permissions(tx, &claim.principal, &claim.organization).await?;
    Ok([
        "organization.dictionaries.read",
        "organization.dictionaries.export",
    ]
    .iter()
    .all(|permission| permissions.iter().any(|value| value == permission)))
}

/// Record a denial using the worker scope even if the organization is no longer active.
async fn fail(tx: &mut Transaction<'_, Postgres>, claim: &JobClaim, code: &str) -> Result<bool> {
    claims::worker_scope(tx).await?;
    let changed = claims::finish(tx, claim, None, Some(code)).await?;
    if changed {
        tracing::warn!(job_id = %claim.id, attempt = claim.attempt, reason = code, "Console export failed");
    }
    Ok(changed)
}
