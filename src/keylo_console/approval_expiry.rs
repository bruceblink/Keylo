//! Expire pending organization approvals and record the outcome atomically.

use super::{
    approval_store,
    business_write::{self, BusinessEvent},
    operations::{self, Claim, OperationContext, StoredResponse},
};
use crate::db;
use anyhow::{ensure, Result};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use uuid::Uuid;

pub(super) const SYSTEM_ACTOR: &str = "keylo-console-approval-expiry";

/// Process at most one pending request. Concurrent workers skip locked rows.
pub async fn run_once(pool: &PgPool) -> Result<bool> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("SELECT set_config('keylo.console_approval_worker', 'on', true)")
        .execute(&mut *tx)
        .await?;
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT id, tenant_id, organization_id, revision FROM console_approval_requests
         WHERE state = 'pending' AND expires_at <= clock_timestamp()
         ORDER BY expires_at, id FOR UPDATE SKIP LOCKED LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, tenant, org, revision)) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    // Scope is taken from the locked database row, and applies only to this transaction.
    sqlx::query(
        "SELECT set_config('keylo.console_approval_worker', 'off', true),
        set_config('keylo.scope', 'tenant', true), set_config('keylo.tenant_id', $1, true),
        set_config('keylo.console_organization_id', $2, true)",
    )
    .bind(&tenant)
    .bind(&org)
    .execute(&mut *tx)
    .await?;
    let operation = Uuid::new_v4();
    let key = operation.simple().to_string();
    let request_id = operation.to_string();
    let fingerprint = hex::encode(Sha256::digest(format!("approval.expire:{id}:{revision}")));
    let ctx = OperationContext {
        operation_id: &key,
        organization_id: Some(&org),
        actor_id: SYSTEM_ACTOR,
        permission: "organization.approvals.review",
        fingerprint: &fingerprint,
    };
    ensure!(
        matches!(operations::claim(&mut tx, &ctx).await?, Claim::New),
        "could not reserve expiry operation"
    );
    let request = approval_store::request(&mut tx, &org, &id, false)
        .await?
        .ok_or_else(|| anyhow::anyhow!("locked approval was not found"))?;
    let changed = approval_store::transition(
        &mut tx,
        &org,
        &request,
        "expired",
        "not_started",
        None,
        None,
    )
    .await?;
    ensure!(changed.is_some(), "approval expiry was not applied");
    let event = BusinessEvent {
        action: "approval.expire",
        target_type: "approval",
        target_id: &id,
        request_id: &request_id,
    };
    let response = StoredResponse {
        status: 200,
        body: json!({"id": id, "status": "expired"}),
        etag: None,
    };
    business_write::finish(&mut tx, &ctx, &event, &response).await?;
    tx.commit().await?;
    tracing::info!(approval_id = %id, "Console approval expired");
    Ok(true)
}

/// Stop promptly on shutdown. An interrupted transaction is rolled back by SQLx.
pub async fn run(pool: Arc<PgPool>, mut shutdown: watch::Receiver<bool>) {
    tracing::info!("Console approval expiry worker started");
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
            Err(_) => tracing::warn!("Console approval expiry worker could not process a request"),
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
    tracing::info!("Console approval expiry worker stopped");
}
