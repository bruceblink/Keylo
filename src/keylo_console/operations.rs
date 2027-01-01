//! Persist operation results in the same transaction as the business change.
//!
//! Keys remain reserved after expiry. The global unique key detects collisions
//! without exposing rows belonging to another organization or actor.

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sqlx::{FromRow, Postgres, Transaction};

pub(super) struct OperationContext<'a> {
    pub operation_id: &'a str,
    pub organization_id: Option<&'a str>,
    pub actor_id: &'a str,
    pub permission: &'a str,
    pub fingerprint: &'a str,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct StoredResponse {
    pub status: u16,
    pub body: Value,
    pub etag: Option<String>,
}

pub(super) enum Claim {
    New,
    Replay(StoredResponse),
    Conflict,
    Processing,
    Expired,
}

#[derive(FromRow)]
pub(super) struct OperationRow {
    pub operation_id: String,
    pub permission: String,
    pub fingerprint: String,
    pub status: String,
    response_status: Option<i16>,
    response_body: Option<Value>,
    response_etag: Option<String>,
    resource_id: Option<String>,
    pub audit_event_id: Option<String>,
    pub expired: bool,
}

#[derive(FromRow)]
pub(super) struct OperationLocation {
    pub organization_id: Option<String>,
    pub permission: String,
}

/// Locate only the current actor's key under global scope. The caller must
/// reauthorize the returned scope before reading the receipt.
pub(super) async fn locate(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: &str,
    actor_id: &str,
) -> Result<Option<OperationLocation>> {
    Ok(sqlx::query_as(
        "SELECT organization_id, permission FROM console_organization_operations
         WHERE operation_id = $1 AND actor_id = $2 AND current_setting('keylo.scope', true) = 'global'",
    )
    .bind(operation_id)
    .bind(actor_id)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(super) fn valid_operation_key(key: &str) -> bool {
    (16..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Read only an actor's operation in the authorized scope.
pub(super) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: &str,
    organization_id: Option<&str>,
    actor_id: &str,
) -> Result<Option<OperationRow>> {
    Ok(sqlx::query_as(
        "SELECT operation_id, permission, fingerprint, status, response_status,
                response_body, response_etag, resource_id, audit_event_id,
                expires_at <= clock_timestamp() AS expired
         FROM console_organization_operations
         WHERE operation_id = $1 AND organization_id IS NOT DISTINCT FROM $2 AND actor_id = $3
           AND (tenant_id = current_setting('keylo.tenant_id', true)
                OR (organization_id IS NULL AND tenant_id IS NULL
                    AND current_setting('keylo.scope', true) = 'global'))",
    )
    .bind(operation_id)
    .bind(organization_id)
    .bind(actor_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Claim before changing business data. Use READ COMMITTED so a conflicting
/// insert can wait for its owner and then read the committed result.
pub(super) async fn claim(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
) -> Result<Claim> {
    let inserted = sqlx::query(
        "INSERT INTO console_organization_operations
            (operation_id, tenant_id, organization_id, actor_id, permission, fingerprint)
         VALUES ($1, CASE WHEN $2::text IS NULL THEN NULL ELSE current_setting('keylo.tenant_id') END,
                 $2, $3, $4, $5)
         ON CONFLICT (operation_id) DO NOTHING",
    )
    .bind(ctx.operation_id)
    .bind(ctx.organization_id)
    .bind(ctx.actor_id)
    .bind(ctx.permission)
    .bind(ctx.fingerprint)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 1 {
        return Ok(Claim::New);
    }
    let Some(row) = read(tx, ctx.operation_id, ctx.organization_id, ctx.actor_id).await? else {
        return Ok(Claim::Conflict);
    };
    if row.permission != ctx.permission || row.fingerprint != ctx.fingerprint {
        return Ok(Claim::Conflict);
    }
    if row.expired {
        return Ok(Claim::Expired);
    }
    if row.status == "processing" {
        return Ok(Claim::Processing);
    }
    Ok(Claim::Replay(StoredResponse {
        status: row
            .response_status
            .context("operation response status missing")? as u16,
        body: row
            .response_body
            .context("operation response body missing")?,
        etag: row.response_etag,
    }))
}

/// Complete an operation only after its audit record has been inserted.
pub(super) async fn complete(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    resource_id: &str,
    audit_event_id: &str,
    response: &StoredResponse,
) -> Result<()> {
    let updated = sqlx::query(
        "UPDATE console_organization_operations
         SET status = 'completed', resource_id = $5, audit_event_id = $6,
             response_status = $7, response_body = $8, response_etag = $9
         WHERE operation_id = $1 AND organization_id IS NOT DISTINCT FROM $2 AND actor_id = $3
           AND fingerprint = $4 AND status = 'processing'
           AND (tenant_id = current_setting('keylo.tenant_id', true)
                OR (organization_id IS NULL AND tenant_id IS NULL
                    AND current_setting('keylo.scope', true) = 'global'))",
    )
    .bind(ctx.operation_id)
    .bind(ctx.organization_id)
    .bind(ctx.actor_id)
    .bind(ctx.fingerprint)
    .bind(resource_id)
    .bind(audit_event_id)
    .bind(i16::try_from(response.status)?)
    .bind(&response.body)
    .bind(&response.etag)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    ensure!(updated == 1, "operation was not processing");
    Ok(())
}

/// Store a business failure after authorization and input validation.
pub(super) async fn fail(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    audit_event_id: &str,
    response: &StoredResponse,
) -> Result<()> {
    let updated = sqlx::query(
        "UPDATE console_organization_operations
         SET status = 'failed', audit_event_id = $5, response_status = $6,
             response_body = $7, response_etag = $8
         WHERE operation_id = $1 AND organization_id IS NOT DISTINCT FROM $2 AND actor_id = $3
           AND fingerprint = $4 AND status = 'processing'
           AND (tenant_id = current_setting('keylo.tenant_id', true)
                OR (organization_id IS NULL AND tenant_id IS NULL
                    AND current_setting('keylo.scope', true) = 'global'))",
    )
    .bind(ctx.operation_id)
    .bind(ctx.organization_id)
    .bind(ctx.actor_id)
    .bind(ctx.fingerprint)
    .bind(audit_event_id)
    .bind(i16::try_from(response.status)?)
    .bind(&response.body)
    .bind(&response.etag)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    ensure!(updated == 1, "operation was not processing");
    Ok(())
}

fn receipt(
    id: &str,
    status: &str,
    resource: Option<&str>,
    audit: Option<&str>,
    error: Option<Value>,
) -> Result<Value> {
    match status {
        "processing" => Ok(json!({"operation_id": id, "status": status})),
        "completed" => Ok(json!({
            "operation_id": id, "status": status,
            "resource_id": resource.context("operation resource missing")?,
            "audit_event_id": audit.context("operation audit event missing")?
        })),
        "failed" => Ok(json!({
            "operation_id": id, "status": status,
            "error": error.context("operation error missing")?
        })),
        _ => anyhow::bail!("unknown operation status"),
    }
}

impl OperationRow {
    pub fn receipt(self) -> Result<Value> {
        let delivery =
            if self.status == "completed" && self.permission == "organization.invitations.create" {
                let status = self
                    .response_body
                    .as_ref()
                    .and_then(|body| body["delivery_status"].as_str());
                Some(match status {
                    Some(value @ ("sent" | "failed")) => value.to_owned(),
                    _ => anyhow::bail!("invitation delivery status missing"),
                })
            } else {
                None
            };
        let mut result = receipt(
            &self.operation_id,
            &self.status,
            self.resource_id.as_deref(),
            self.audit_event_id.as_deref(),
            if self.status == "failed" {
                self.response_body
            } else {
                None
            },
        )?;
        if let Some(delivery) = delivery {
            result["delivery_status"] = Value::String(delivery);
        }
        Ok(result)
    }
}

#[cfg(test)]
#[path = "operations_tests.rs"]
mod tests;
