//! Revoke upstream OIDC state inside the transaction changing its trust settings.

use anyhow::Result;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(crate) async fn invalidate(
    tx: &mut Transaction<'_, Postgres>,
    source_id: &str,
    actor: Option<&str>,
    reason: &str,
    event: &str,
) -> Result<()> {
    let provider = format!("oidc_upstream:{source_id}");
    let sessions = sqlx::query(
        "UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, NOW()),
         revoke_reason = COALESCE(revoke_reason, $2) WHERE client_id = $1 AND revoked_at IS NULL",
    )
    .bind(provider)
    .bind(reason)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let authorizations = sqlx::query(
        "DELETE FROM oidc_upstream_authorizations WHERE source_id = $1 AND consumed_at IS NULL",
    )
    .bind(source_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4().to_string())
        .bind(event)
        .bind(actor)
        .bind(format!("source_id={source_id}; revoked_sessions={sessions}; invalidated_authorizations={authorizations}"))
        .execute(&mut **tx)
        .await?;
    Ok(())
}
