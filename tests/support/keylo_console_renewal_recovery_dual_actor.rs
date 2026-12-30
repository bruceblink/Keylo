//! Exercise a platform administrator who also belongs to a customer organization.

pub(crate) use super::dual_sign_in::sign_in;
use super::{business::BusinessFixture, seed::Source};
use anyhow::{ensure, Result};
use keylo::db;
use serde_json::{json, Value};

/// Verify the committed task, original metadata and both audit identities.
pub(crate) async fn verify(
    f: &BusinessFixture,
    source: &Source,
    user: &str,
    operation: &str,
) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (task, input, original, created_by): (String, Value, Value, Option<String>) =
        sqlx::query_as(
            "SELECT recovery.id, recovery.input, original.input, recovery.created_by
         FROM scheduler_tasks recovery JOIN scheduler_tasks original ON original.id = $1
         WHERE recovery.task_type = 'private-ca-certificate-renewal-recovery'
           AND recovery.input ->> 'original_task_id' = original.id",
        )
        .bind(&source.task)
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        created_by.as_deref() == Some(user),
        "task lost human creator"
    );
    ensure!(
        input == json!({"original_task_id":source.task,"renewal":original}),
        "recovery metadata differs from original"
    );
    let actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM console_platform_audit_events
         WHERE operation_id = $1 AND action = 'certificate.renewal_recover'
           AND target_type = 'certificate' AND target_id = $2",
    )
    .bind(operation)
    .bind(&source.certificate)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(actor == user, "product audit lost human actor");
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'scheduler.task.enqueued'
           AND detail LIKE 'task_id=' || $1 || ';%' AND actor IS NULL AND tenant_id IS NULL",
    )
    .bind(task)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(audit == 1, "scheduler audit must use platform scope");
    tx.commit().await?;
    Ok(())
}
