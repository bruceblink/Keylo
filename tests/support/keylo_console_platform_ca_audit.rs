//! Verify the system audit links to the human platform event and its receipt.

use super::support::global;
use anyhow::{ensure, Result};
use sqlx::PgPool;

pub(crate) async fn failure(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_ca_system_audit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test system audit failure'; END $$;
         CREATE TRIGGER test_reject_ca_system_audit BEFORE INSERT ON audit_logs FOR EACH ROW
         WHEN (NEW.event_type IN ('private_ca.trust_domain.disabled', 'private_ca.profile.activated'))
         EXECUTE FUNCTION test_reject_ca_system_audit();"
    } else {
        "DROP TRIGGER test_reject_ca_system_audit ON audit_logs; DROP FUNCTION test_reject_ca_system_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn absent(pool: &PgPool, event: &str, target: &str) -> Result<()> {
    let mut tx = global(pool).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE event_type = $1 AND detail = $2")
            .bind(event)
            .bind(target)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(count == 0, "failed operation left a system audit");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(
    pool: &PgPool,
    event: &str,
    target: &str,
    operation: &str,
    actor: &str,
) -> Result<()> {
    let mut tx = global(pool).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE event_type = $1 AND detail = $2 AND actor IS NULL AND tenant_id IS NULL",
    )
    .bind(event)
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(count == 1, "expected one global system audit");
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs a
         JOIN console_platform_audit_events p ON p.id = a.id
         JOIN console_organization_operations o ON o.audit_event_id = p.id
             AND o.operation_id = p.operation_id AND o.actor_id = p.actor_id
         WHERE a.event_type = $1 AND a.detail = $2 AND a.actor IS NULL AND a.tenant_id IS NULL
           AND p.target_id = $2 AND p.actor_id = $3 AND p.result = 'success'
           AND o.operation_id = $4 AND o.status = 'completed' AND o.resource_id = $2",
    )
    .bind(event)
    .bind(target)
    .bind(actor)
    .bind(operation)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        linked == 1,
        "system audit does not link to the actor and receipt"
    );
    tx.commit().await?;
    Ok(())
}
