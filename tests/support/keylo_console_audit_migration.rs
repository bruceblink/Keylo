//! Exercise strict audit migrations against their actual preceding definitions.

use anyhow::{ensure, Context, Result};
use keylo::db;
use sqlx::{Acquire, PgPool, Postgres, Transaction};

/// Install the preceding migration's CHECK in a rolled-back test transaction,
/// then verify the upgrade, repeat, rejection and subsequent upgrades.
pub(crate) async fn check(
    pool: &PgPool,
    predecessor: &str,
    predecessor_constraint: &str,
    migration: &'static str,
    later: &[&'static str],
    new_action: &str,
    target: &str,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let latest = definition(&mut tx).await?;
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM console_platform_audit_events")
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        events == 0,
        "audit migration test requires an empty audit table"
    );

    // Old migrations must reject the newer definition and leave it intact.
    rejected(&mut tx, migration).await?;
    ensure!(
        definition(&mut tx).await? == latest,
        "newer constraint changed"
    );

    let marker = format!("ADD CONSTRAINT {predecessor_constraint}");
    let check = predecessor
        .split_once(&marker)
        .and_then(|(_, rest)| rest.split_once("CHECK ("))
        .and_then(|(_, rest)| rest.split_once(");"))
        .map(|(check, _)| check)
        .context("preceding migration CHECK not found")?;
    let install = format!(
        "ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT console_platform_audit_actions_check;
         ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_check CHECK ({check});"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(install))
        .execute(&mut *tx)
        .await?;
    ensure!(
        !allows(&mut tx, new_action, target).await?,
        "new action allowed before upgrade"
    );

    sqlx::raw_sql(migration).execute(&mut *tx).await?;
    let upgraded = definition(&mut tx).await?;
    ensure!(
        allows(&mut tx, new_action, target).await?,
        "new action rejected after upgrade"
    );
    ensure!(
        !allows(&mut tx, new_action, "incorrect_target").await?,
        "wrong target accepted"
    );
    sqlx::raw_sql(migration).execute(&mut *tx).await?;
    ensure!(
        definition(&mut tx).await? == upgraded,
        "repeat changed the constraint"
    );

    for next in later {
        sqlx::raw_sql(*next).execute(&mut *tx).await?;
    }
    ensure!(
        definition(&mut tx).await? == latest,
        "later migrations did not restore the latest constraint"
    );
    rejected(&mut tx, migration).await?;
    ensure!(
        definition(&mut tx).await? == latest,
        "old migration replaced the latest constraint"
    );

    sqlx::raw_sql("ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT console_platform_audit_actions_check;
                   ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_check CHECK (action IS NOT NULL)")
        .execute(&mut *tx).await?;
    rejected(&mut tx, migration).await?;
    tx.rollback().await?;
    Ok(())
}

async fn definition(tx: &mut Transaction<'_, Postgres>) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint
         WHERE conrelid = 'public.console_platform_audit_events'::regclass
           AND conname = 'console_platform_audit_actions_check' AND contype = 'c' AND convalidated",
    )
    .fetch_one(&mut **tx)
    .await?)
}

async fn allows(tx: &mut Transaction<'_, Postgres>, action: &str, target: &str) -> Result<bool> {
    let expression = definition(tx).await?;
    let query = format!("SELECT coalesce(({expression}), false) FROM (SELECT $1::text AS action, $2::text AS target_type) AS pair");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(action)
        .bind(target)
        .fetch_one(&mut **tx)
        .await?)
}

async fn rejected(tx: &mut Transaction<'_, Postgres>, migration: &'static str) -> Result<()> {
    // A savepoint keeps the surrounding transaction usable after PostgreSQL
    // reports the expected migration error.
    let mut savepoint = tx.begin().await?;
    let error = sqlx::raw_sql(migration)
        .execute(&mut *savepoint)
        .await
        .expect_err("incompatible constraint accepted");
    ensure!(
        error
            .to_string()
            .contains("platform audit constraint has an incompatible definition"),
        "unexpected migration error: {error}"
    );
    savepoint.rollback().await?;
    Ok(())
}
