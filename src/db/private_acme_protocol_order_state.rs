//! One-way RFC order and authorization transitions for protocol-created orders.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::PgPool;
use sqlx::{Postgres, Transaction};

use crate::models::{
    PrivateAcmeAuthorizationOutcome, PrivateAcmeOrder, PrivateAcmeOrderSnapshot,
    PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED, PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID,
    PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING, PRIVATE_ACME_AUTHORIZATION_STATUS_VALID,
};

use super::private_acme_orders::{
    active_domain_account_scope, database_clock, load_order_names, ORDER_COLUMNS,
};

/// Apply a verifier result to one exact name and advance its parent order.
pub async fn record_private_acme_authorization_outcome(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    dns_name: &str,
    outcome: PrivateAcmeAuthorizationOutcome,
) -> Result<PrivateAcmeOrderSnapshot> {
    let trust_domain_id = super::private_acme_order_validation::required_text(
        trust_domain_id,
        "trust_domain_id",
        255,
    )?;
    let account_id =
        super::private_acme_order_validation::required_text(account_id, "account_id", 255)?;
    let order_id = super::private_acme_order_validation::required_text(order_id, "order_id", 255)?;
    let dns_name = super::private_acme_order_validation::canonical_dns_name(dns_name)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let snapshot = record_private_acme_authorization_outcome_in_transaction(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &order_id,
        &dns_name,
        outcome,
    )
    .await?;
    transaction.commit().await?;
    Ok(snapshot)
}

/// Apply a proof outcome within a caller-owned transaction.
pub(super) async fn record_private_acme_authorization_outcome_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    dns_name: &str,
    outcome: PrivateAcmeAuthorizationOutcome,
) -> Result<PrivateAcmeOrderSnapshot> {
    active_domain_account_scope(transaction, trust_domain_id, account_id).await?;
    let order = lock_protocol_order(transaction, trust_domain_id, account_id, order_id).await?;
    let now = database_clock(transaction).await?;
    if order.expires_at <= now {
        expire_order_names(transaction, &order.id).await?;
        return load_snapshot(transaction, &order.id).await;
    }

    let current = current_authorization_status(transaction, &order.id, dns_name).await?;
    let target = outcome_status(outcome);
    if current == target {
        return load_snapshot(transaction, &order.id).await;
    }
    ensure!(
        current == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
        "private_acme_authorization_transition_conflict"
    );
    sqlx::query(
        "UPDATE private_acme_order_names SET authorization_status = $4
         WHERE order_id = $1 AND trust_domain_id = $2 AND account_id = $3 AND dns_name = $5",
    )
    .bind(&order.id)
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(target)
    .bind(dns_name)
    .execute(&mut **transaction)
    .await?;
    load_snapshot(transaction, &order.id).await
}

pub(super) async fn expire_due_orders(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    now: NaiveDateTime,
) -> Result<()> {
    sqlx::query(
        "SELECT id FROM private_acme_orders
         WHERE trust_domain_id = $1 AND account_id = $2
           AND protocol_request_digest IS NOT NULL
           AND status IN ('pending', 'ready', 'invalid') AND expires_at <= $3
         ORDER BY id FOR UPDATE",
    )
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(now)
    .fetch_all(&mut **transaction)
    .await?;
    sqlx::query(
        "UPDATE private_acme_order_names AS order_name
         SET authorization_status = $4
         WHERE order_name.authorization_status IN ($5, $6)
           AND order_name.order_id IN (
               SELECT order_record.id FROM private_acme_orders AS order_record
               WHERE order_record.trust_domain_id = $1 AND order_record.account_id = $2
                 AND order_record.protocol_request_digest IS NOT NULL
                 AND order_record.status IN ('pending', 'ready', 'invalid')
                 AND order_record.expires_at <= $3
           )",
    )
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(now)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_VALID)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn lock_protocol_order(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<PrivateAcmeOrder> {
    let query = format!(
        "SELECT {} FROM private_acme_orders
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3
           AND protocol_request_digest IS NOT NULL FOR UPDATE",
        ORDER_COLUMNS
    );
    sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .bind(trust_domain_id)
        .bind(account_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_not_found"))
}

async fn current_authorization_status(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
    dns_name: &str,
) -> Result<String> {
    sqlx::query_scalar(
        "SELECT authorization_status FROM private_acme_order_names
         WHERE order_id = $1 AND dns_name = $2 FOR UPDATE",
    )
    .bind(order_id)
    .bind(dns_name)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_order_name_not_found"))
}

async fn expire_order_names(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE private_acme_order_names SET authorization_status = $2
         WHERE order_id = $1 AND authorization_status IN ($3, $4)",
    )
    .bind(order_id)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING)
    .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_VALID)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn load_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<PrivateAcmeOrderSnapshot> {
    let query = format!(
        "SELECT {} FROM private_acme_orders WHERE id = $1",
        ORDER_COLUMNS
    );
    let order = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .fetch_one(&mut **transaction)
        .await?;
    let names = load_order_names(transaction, order_id).await?;
    Ok(PrivateAcmeOrderSnapshot { order, names })
}

fn outcome_status(outcome: PrivateAcmeAuthorizationOutcome) -> &'static str {
    match outcome {
        PrivateAcmeAuthorizationOutcome::Valid => PRIVATE_ACME_AUTHORIZATION_STATUS_VALID,
        PrivateAcmeAuthorizationOutcome::Invalid => PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID,
    }
}
