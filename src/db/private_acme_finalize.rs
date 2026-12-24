//! Read-only live-state validation for a private ACME finalize request.
//!
//! The database transaction holds the same scope and row locks used by DNS
//! proof completion. It returns metadata only and never advances the order or
//! writes issuance or audit records.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    models::{
        PrivateAcmeOrder, PrivateAcmeOrderName, PRIVATE_ACME_AUTHORIZATION_STATUS_VALID,
        PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
};

use super::{
    private_acme_dns_challenge_support, private_acme_order_validation as validation,
    private_acme_orders::{active_domain_account_scope, database_clock, Scope},
    private_ca,
};

const ORDER_NAME_COLUMNS: &str =
    "order_id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, \
     profile_version, issuer_provider_id, grant_id, dns_name, authorization_status, expires_at, created_at";

/// The exact order context accepted by the ACME CSR preflight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateAcmeFinalizePreflight {
    pub order: PrivateAcmeOrder,
    pub names: Vec<PrivateAcmeOrderName>,
    pub csr: VerifiedAcmeFinalizeCsr,
}

/// Revalidate one ready order and every live grant/profile binding while
/// holding a single PostgreSQL transaction. This function does not mutate
/// order, issuance, or audit state.
pub async fn validate_private_acme_finalize_preflight(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeFinalizePreflight> {
    let trust_domain_id = validation::required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = validation::required_text(account_id, "account_id", 255)?;
    let order_id = validation::required_text(order_id, "order_id", 255)?;
    let mut transaction = private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let order =
        lock_ready_order(&mut transaction, &trust_domain_id, &account_id, &order_id).await?;
    let names = lock_ready_order_names(&mut transaction, &order, &scope).await?;
    let dns_names = names
        .iter()
        .map(|name| name.dns_name.clone())
        .collect::<Vec<_>>();
    csr.verify_order_names(&dns_names)?;
    transaction.commit().await?;
    Ok(PrivateAcmeFinalizePreflight {
        order,
        names,
        csr: csr.clone(),
    })
}

async fn lock_ready_order(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<PrivateAcmeOrder> {
    let order = private_acme_dns_challenge_support::lock_order(
        transaction,
        trust_domain_id,
        account_id,
        order_id,
    )
    .await?;
    ensure!(
        order.status == PRIVATE_ACME_ORDER_STATUS_READY,
        "private_acme_finalize_order_not_ready"
    );
    let now = database_clock(transaction).await?;
    ensure!(
        order.expires_at > now,
        "private_acme_finalize_order_expired"
    );
    Ok(order)
}

async fn lock_ready_order_names(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
    scope: &Scope,
) -> Result<Vec<PrivateAcmeOrderName>> {
    let query = format!(
        "SELECT {ORDER_NAME_COLUMNS} FROM private_acme_order_names
         WHERE order_id = $1 ORDER BY dns_name FOR UPDATE"
    );
    let names = sqlx::query_as::<_, PrivateAcmeOrderName>(sqlx::AssertSqlSafe(query))
        .bind(&order.id)
        .fetch_all(&mut **transaction)
        .await?;
    ensure!(
        !names.is_empty() && names.len() <= 100,
        "private_acme_finalize_order_names_invalid"
    );
    let now = database_clock(transaction).await?;
    for name in &names {
        ensure!(
            name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_VALID,
            "private_acme_finalize_authorization_not_valid"
        );
        private_acme_dns_challenge_support::validate_order_name_binding(
            transaction,
            scope,
            order,
            name,
            now,
        )
        .await?;
    }
    Ok(names)
}
