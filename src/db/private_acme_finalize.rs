//! Live-state validation and durable admission for private ACME finalize.
//!
//! The database transaction holds the same scope and row locks used by DNS
//! proof completion. It stores verified metadata only; an admission does not
//! prove that a signer ran or that a certificate was issued.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    models::{
        PrivateAcmeFinalizeAdmission, PrivateAcmeOrder, PrivateAcmeOrderName,
        PRIVATE_ACME_AUTHORIZATION_STATUS_VALID, PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::AcmeFinalizeSignerPolicy,
};

use super::{
    private_acme_dns_challenge_support, private_acme_order_validation as validation,
    private_acme_orders::{active_domain_account_scope, database_clock, Scope},
    private_ca,
};

const ORDER_NAME_COLUMNS: &str =
    "order_id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, \
     profile_version, issuer_provider_id, grant_id, dns_name, authorization_status, expires_at, created_at";
const ADMISSION_COLUMNS: &str =
    "id, tenant_id, organization_id, trust_domain_id, account_id, order_id, profile_id, \
     profile_version, issuer_provider_id, request_sha256, public_key_sha256, created_at";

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
    let mut transaction = private_ca::global_transaction(pool).await?;
    let preflight = validate_live_preflight_in_transaction(
        &mut transaction,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await?;
    transaction.commit().await?;
    Ok(preflight)
}

/// Persist one finalize admission after a fresh order, authorization and
/// configuration check. Exact CSR replay returns the original immutable row.
pub async fn record_private_acme_finalize_request(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeFinalizeAdmission> {
    let mut transaction = private_ca::global_transaction(pool).await?;
    let preflight = validate_live_preflight_in_transaction(
        &mut transaction,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await?;
    ensure_write_window(&mut transaction, &preflight.order).await?;
    let admission = find_admission(&mut transaction, &preflight.order.id).await?;
    if let Some(admission) = admission {
        validate_replay(&admission, &preflight)?;
        transaction.commit().await?;
        return Ok(admission);
    }
    let admission = insert_admission(&mut transaction, &preflight).await?;
    transaction.commit().await?;
    Ok(admission)
}

/// Prepare a signer policy from a fresh live preflight and one persisted
/// admission. The returned policy cannot be built by callers from separate
/// public order/admission structures.
pub async fn prepare_private_acme_signer_policy(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<AcmeFinalizeSignerPolicy> {
    let mut transaction = private_ca::global_transaction(pool).await?;
    let preflight = validate_live_preflight_in_transaction(
        &mut transaction,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await?;
    let admission = find_admission(&mut transaction, &preflight.order.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_finalize_admission_not_found"))?;
    validate_replay(&admission, &preflight)?;
    ensure_write_window(&mut transaction, &preflight.order).await?;
    let policy = AcmeFinalizeSignerPolicy::from_verified_admission(
        &admission,
        &preflight.order,
        &preflight.names,
        &preflight.csr,
    )?;
    transaction.commit().await?;
    Ok(policy)
}

pub(super) async fn validate_live_preflight_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeFinalizePreflight> {
    let trust_domain_id = validation::required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = validation::required_text(account_id, "account_id", 255)?;
    let order_id = validation::required_text(order_id, "order_id", 255)?;
    let scope = active_domain_account_scope(transaction, &trust_domain_id, &account_id).await?;
    let order = lock_ready_order(transaction, &trust_domain_id, &account_id, &order_id).await?;
    let names = lock_ready_order_names(transaction, &order, &scope).await?;
    let dns_names = names
        .iter()
        .map(|name| name.dns_name.clone())
        .collect::<Vec<_>>();
    csr.verify_order_names(&dns_names)?;
    Ok(PrivateAcmeFinalizePreflight {
        order,
        names,
        csr: csr.clone(),
    })
}

pub(super) async fn ensure_write_window(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
) -> Result<()> {
    let now = database_clock(transaction).await?;
    ensure!(
        order.expires_at > now,
        "private_acme_finalize_order_expired"
    );
    Ok(())
}

pub(super) async fn find_admission(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<Option<PrivateAcmeFinalizeAdmission>> {
    let query = format!(
        "SELECT {ADMISSION_COLUMNS} FROM private_acme_finalize_admissions
         WHERE order_id = $1 FOR UPDATE"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeFinalizeAdmission>(sqlx::AssertSqlSafe(query))
            .bind(order_id)
            .fetch_optional(&mut **transaction)
            .await?,
    )
}

async fn insert_admission(
    transaction: &mut Transaction<'_, Postgres>,
    preflight: &PrivateAcmeFinalizePreflight,
) -> Result<PrivateAcmeFinalizeAdmission> {
    let query = format!(
        "INSERT INTO private_acme_finalize_admissions
         (id, tenant_id, organization_id, trust_domain_id, account_id, order_id, profile_id,
          profile_version, issuer_provider_id, request_sha256, public_key_sha256)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (order_id) DO NOTHING RETURNING {ADMISSION_COLUMNS}"
    );
    let inserted = sqlx::query_as::<_, PrivateAcmeFinalizeAdmission>(sqlx::AssertSqlSafe(query))
        .bind(Uuid::new_v4().simple().to_string())
        .bind(&preflight.order.tenant_id)
        .bind(&preflight.order.organization_id)
        .bind(&preflight.order.trust_domain_id)
        .bind(&preflight.order.account_id)
        .bind(&preflight.order.id)
        .bind(&preflight.order.profile_id)
        .bind(preflight.order.profile_version)
        .bind(&preflight.order.issuer_provider_id)
        .bind(preflight.csr.request().request_sha256())
        .bind(preflight.csr.request().public_key_sha256())
        .fetch_optional(&mut **transaction)
        .await?;
    if let Some(inserted) = inserted {
        return Ok(inserted);
    }
    let existing = find_admission(transaction, &preflight.order.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_finalize_admission_conflict"))?;
    validate_replay(&existing, preflight)?;
    Ok(existing)
}

pub(super) fn validate_replay(
    admission: &PrivateAcmeFinalizeAdmission,
    preflight: &PrivateAcmeFinalizePreflight,
) -> Result<()> {
    ensure!(
        admission.tenant_id == preflight.order.tenant_id
            && admission.organization_id == preflight.order.organization_id
            && admission.trust_domain_id == preflight.order.trust_domain_id
            && admission.account_id == preflight.order.account_id
            && admission.order_id == preflight.order.id
            && admission.profile_id == preflight.order.profile_id
            && admission.profile_version == preflight.order.profile_version
            && admission.issuer_provider_id == preflight.order.issuer_provider_id,
        "private_acme_finalize_admission_scope_mismatch"
    );
    ensure!(
        admission.request_sha256 == preflight.csr.request().request_sha256()
            && admission.public_key_sha256 == preflight.csr.request().public_key_sha256(),
        "private_acme_finalize_request_conflict"
    );
    Ok(())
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
