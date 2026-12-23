//! RFC-facing order creation with server-selected exact DNS grants.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{types::Json, PgPool, Postgres, Transaction};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use crate::models::{
    CreatePrivateAcmeProtocolOrderParams, PrivateAcmeDnsGrant, PrivateAcmeOrder,
    PrivateAcmeOrderSnapshot,
};

use super::private_acme_order_validation as validation;
use super::private_acme_orders::{
    self, active_domain_account_scope, validate_active_profile_provider, Scope,
};

const MAX_ACTIVE_GRANT_CANDIDATES: usize = 1_000;

/// Create or replay an active protocol order from exact approved DNS names.
/// The ACME request never supplies a grant, profile, or issuer identifier.
pub async fn create_private_acme_protocol_order(
    pool: &PgPool,
    params: CreatePrivateAcmeProtocolOrderParams<'_>,
) -> Result<PrivateAcmeOrderSnapshot> {
    let trust_domain_id =
        validation::required_text(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = validation::required_text(params.account_id, "account_id", 255)?;
    let names = canonical_names(params.dns_names)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let now = private_acme_orders::database_clock(&mut transaction).await?;
    super::private_acme_protocol_order_state::expire_due_orders(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        now,
    )
    .await?;
    let grants = select_approved_grants(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &scope,
        &names,
        now,
    )
    .await?;
    let first = grants
        .first()
        .ok_or_else(|| anyhow::anyhow!("private_acme_dns_grant_not_found"))?;
    let profile_id = first.profile_id.clone();
    let profile_version = first.profile_version;
    let issuer_provider_id = first.issuer_provider_id.clone();
    validate_active_profile_provider(
        &mut transaction,
        &scope,
        &trust_domain_id,
        &profile_id,
        profile_version,
        &issuer_provider_id,
    )
    .await?;

    let prepared = selected_names(&names, grants)?;
    let expires_at = prepared
        .iter()
        .map(|name| name.grant.expires_at)
        .min()
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_names_empty"))?;
    let request_digest = validation::order_request_digest(
        &trust_domain_id,
        &account_id,
        &profile_id,
        profile_version,
        &issuer_provider_id,
        &prepared
            .iter()
            .map(|name| name.prepared.clone())
            .collect::<Vec<_>>(),
    )?;
    let protocol_digest = validation::protocol_order_request_digest(
        &trust_domain_id,
        &account_id,
        &profile_id,
        profile_version,
        &issuer_provider_id,
        &prepared
            .iter()
            .map(|name| name.prepared.clone())
            .collect::<Vec<_>>(),
    )?;
    if let Some(order) = active_order_by_digest(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &protocol_digest,
    )
    .await?
    {
        let names = private_acme_orders::load_order_names(&mut transaction, &order.id).await?;
        transaction.commit().await?;
        return Ok(PrivateAcmeOrderSnapshot { order, names });
    }

    let order = insert_protocol_order(
        &mut transaction,
        &scope,
        OrderInsert {
            trust_domain_id: &trust_domain_id,
            account_id: &account_id,
            profile_id: &profile_id,
            profile_version,
            issuer_provider_id: &issuer_provider_id,
            request_digest: &request_digest,
            protocol_digest: &protocol_digest,
            expires_at,
        },
        &prepared,
    )
    .await?;
    let names = private_acme_orders::load_order_names(&mut transaction, &order.id).await?;
    transaction.commit().await?;
    Ok(PrivateAcmeOrderSnapshot { order, names })
}

#[derive(Clone)]
struct SelectedName {
    prepared: validation::PreparedName,
    grant: PrivateAcmeDnsGrant,
}

struct OrderInsert<'a> {
    trust_domain_id: &'a str,
    account_id: &'a str,
    profile_id: &'a str,
    profile_version: i64,
    issuer_provider_id: &'a str,
    request_digest: &'a str,
    protocol_digest: &'a str,
    expires_at: NaiveDateTime,
}

fn canonical_names(names: &[String]) -> Result<Vec<String>> {
    ensure!(
        !names.is_empty() && names.len() <= 100,
        "private_acme_order_name_count_invalid"
    );
    let mut canonical = names
        .iter()
        .map(|name| validation::canonical_dns_name(name))
        .collect::<Result<Vec<_>>>()?;
    canonical.sort();
    ensure!(
        canonical.windows(2).all(|pair| pair[0] != pair[1]),
        "private_acme_order_duplicate_dns_name"
    );
    Ok(canonical)
}

async fn select_approved_grants(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    scope: &Scope,
    names: &[String],
    now: NaiveDateTime,
) -> Result<Vec<PrivateAcmeDnsGrant>> {
    let query = format!(
        "SELECT {} FROM private_acme_dns_grants
         WHERE trust_domain_id = $1 AND account_id = $2 AND dns_name = ANY($3)
           AND tenant_id IS NOT DISTINCT FROM $4
           AND organization_id IS NOT DISTINCT FROM $5 AND expires_at > $6
         ORDER BY dns_name, approved_at DESC, id ASC LIMIT 1001 FOR SHARE",
        private_acme_orders::DNS_GRANT_COLUMNS
    );
    let grants = sqlx::query_as::<_, PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(account_id)
        .bind(names)
        .bind(&scope.tenant_id)
        .bind(&scope.organization_id)
        .bind(now)
        .fetch_all(&mut **transaction)
        .await?;
    ensure!(
        grants.len() <= MAX_ACTIVE_GRANT_CANDIDATES,
        "private_acme_dns_grant_candidate_limit_exceeded"
    );
    ensure!(
        grants
            .iter()
            .map(|grant| grant.dns_name.as_str())
            .collect::<HashSet<_>>()
            .len()
            == names.len(),
        "private_acme_dns_grant_not_found"
    );
    let bindings = grants
        .iter()
        .map(|grant| {
            (
                grant.profile_id.as_str(),
                grant.profile_version,
                grant.issuer_provider_id.as_str(),
            )
        })
        .collect::<HashSet<_>>();
    ensure!(
        bindings.len() == 1,
        "private_acme_dns_grant_binding_ambiguous"
    );
    Ok(grants)
}

fn selected_names(names: &[String], grants: Vec<PrivateAcmeDnsGrant>) -> Result<Vec<SelectedName>> {
    let mut selected_by_name = HashMap::new();
    for grant in grants {
        selected_by_name
            .entry(grant.dns_name.clone())
            .or_insert(grant);
    }
    names
        .iter()
        .map(|dns_name| {
            let grant = selected_by_name
                .remove(dns_name)
                .ok_or_else(|| anyhow::anyhow!("private_acme_dns_grant_not_found"))?;
            Ok(SelectedName {
                prepared: validation::PreparedName {
                    dns_name: dns_name.clone(),
                    grant_id: grant.id.clone(),
                },
                grant,
            })
        })
        .collect()
}

async fn active_order_by_digest(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    protocol_digest: &str,
) -> Result<Option<PrivateAcmeOrder>> {
    let query = format!(
        "SELECT {} FROM private_acme_orders
         WHERE trust_domain_id = $1 AND account_id = $2 AND protocol_request_digest = $3
           AND status IN ('pending', 'ready') FOR UPDATE",
        private_acme_orders::ORDER_COLUMNS
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
            .bind(trust_domain_id)
            .bind(account_id)
            .bind(protocol_digest)
            .fetch_optional(&mut **transaction)
            .await?,
    )
}

async fn insert_protocol_order(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &Scope,
    insert: OrderInsert<'_>,
    names: &[SelectedName],
) -> Result<PrivateAcmeOrder> {
    let query = format!(
        "INSERT INTO private_acme_orders
            (id, tenant_id, organization_id, trust_domain_id, account_id, profile_id,
             profile_version, issuer_provider_id, request_digest, protocol_request_digest,
             idempotency_key, names_snapshot, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (trust_domain_id, account_id, protocol_request_digest)
         WHERE protocol_request_digest IS NOT NULL AND status IN ('pending', 'ready')
         DO NOTHING
         RETURNING {}",
        private_acme_orders::ORDER_COLUMNS
    );
    let selected = names
        .iter()
        .map(|name| name.prepared.clone())
        .collect::<Vec<_>>();
    let order = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(Uuid::new_v4().simple().to_string())
        .bind(&scope.tenant_id)
        .bind(&scope.organization_id)
        .bind(insert.trust_domain_id)
        .bind(insert.account_id)
        .bind(insert.profile_id)
        .bind(insert.profile_version)
        .bind(insert.issuer_provider_id)
        .bind(insert.request_digest)
        .bind(insert.protocol_digest)
        .bind(Uuid::new_v4().simple().to_string())
        .bind(Json(validation::names_snapshot(&selected)))
        .bind(insert.expires_at)
        .fetch_optional(&mut **transaction)
        .await?;
    if let Some(order) = order {
        insert_names(transaction, &order, names).await?;
        return Ok(order);
    }
    active_order_by_digest(
        transaction,
        insert.trust_domain_id,
        insert.account_id,
        insert.protocol_digest,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_order_idempotency_conflict"))
}

async fn insert_names(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
    names: &[SelectedName],
) -> Result<()> {
    let prepared = names
        .iter()
        .map(|name| name.prepared.clone())
        .collect::<Vec<_>>();
    private_acme_orders::insert_order_names(transaction, order, &prepared).await
}
