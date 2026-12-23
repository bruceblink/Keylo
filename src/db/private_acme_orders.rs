//! Persistent exact-name grants and immutable pending ACME order snapshots.
//!
//! This state layer does not expose `newOrder`, complete domain validation or
//! invoke a signer. A later protocol slice must prove each pending name before
//! it can advance an order.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{types::Json, PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use uuid::Uuid;

use crate::models::{
    CreatePrivateAcmeDnsGrantParams, CreatePrivateAcmeOrderParams, PrivateAcmeDnsGrant,
    PrivateAcmeOrder, PrivateAcmeOrderName, PrivateAcmeOrderSnapshot,
    PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
};

#[path = "private_acme_order_validation.rs"]
mod validation;
use validation::{
    canonical_dns_name, names_snapshot, order_request_digest, prepare_names, required_text,
    PreparedName,
};

const DNS_GRANT_COLUMNS: &str =
    "id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, profile_version, \
     issuer_provider_id, dns_name, approval_reference, approved_by, approved_at, expires_at, created_at";
const ORDER_COLUMNS: &str =
    "id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, profile_version, \
     issuer_provider_id, request_digest, idempotency_key, names_snapshot, status, expires_at, created_at, updated_at";
const ORDER_NAME_COLUMNS: &str =
    "order_id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, profile_version, \
     issuer_provider_id, grant_id, dns_name, authorization_status, expires_at, created_at";
#[derive(Debug, Clone)]
struct Scope {
    tenant_id: Option<String>,
    organization_id: Option<String>,
}

/// Store one immutable, exact DNS permission for a valid account and active
/// server profile. The approval reference and actor are public audit metadata.
pub async fn create_private_acme_dns_grant(
    pool: &PgPool,
    params: CreatePrivateAcmeDnsGrantParams<'_>,
) -> Result<PrivateAcmeDnsGrant> {
    let trust_domain_id = required_text(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(params.account_id, "account_id", 255)?;
    let profile_id = required_text(params.profile_id, "profile_id", 255)?;
    let issuer_provider_id = required_text(params.issuer_provider_id, "issuer_provider_id", 255)?;
    let dns_name = canonical_dns_name(params.dns_name)?;
    let approval_reference = required_text(params.approval_reference, "approval_reference", 255)?;
    let approved_by = required_text(params.approved_by, "approved_by", 255)?;
    ensure!(
        params.profile_version > 0,
        "private_acme_profile_version_invalid"
    );

    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    validate_active_profile_provider(
        &mut transaction,
        &scope,
        &trust_domain_id,
        &profile_id,
        params.profile_version,
        &issuer_provider_id,
    )
    .await?;
    let now = database_clock(&mut transaction).await?;
    ensure!(params.expires_at > now, "private_acme_dns_grant_expired");

    let id = Uuid::new_v4().simple().to_string();
    let query = format!(
        "INSERT INTO private_acme_dns_grants
            (id, tenant_id, organization_id, trust_domain_id, account_id, profile_id,
             profile_version, issuer_provider_id, dns_name, approval_reference, approved_by,
             expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (trust_domain_id, account_id, dns_name, approval_reference) DO NOTHING
         RETURNING {DNS_GRANT_COLUMNS}"
    );
    let inserted = sqlx::query_as::<_, PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
        .bind(id)
        .bind(&scope.tenant_id)
        .bind(&scope.organization_id)
        .bind(&trust_domain_id)
        .bind(&account_id)
        .bind(&profile_id)
        .bind(params.profile_version)
        .bind(&issuer_provider_id)
        .bind(&dns_name)
        .bind(&approval_reference)
        .bind(&approved_by)
        .bind(params.expires_at)
        .fetch_optional(&mut *transaction)
        .await?;
    let grant = match inserted {
        Some(grant) => grant,
        None => existing_grant(&mut transaction, params, &scope, &dns_name).await?,
    };
    transaction.commit().await?;
    Ok(grant)
}

/// Create or replay one pending ACME order after locking and checking every
/// account, profile, issuer and exact-name grant in the same transaction.
pub async fn create_private_acme_order(
    pool: &PgPool,
    params: CreatePrivateAcmeOrderParams<'_>,
) -> Result<PrivateAcmeOrderSnapshot> {
    let trust_domain_id = required_text(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(params.account_id, "account_id", 255)?;
    let idempotency_key = required_text(params.idempotency_key, "idempotency_key", 255)?;
    let names = prepare_names(params.names)?;
    let grant_ids = names
        .iter()
        .map(|name| name.grant_id.clone())
        .collect::<Vec<_>>();

    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let grants = lock_grants(&mut transaction, &grant_ids).await?;
    let (profile_id, profile_version, issuer_provider_id, expires_at) =
        validate_order_grants(&names, &grants, &trust_domain_id, &account_id, &scope).await?;
    validate_active_profile_provider(
        &mut transaction,
        &scope,
        &trust_domain_id,
        &profile_id,
        profile_version,
        &issuer_provider_id,
    )
    .await?;

    let names_snapshot = names_snapshot(&names);
    let request_digest = order_request_digest(
        &trust_domain_id,
        &account_id,
        &profile_id,
        profile_version,
        &issuer_provider_id,
        &names,
    )?;
    if let Some(order) = lookup_existing_order(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &idempotency_key,
    )
    .await?
    {
        validate_existing_order(&mut transaction, &order, &request_digest).await?;
        let names = load_order_names(&mut transaction, &order.id).await?;
        transaction.commit().await?;
        return Ok(PrivateAcmeOrderSnapshot { order, names });
    }
    let now = database_clock(&mut transaction).await?;
    ensure!(expires_at > now, "private_acme_dns_grant_expired");
    let id = Uuid::new_v4().simple().to_string();
    let insert = format!(
        "INSERT INTO private_acme_orders
            (id, tenant_id, organization_id, trust_domain_id, account_id, profile_id,
             profile_version, issuer_provider_id, request_digest, idempotency_key,
             names_snapshot, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (trust_domain_id, account_id, idempotency_key) DO NOTHING
         RETURNING {ORDER_COLUMNS}"
    );
    let inserted = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(insert))
        .bind(id)
        .bind(&scope.tenant_id)
        .bind(&scope.organization_id)
        .bind(&trust_domain_id)
        .bind(&account_id)
        .bind(&profile_id)
        .bind(profile_version)
        .bind(&issuer_provider_id)
        .bind(&request_digest)
        .bind(&idempotency_key)
        .bind(Json(names_snapshot))
        .bind(expires_at)
        .fetch_optional(&mut *transaction)
        .await?;

    let order = match inserted {
        Some(order) => {
            insert_order_names(&mut transaction, &order, &names).await?;
            order
        }
        None => {
            existing_order(
                &mut transaction,
                &trust_domain_id,
                &account_id,
                &idempotency_key,
                &request_digest,
            )
            .await?
        }
    };
    let names = load_order_names(&mut transaction, &order.id).await?;
    transaction.commit().await?;
    Ok(PrivateAcmeOrderSnapshot { order, names })
}

/// Read an order only through its owning account and trust domain.
pub async fn get_private_acme_order(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<Option<PrivateAcmeOrderSnapshot>> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(account_id, "account_id", 255)?;
    let order_id = required_text(order_id, "order_id", 255)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let query = format!(
        "SELECT {ORDER_COLUMNS} FROM private_acme_orders
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3"
    );
    let order = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .bind(trust_domain_id)
        .bind(account_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let snapshot = if let Some(order) = order {
        let names = load_order_names(&mut transaction, &order.id).await?;
        Some(PrivateAcmeOrderSnapshot { order, names })
    } else {
        None
    };
    transaction.commit().await?;
    Ok(snapshot)
}

async fn active_domain_account_scope(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
) -> Result<Scope> {
    let domain = sqlx::query(
        "SELECT tenant_id, organization_id FROM trust_domains
         WHERE id = $1 AND status = 'active' FOR SHARE",
    )
    .bind(trust_domain_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_trust_domain_not_active"))?;
    let scope = Scope {
        tenant_id: domain.get("tenant_id"),
        organization_id: domain.get("organization_id"),
    };
    let account = sqlx::query(
        "SELECT tenant_id, organization_id, trust_domain_id
         FROM private_acme_accounts
         WHERE id = $1 AND status = 'valid' FOR SHARE",
    )
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_account_not_active"))?;
    ensure!(
        account.get::<String, _>("trust_domain_id") == trust_domain_id
            && account.get::<Option<String>, _>("tenant_id") == scope.tenant_id
            && account.get::<Option<String>, _>("organization_id") == scope.organization_id,
        "private_acme_account_scope_mismatch"
    );
    Ok(scope)
}

async fn existing_grant(
    transaction: &mut Transaction<'_, Postgres>,
    params: CreatePrivateAcmeDnsGrantParams<'_>,
    scope: &Scope,
    dns_name: &str,
) -> Result<PrivateAcmeDnsGrant> {
    let query = format!(
        "SELECT {DNS_GRANT_COLUMNS} FROM private_acme_dns_grants
         WHERE trust_domain_id = $1 AND account_id = $2 AND dns_name = $3
           AND approval_reference = $4 FOR UPDATE"
    );
    let grant = sqlx::query_as::<_, PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
        .bind(params.trust_domain_id)
        .bind(params.account_id)
        .bind(dns_name)
        .bind(params.approval_reference)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_dns_grant_approval_conflict"))?;
    ensure!(
        grant.tenant_id == scope.tenant_id
            && grant.organization_id == scope.organization_id
            && grant.profile_id == params.profile_id
            && grant.profile_version == params.profile_version
            && grant.issuer_provider_id == params.issuer_provider_id
            && grant.approved_by == params.approved_by
            && grant.expires_at == params.expires_at,
        "private_acme_dns_grant_approval_mismatch"
    );
    Ok(grant)
}

async fn validate_active_profile_provider(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &Scope,
    trust_domain_id: &str,
    profile_id: &str,
    profile_version: i64,
    issuer_provider_id: &str,
) -> Result<()> {
    let profile = sqlx::query(
        "SELECT tenant_id, organization_id, trust_domain_id, version
         FROM certificate_profiles
         WHERE id = $1 AND status = 'active' AND profile_type = 'server' FOR SHARE",
    )
    .bind(profile_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_server_profile_not_active"))?;
    ensure!(
        profile.get::<String, _>("trust_domain_id") == trust_domain_id
            && profile.get::<i64, _>("version") == profile_version
            && profile.get::<Option<String>, _>("tenant_id") == scope.tenant_id
            && profile.get::<Option<String>, _>("organization_id") == scope.organization_id,
        "private_acme_profile_scope_or_version_mismatch"
    );
    let provider = sqlx::query(
        "SELECT tenant_id, organization_id, trust_domain_id
         FROM issuer_providers
         WHERE id = $1 AND status IN ('registered', 'enabled') FOR SHARE",
    )
    .bind(issuer_provider_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_issuer_not_available"))?;
    ensure!(
        provider.get::<String, _>("trust_domain_id") == trust_domain_id
            && provider.get::<Option<String>, _>("tenant_id") == scope.tenant_id
            && provider.get::<Option<String>, _>("organization_id") == scope.organization_id,
        "private_acme_issuer_scope_mismatch"
    );
    Ok(())
}

async fn lock_grants(
    transaction: &mut Transaction<'_, Postgres>,
    grant_ids: &[String],
) -> Result<Vec<PrivateAcmeDnsGrant>> {
    let query = format!(
        "SELECT {DNS_GRANT_COLUMNS} FROM private_acme_dns_grants
         WHERE id = ANY($1) ORDER BY id FOR SHARE"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
            .bind(grant_ids)
            .fetch_all(&mut **transaction)
            .await?,
    )
}

async fn validate_order_grants(
    names: &[PreparedName],
    grants: &[PrivateAcmeDnsGrant],
    trust_domain_id: &str,
    account_id: &str,
    scope: &Scope,
) -> Result<(String, i64, String, NaiveDateTime)> {
    ensure!(
        grants.len() == names.len(),
        "private_acme_dns_grant_not_found"
    );
    let grants_by_id = grants
        .iter()
        .map(|grant| (grant.id.as_str(), grant))
        .collect::<HashMap<_, _>>();
    let first = grants
        .first()
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_names_empty"))?;
    let binding = (
        first.profile_id.clone(),
        first.profile_version,
        first.issuer_provider_id.clone(),
    );
    let mut expires_at = first.expires_at;
    for name in names {
        let grant = grants_by_id
            .get(name.grant_id.as_str())
            .ok_or_else(|| anyhow::anyhow!("private_acme_dns_grant_not_found"))?;
        ensure!(
            grant.trust_domain_id == trust_domain_id
                && grant.account_id == account_id
                && grant.tenant_id == scope.tenant_id
                && grant.organization_id == scope.organization_id,
            "private_acme_dns_grant_scope_mismatch"
        );
        ensure!(
            grant.dns_name == name.dns_name,
            "private_acme_dns_grant_name_mismatch"
        );
        ensure!(
            (
                grant.profile_id.as_str(),
                grant.profile_version,
                grant.issuer_provider_id.as_str()
            ) == (binding.0.as_str(), binding.1, binding.2.as_str()),
            "private_acme_dns_grants_use_different_profiles_or_issuers"
        );
        expires_at = expires_at.min(grant.expires_at);
    }
    Ok((binding.0, binding.1, binding.2, expires_at))
}

async fn existing_order(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    idempotency_key: &str,
    request_digest: &str,
) -> Result<PrivateAcmeOrder> {
    let order = lookup_existing_order(transaction, trust_domain_id, account_id, idempotency_key)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_idempotency_conflict"))?;
    validate_existing_order(transaction, &order, request_digest).await?;
    Ok(order)
}

async fn lookup_existing_order(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    idempotency_key: &str,
) -> Result<Option<PrivateAcmeOrder>> {
    let query = format!(
        "SELECT {ORDER_COLUMNS} FROM private_acme_orders
         WHERE trust_domain_id = $1 AND account_id = $2 AND idempotency_key = $3 FOR UPDATE"
    );
    let order = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(account_id)
        .bind(idempotency_key)
        .fetch_optional(&mut **transaction)
        .await?;
    Ok(order)
}

async fn validate_existing_order(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
    request_digest: &str,
) -> Result<()> {
    ensure!(
        order.request_digest == request_digest,
        "private_acme_order_idempotency_mismatch"
    );
    let now = database_clock(transaction).await?;
    ensure!(order.expires_at > now, "private_acme_order_expired");
    Ok(())
}

async fn insert_order_names(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
    names: &[PreparedName],
) -> Result<()> {
    for name in names {
        sqlx::query(
            "INSERT INTO private_acme_order_names
                (order_id, tenant_id, organization_id, trust_domain_id, account_id, profile_id,
                 profile_version, issuer_provider_id, grant_id, dns_name, authorization_status, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
            .bind(&order.id)
            .bind(&order.tenant_id)
            .bind(&order.organization_id)
            .bind(&order.trust_domain_id)
            .bind(&order.account_id)
            .bind(&order.profile_id)
            .bind(order.profile_version)
            .bind(&order.issuer_provider_id)
            .bind(&name.grant_id)
            .bind(&name.dns_name)
            .bind(PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING)
            .bind(order.expires_at)
            .execute(&mut **transaction)
            .await?;
    }
    Ok(())
}

async fn load_order_names(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<Vec<PrivateAcmeOrderName>> {
    let query = format!(
        "SELECT {ORDER_NAME_COLUMNS} FROM private_acme_order_names
         WHERE order_id = $1 ORDER BY dns_name"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeOrderName>(sqlx::AssertSqlSafe(query))
            .bind(order_id)
            .fetch_all(&mut **transaction)
            .await?,
    )
}

async fn database_clock(transaction: &mut Transaction<'_, Postgres>) -> Result<NaiveDateTime> {
    Ok(
        sqlx::query_scalar("SELECT clock_timestamp() AT TIME ZONE 'UTC'")
            .fetch_one(&mut **transaction)
            .await?,
    )
}
