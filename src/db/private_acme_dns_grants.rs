//! Persisted exact-name DNS permissions for private ACME accounts.

use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{CreatePrivateAcmeDnsGrantParams, PrivateAcmeDnsGrant};

use super::{
    private_acme_order_validation::{canonical_dns_name, required_text},
    private_acme_orders::{
        active_domain_account_scope, database_clock, existing_grant,
        validate_active_profile_provider, DNS_GRANT_COLUMNS,
    },
};

/// Store one immutable, exact DNS permission for an active account and profile.
pub async fn create_private_acme_dns_grant(
    pool: &PgPool,
    params: CreatePrivateAcmeDnsGrantParams<'_>,
) -> Result<PrivateAcmeDnsGrant> {
    create_private_acme_dns_grant_inner(pool, params, None)
        .await
        .map(|(grant, _)| grant)
}

/// Create or replay a grant and audit a first insertion in its DB transaction.
pub async fn create_private_acme_dns_grant_with_audit(
    pool: &PgPool,
    params: CreatePrivateAcmeDnsGrantParams<'_>,
    actor: &str,
) -> Result<(PrivateAcmeDnsGrant, bool)> {
    create_private_acme_dns_grant_inner(pool, params, Some(actor)).await
}

async fn create_private_acme_dns_grant_inner(
    pool: &PgPool,
    params: CreatePrivateAcmeDnsGrantParams<'_>,
    audit_actor: Option<&str>,
) -> Result<(PrivateAcmeDnsGrant, bool)> {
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
    ensure!(
        params.expires_at > database_clock(&mut transaction).await?,
        "private_acme_dns_grant_expired"
    );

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
    let (grant, created) = match inserted {
        Some(grant) => (grant, true),
        None => (
            existing_grant(&mut transaction, params, &scope, &dns_name).await?,
            false,
        ),
    };
    if created {
        if let Some(actor) = audit_actor {
            insert_dns_grant_audit(&mut transaction, actor, &grant).await?;
        }
    }
    transaction.commit().await?;
    Ok((grant, created))
}

/// Read one grant only through its active trust domain.
pub async fn get_private_acme_dns_grant(
    pool: &PgPool,
    trust_domain_id: &str,
    grant_id: &str,
) -> Result<Option<PrivateAcmeDnsGrant>> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let grant_id = required_text(grant_id, "grant_id", 255)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let active_domain: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM trust_domains WHERE id = $1 AND status = 'active' FOR SHARE",
    )
    .bind(&trust_domain_id)
    .fetch_optional(&mut *transaction)
    .await?;
    ensure!(
        active_domain.is_some(),
        "private_acme_trust_domain_not_active"
    );
    let query = format!(
        "SELECT {DNS_GRANT_COLUMNS} FROM private_acme_dns_grants
         WHERE id = $1 AND trust_domain_id = $2"
    );
    let grant = sqlx::query_as::<_, PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
        .bind(grant_id)
        .bind(trust_domain_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(grant)
}

async fn insert_dns_grant_audit(
    transaction: &mut Transaction<'_, Postgres>,
    actor: &str,
    grant: &PrivateAcmeDnsGrant,
) -> Result<()> {
    let detail = format!(
        "grant_id={};account_id={};trust_domain_id={};profile_id={};issuer_provider_id={}",
        grant.id,
        grant.account_id,
        grant.trust_domain_id,
        grant.profile_id,
        grant.issuer_provider_id
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().simple().to_string())
    .bind("private_acme.dns_grant.created")
    .bind(actor)
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
