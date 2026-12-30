use anyhow::Result;
use bcrypt::{hash, DEFAULT_COST};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    authorization_code_hash, browser_session_hash, CreateOidcClientRequest, OidcAuthorizationCode,
    OidcBrowserSession, OidcClient, UpdateOidcClientRequest, OIDC_CLIENT_SCOPE_ORGANIZATION,
    OIDC_CLIENT_SCOPE_PLATFORM,
};

#[derive(Debug, Clone)]
pub struct OidcClientCredentialContext {
    pub client_type: String,
    pub client_secret_hash: Option<String>,
    pub active: bool,
    pub scope_kind: String,
    pub organization_id: Option<String>,
}

/// Select the transaction scope for an OIDC object that already carries an
/// organization ID. Public protocol flows may not have an authenticated
/// principal, so the source organization is verified as active and then used
/// to bind the transaction to its Tenant. Platform or missing rows use the
/// explicit Global scope.
async fn set_oidc_source_scope(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: Option<&str>,
) -> Result<bool> {
    // Every source locator starts from an explicit scope. The helper may
    // narrow it to the active source Tenant after the organization is read.
    crate::db::set_global_scope(transaction).await?;
    let Some(organization_id) = organization_id else {
        return Ok(true);
    };

    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM organizations AS organization
             INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
             WHERE organization.id = $1
               AND organization.status = 'active'
               AND tenant.status = 'active'
         )",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await?;
    if !active {
        return Ok(false);
    }

    crate::db::set_public_tenant_context_for_organization(transaction, organization_id).await?;
    Ok(true)
}

/// Locate a public client, bind its source Tenant, and keep the transaction
/// open for the caller's actual query. The initial locator is deliberately
/// reduced to scope metadata; full client data is read only after the scope is
/// selected. Inactive organizations are treated as an unavailable client.
async fn begin_oidc_client_scope_transaction<'a>(
    pool: &'a PgPool,
    client_id: &str,
) -> Result<(Transaction<'a, Postgres>, bool)> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let locator = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT scope_kind, organization_id FROM oidc_clients WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((scope_kind, organization_id)) = locator else {
        return Ok((transaction, false));
    };

    match (scope_kind.as_str(), organization_id.as_deref()) {
        (OIDC_CLIENT_SCOPE_PLATFORM, None) => {
            crate::db::set_global_scope(&mut transaction).await?;
        }
        (OIDC_CLIENT_SCOPE_ORGANIZATION, Some(organization_id)) => {
            if !set_oidc_source_scope(&mut transaction, Some(organization_id)).await? {
                return Ok((transaction, false));
            }
        }
        _ => anyhow::bail!("oidc_client_scope_invalid"),
    }
    Ok((transaction, true))
}

/// Locate an authorization code's organization and bind its transaction
/// before reading or consuming any code payload.
async fn begin_oidc_code_scope_transaction<'a>(
    pool: &'a PgPool,
    raw_code: &str,
) -> Result<(Transaction<'a, Postgres>, bool)> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let locator = sqlx::query_scalar::<_, Option<String>>(
        "SELECT organization_id FROM oidc_authorization_codes WHERE code_hash = $1",
    )
    .bind(authorization_code_hash(raw_code))
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(organization_id) = locator else {
        return Ok((transaction, false));
    };
    let active = set_oidc_source_scope(&mut transaction, organization_id.as_deref()).await?;
    Ok((transaction, active))
}

/// Lock a live organization before a relying party becomes tenant-owned.
async fn lock_active_oidc_client_organization(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
) -> Result<()> {
    // The organization lock is the first protected lookup in this transaction.
    // Bootstrap an unset transaction to Global so FORCE RLS can evaluate it;
    // preserve any already selected Tenant or Global scope.
    crate::db::ensure_scope_for_lookup(transaction).await?;
    let status = sqlx::query_scalar::<_, String>(
        "SELECT status FROM organizations WHERE id = $1 FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if status.as_deref() != Some("active") {
        anyhow::bail!("organization_oidc_client_context_inactive");
    }
    Ok(())
}

mod application;
mod browser;
mod clients;
mod protocol;
mod writes;

pub use application::*;
pub use browser::*;
pub use clients::*;
pub use protocol::*;
pub use writes::*;
