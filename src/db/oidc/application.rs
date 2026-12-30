use super::*;
use crate::models::ApplicationOidcClient;

/// Read only the client bound to this application in the caller's scope.
pub async fn get_application_oidc_client(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
) -> Result<Option<ApplicationOidcClient>> {
    Ok(sqlx::query_as::<_, ApplicationOidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types,
                scopes, active, scope_kind, organization_id, application_id, console_version,
                created_at, updated_at
         FROM oidc_clients WHERE organization_id = $1 AND application_id = $2",
    )
    .bind(organization_id)
    .bind(application_id)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Lock the application before its client, matching protocol issuance and revocation.
async fn lock_application(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT status FROM applications WHERE organization_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(application_id)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Create a validated client in the same transaction as the caller's audit and receipt.
pub async fn create_application_oidc_client(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
    request: &CreateOidcClientRequest,
) -> Result<ApplicationOidcClient> {
    if lock_application(transaction, organization_id, application_id)
        .await?
        .as_deref()
        != Some("active")
    {
        anyhow::bail!("oidc_application_inactive");
    }
    clients::insert_oidc_client(
        transaction,
        request,
        Some(organization_id),
        Some(application_id),
    )
    .await?;
    get_application_oidc_client(transaction, organization_id, application_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("oidc_application_client_missing"))
}

/// Lock the bound client and check the version used by the caller's precondition.
async fn lock_versioned_client(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
    expected_version: i64,
) -> Result<Option<ApplicationOidcClient>> {
    Ok(sqlx::query_as(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types,
                scopes, active, scope_kind, organization_id, application_id, console_version,
                created_at, updated_at
         FROM oidc_clients WHERE organization_id = $1 AND application_id = $2
           AND console_version = $3 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(application_id)
    .bind(expected_version)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Update a bound client only if its version still matches.
pub async fn update_application_oidc_client(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
    expected_version: i64,
    request: &UpdateOidcClientRequest,
) -> Result<Option<ApplicationOidcClient>> {
    let status = lock_application(transaction, organization_id, application_id).await?;
    if status.is_none() || (request.active == Some(true) && status.as_deref() != Some("active")) {
        return Ok(None);
    }
    let Some(client) = lock_versioned_client(
        transaction,
        organization_id,
        application_id,
        expected_version,
    )
    .await?
    else {
        return Ok(None);
    };
    writes::update_oidc_client_in_transaction(
        transaction,
        &client.client_id,
        Some(organization_id),
        request,
        None,
        false,
    )
    .await?;
    get_application_oidc_client(transaction, organization_id, application_id).await
}

/// Rotate only an active confidential client; pending codes are removed atomically.
pub async fn rotate_application_oidc_secret(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    application_id: &str,
    expected_version: i64,
    new_secret: &str,
) -> Result<Option<ApplicationOidcClient>> {
    if lock_application(transaction, organization_id, application_id)
        .await?
        .as_deref()
        != Some("active")
    {
        return Ok(None);
    }
    let Some(client) = lock_versioned_client(
        transaction,
        organization_id,
        application_id,
        expected_version,
    )
    .await?
    else {
        return Ok(None);
    };
    if !writes::rotate_oidc_secret_in_transaction(
        transaction,
        &client.client_id,
        Some(organization_id),
        new_secret,
    )
    .await?
    {
        return Ok(None);
    }
    get_application_oidc_client(transaction, organization_id, application_id).await
}
