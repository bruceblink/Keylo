use super::*;

/// Update a relying-party registration and remove pending codes when its grant boundary changes.
///
/// Audit and code invalidation share the transaction with the metadata update so an old code
/// cannot survive a disabled client or a changed redirect/scope/grant policy.
pub async fn update_oidc_client(
    pool: &PgPool,
    client_id: &str,
    request: &UpdateOidcClientRequest,
    actor: Option<&str>,
) -> Result<Option<OidcClient>> {
    update_oidc_client_scoped(pool, client_id, None, None, request, actor).await
}

/// Update one organization client only after locking the caller's live manager membership.
pub async fn update_oidc_client_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    client_id: &str,
    request: &UpdateOidcClientRequest,
    actor: Option<&str>,
) -> Result<Option<OidcClient>> {
    update_oidc_client_scoped(
        pool,
        client_id,
        Some(organization_id),
        Some(actor_principal_id),
        request,
        actor,
    )
    .await
}

/// Update metadata within one immutable client scope and invalidate pending codes atomically.
async fn update_oidc_client_scoped(
    pool: &PgPool,
    client_id: &str,
    organization_id: Option<&str>,
    actor_principal_id: Option<&str>,
    request: &UpdateOidcClientRequest,
    actor: Option<&str>,
) -> Result<Option<OidcClient>> {
    let mut transaction = pool.begin().await?;
    if let (Some(organization_id), Some(actor_principal_id)) = (organization_id, actor_principal_id)
    {
        crate::db::organization::lock_active_organization_manager(
            &mut transaction,
            organization_id,
            actor_principal_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let client = update_oidc_client_in_transaction(
        &mut transaction,
        client_id,
        organization_id,
        request,
        actor,
        true,
    )
    .await?;
    transaction.commit().await?;
    Ok(client)
}

/// Update a validated registration in a caller-owned scoped transaction.
pub(super) async fn update_oidc_client_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    client_id: &str,
    organization_id: Option<&str>,
    request: &UpdateOidcClientRequest,
    actor: Option<&str>,
    record_legacy_audit: bool,
) -> Result<Option<OidcClient>> {
    let now = chrono::Local::now().naive_utc();
    let previous = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $2::TEXT FOR UPDATE",
    )
    .bind(client_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(previous) = previous else {
        return Ok(None);
    };
    let client = sqlx::query_as::<_, OidcClient>("UPDATE oidc_clients SET name = COALESCE($2, name), description = COALESCE($3, description), redirect_uris = COALESCE($4, redirect_uris), grant_types = COALESCE($5, grant_types), scopes = COALESCE($6, scopes), active = COALESCE($7, active), updated_at = $8 WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $9::TEXT RETURNING id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at")
        .bind(client_id).bind(&request.name).bind(&request.description).bind(&request.redirect_uris).bind(&request.grant_types).bind(&request.scopes).bind(request.active).bind(now).bind(organization_id).fetch_one(&mut **transaction).await?;
    let trust_boundary_changed = previous.active
        && (!client.active
            || previous.redirect_uris != client.redirect_uris
            || previous.grant_types != client.grant_types
            || previous.scopes != client.scopes);
    if trust_boundary_changed {
        let invalidated_authorization_codes = sqlx::query(
            "DELETE FROM oidc_authorization_codes WHERE client_id = $1 AND consumed_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut **transaction)
        .await?
        .rows_affected();
        if record_legacy_audit {
            let event_type = if client.active {
                "oidc_client.reconfigured"
            } else {
                "oidc_client.disabled"
            };
            sqlx::query(
                "INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, $2, $3, $4)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(event_type)
            .bind(actor)
            .bind(format!(
                "client_id={}; organization_id={}; invalidated_authorization_codes={}",
                client_id,
                organization_id.unwrap_or(""),
                invalidated_authorization_codes
            ))
            .execute(&mut **transaction)
            .await?;
        }
    }
    Ok(Some(client))
}

/// Rotate only confidential-client credentials; public clients never own a reusable secret.
pub async fn rotate_oidc_client_secret(
    pool: &PgPool,
    client_id: &str,
    new_secret: &str,
) -> Result<bool> {
    rotate_oidc_client_secret_scoped(pool, client_id, new_secret, None, None).await
}

pub async fn rotate_oidc_client_secret_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    client_id: &str,
    new_secret: &str,
) -> Result<bool> {
    rotate_oidc_client_secret_scoped(
        pool,
        client_id,
        new_secret,
        Some(organization_id),
        Some(actor_principal_id),
    )
    .await
}

/// Rotate credentials inside the same immutable scope and invalidate pending codes.
async fn rotate_oidc_client_secret_scoped(
    pool: &PgPool,
    client_id: &str,
    new_secret: &str,
    organization_id: Option<&str>,
    actor_principal_id: Option<&str>,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    if let (Some(organization_id), Some(actor_principal_id)) = (organization_id, actor_principal_id)
    {
        crate::db::organization::lock_active_organization_manager(
            &mut transaction,
            organization_id,
            actor_principal_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let rotated =
        rotate_oidc_secret_in_transaction(&mut transaction, client_id, organization_id, new_secret)
            .await?;
    transaction.commit().await?;
    Ok(rotated)
}

/// Rotate a confidential client's secret and invalidate its pending codes together.
pub(super) async fn rotate_oidc_secret_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    client_id: &str,
    organization_id: Option<&str>,
    new_secret: &str,
) -> Result<bool> {
    let secret_hash = hash(new_secret, DEFAULT_COST)?;
    let result = sqlx::query(
        "UPDATE oidc_clients SET client_secret_hash = $2, updated_at = NOW() WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $3::TEXT AND client_type = 'confidential' AND active = TRUE",
    )
    .bind(client_id)
    .bind(secret_hash)
    .bind(organization_id)
    .execute(&mut **transaction)
    .await?;
    if result.rows_affected() > 0 {
        sqlx::query(
            "DELETE FROM oidc_authorization_codes WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $2::TEXT AND consumed_at IS NULL",
        )
        .bind(client_id)
        .bind(organization_id)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(result.rows_affected() > 0)
}
