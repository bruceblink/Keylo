use super::*;

/// Persist a validated OIDC relying-party registration without ever storing its secret in plaintext.
pub async fn create_oidc_client(
    pool: &PgPool,
    request: &CreateOidcClientRequest,
) -> Result<OidcClient> {
    create_oidc_client_with_scope(pool, request, None, None).await
}

/// Create a tenant client only while the delegated manager remains live and scoped.
pub async fn create_oidc_client_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    request: &CreateOidcClientRequest,
) -> Result<OidcClient> {
    create_oidc_client_with_scope(
        pool,
        request,
        Some(organization_id),
        Some(actor_principal_id),
    )
    .await
}

/// Persist a validated client with an immutable platform or organization scope.
async fn create_oidc_client_with_scope(
    pool: &PgPool,
    request: &CreateOidcClientRequest,
    organization_id: Option<&str>,
    actor_principal_id: Option<&str>,
) -> Result<OidcClient> {
    let mut transaction = pool.begin().await?;
    if let Some(organization_id) = organization_id {
        if let Some(actor_principal_id) = actor_principal_id {
            crate::db::organization::lock_active_organization_manager(
                &mut transaction,
                organization_id,
                actor_principal_id,
            )
            .await?;
        } else {
            lock_active_oidc_client_organization(&mut transaction, organization_id).await?;
        }
    } else {
        // 平台客户端只允许在显式 Global scope 中写入。
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let client = insert_oidc_client(&mut transaction, request, organization_id, None).await?;
    transaction.commit().await?;
    Ok(client)
}

/// Insert a validated registration in the caller's scoped transaction.
pub(super) async fn insert_oidc_client(
    transaction: &mut Transaction<'_, Postgres>,
    request: &CreateOidcClientRequest,
    organization_id: Option<&str>,
    application_id: Option<&str>,
) -> Result<OidcClient> {
    let secret_hash = request
        .client_secret
        .as_deref()
        .map(|secret| hash(secret, DEFAULT_COST))
        .transpose()?;
    let now = chrono::Local::now().naive_utc();
    let grant_types = request
        .grant_types
        .clone()
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);
    let scopes = request.scopes.clone().unwrap_or_else(|| {
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ]
    });
    let scope_kind = if organization_id.is_some() {
        OIDC_CLIENT_SCOPE_ORGANIZATION
    } else {
        OIDC_CLIENT_SCOPE_PLATFORM
    };
    let client = sqlx::query_as::<_, OidcClient>(
        r#"
        INSERT INTO oidc_clients
            (id, client_id, client_secret_hash, name, description, client_type,
             redirect_uris, grant_types, scopes, scope_kind, organization_id, application_id,
             created_at, updated_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$13,$12,$12)
        RETURNING id, client_id, name, description, client_type, redirect_uris,
                  grant_types, scopes, active, scope_kind, organization_id,
                  created_at, updated_at
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&request.client_id)
    .bind(secret_hash)
    .bind(&request.name)
    .bind(&request.description)
    .bind(&request.client_type)
    .bind(&request.redirect_uris)
    .bind(grant_types)
    .bind(scopes)
    .bind(scope_kind)
    .bind(organization_id)
    .bind(now)
    .bind(application_id)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(client)
}

/// Platform administration never lists tenant-owned relying parties implicitly.
pub async fn list_oidc_clients(pool: &PgPool) -> Result<Vec<OidcClient>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE scope_kind = 'platform' AND organization_id IS NULL ORDER BY created_at DESC",
    )
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(clients)
}

/// Return a bounded page of platform-scoped clients and whether another page exists.
pub async fn list_oidc_clients_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<OidcClient>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let mut clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE scope_kind = 'platform' AND organization_id IS NULL ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = clients.len() > limit as usize;
    if has_more {
        clients.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((clients, has_more))
}

/// Public protocol lookup uses globally unique client_id but preserves stored scope.
pub async fn get_oidc_client(pool: &PgPool, client_id: &str) -> Result<Option<OidcClient>> {
    let (mut transaction, visible) = begin_oidc_client_scope_transaction(pool, client_id).await?;
    if !visible {
        transaction.commit().await?;
        return Ok(None);
    }
    let client = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(client)
}

pub async fn get_platform_oidc_client(
    pool: &PgPool,
    client_id: &str,
) -> Result<Option<OidcClient>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let client = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE client_id = $1 AND scope_kind = 'platform' AND organization_id IS NULL",
    )
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(client)
}

/// Read organization clients only after the manager membership has set Tenant scope.
pub async fn list_oidc_clients_in_organization_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
) -> Result<Vec<OidcClient>> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE organization_id = $1 AND scope_kind = 'organization' ORDER BY created_at DESC",
    )
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(clients)
}

/// Return one organization client under an explicit Tenant transaction scope.
pub async fn get_oidc_client_in_organization_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    client_id: &str,
) -> Result<Option<OidcClient>> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let client = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE client_id = $1 AND organization_id = $2 AND scope_kind = 'organization'",
    )
    .bind(client_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(client)
}

/// Return a bounded organization page under an explicit Tenant transaction scope.
pub async fn list_oidc_clients_in_organization_page_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    limit: i64,
    offset: i64,
) -> Result<(Vec<OidcClient>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    let mut clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE organization_id = $1 AND scope_kind = 'organization' ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
    )
    .bind(organization_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = clients.len() > limit as usize;
    if has_more {
        clients.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((clients, has_more))
}

pub async fn list_oidc_clients_in_organization(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Vec<OidcClient>> {
    let mut transaction = pool.begin().await?;
    let active = set_oidc_source_scope(&mut transaction, Some(organization_id)).await?;
    if !active {
        transaction.commit().await?;
        return Ok(Vec::new());
    }
    let clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE organization_id = $1 AND scope_kind = 'organization' ORDER BY created_at DESC",
    )
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(clients)
}

/// Return a bounded page of clients owned by one organization.
pub async fn list_oidc_clients_in_organization_page(
    pool: &PgPool,
    organization_id: &str,
    limit: i64,
    offset: i64,
) -> Result<(Vec<OidcClient>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = pool.begin().await?;
    let active = set_oidc_source_scope(&mut transaction, Some(organization_id)).await?;
    if !active {
        transaction.commit().await?;
        return Ok((Vec::new(), false));
    }
    let mut clients = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE organization_id = $1 AND scope_kind = 'organization' ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
    )
    .bind(organization_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = clients.len() > limit as usize;
    if has_more {
        clients.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((clients, has_more))
}

pub async fn get_oidc_client_in_organization(
    pool: &PgPool,
    organization_id: &str,
    client_id: &str,
) -> Result<Option<OidcClient>> {
    let mut transaction = pool.begin().await?;
    let active = set_oidc_source_scope(&mut transaction, Some(organization_id)).await?;
    if !active {
        transaction.commit().await?;
        return Ok(None);
    }
    let client = sqlx::query_as::<_, OidcClient>(
        "SELECT id, client_id, name, description, client_type, redirect_uris, grant_types, scopes, active, scope_kind, organization_id, created_at, updated_at FROM oidc_clients WHERE client_id = $1 AND organization_id = $2 AND scope_kind = 'organization'",
    )
    .bind(client_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(client)
}

/// Return only the authentication material required by the token endpoint.
pub async fn get_oidc_client_secret_hash(
    pool: &PgPool,
    client_id: &str,
) -> Result<Option<OidcClientCredentialContext>> {
    let (mut transaction, visible) = begin_oidc_client_scope_transaction(pool, client_id).await?;
    if !visible {
        transaction.commit().await?;
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT client_type, client_secret_hash, active, scope_kind, organization_id FROM oidc_clients WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(|row| OidcClientCredentialContext {
        client_type: row.get("client_type"),
        client_secret_hash: row.get("client_secret_hash"),
        active: row.get("active"),
        scope_kind: row.get("scope_kind"),
        organization_id: row.get("organization_id"),
    }))
}

pub async fn get_active_authorization_code(
    pool: &PgPool,
    raw_code: &str,
) -> Result<Option<OidcAuthorizationCode>> {
    let (mut transaction, active_scope) = begin_oidc_code_scope_transaction(pool, raw_code).await?;
    if !active_scope {
        transaction.commit().await?;
        return Ok(None);
    }
    let row = sqlx::query_as::<_, (String, Option<String>, String, String, Vec<String>, Option<String>, String, i64)>(
        "SELECT client_id, organization_id, user_id, redirect_uri, scopes, nonce, code_challenge, extract(epoch from expires_at)::bigint FROM oidc_authorization_codes WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()",
    ).bind(authorization_code_hash(raw_code)).fetch_optional(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(row.map(
        |(
            client_id,
            organization_id,
            user_id,
            redirect_uri,
            scopes,
            nonce,
            code_challenge,
            expires_at,
        )| {
            OidcAuthorizationCode {
                client_id,
                organization_id,
                user_id,
                redirect_uri,
                scopes,
                nonce,
                code_challenge,
                expires_at,
            }
        },
    ))
}
