use super::*;

/// Serialize grants with application disable and client changes. Application
/// writers lock the application first, then the client; independent clients
/// only need the client lock.
async fn lock_active_oidc_registration(
    transaction: &mut Transaction<'_, Postgres>,
    client_id: &str,
    organization_id: Option<&str>,
) -> Result<bool> {
    let locator: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT application_id FROM oidc_clients
         WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $2::TEXT",
    )
    .bind(client_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((application_id,)) = locator else {
        return Ok(false);
    };
    if let Some(application_id) = application_id {
        let status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM applications WHERE id = $1 AND organization_id = $2 FOR SHARE",
        )
        .bind(application_id)
        .bind(organization_id)
        .fetch_optional(&mut **transaction)
        .await?;
        if status.as_deref() != Some("active") {
            return Ok(false);
        }
    }
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT active FROM oidc_clients
         WHERE client_id = $1 AND organization_id IS NOT DISTINCT FROM $2::TEXT FOR SHARE",
    )
    .bind(client_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(active == Some(true))
}

/// Store an authorization code as a hash; the raw value is only ever returned to its redirect URI.
pub async fn create_authorization_code(
    pool: &PgPool,
    raw_code: &str,
    authorization: &OidcAuthorizationCode,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if let Some(organization_id) = authorization.organization_id.as_deref() {
        // Membership writers lock the organization exclusively before revoking
        // pending codes. Serialize issuance with that transaction so an INSERT
        // cannot appear after its revocation scan using an older live snapshot.
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT status = 'active' FROM organizations WHERE id = $1 FOR SHARE",
        )
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if active != Some(true) {
            anyhow::bail!("oidc_client_user_context_inactive");
        }
        if !set_oidc_source_scope(&mut transaction, Some(organization_id)).await? {
            anyhow::bail!("oidc_client_user_context_inactive");
        }
    }
    if !lock_active_oidc_registration(
        &mut transaction,
        &authorization.client_id,
        authorization.organization_id.as_deref(),
    )
    .await?
    {
        anyhow::bail!("oidc_client_user_context_inactive");
    }

    let result = sqlx::query(
        r#"
        INSERT INTO oidc_authorization_codes
            (id, code_hash, client_id, organization_id, user_id, redirect_uri,
             scopes, nonce, code_challenge, code_challenge_method, expires_at)
        SELECT $1, $2, client.client_id, client.organization_id, user_account.id,
               $6, $7, $8, $9, 'S256', to_timestamp($10)
        FROM oidc_clients AS client
        INNER JOIN users AS user_account ON user_account.id = $5 AND user_account.active = TRUE
        INNER JOIN principals AS principal
            ON principal.principal_type = 'user'
           AND principal.ref_id = user_account.id
           AND principal.active = TRUE
        WHERE client.client_id = $3
          AND client.active = TRUE
          AND $6 = ANY(client.redirect_uris)
          AND $7 <@ client.scopes
          AND 'authorization_code' = ANY(client.grant_types)
          AND client.organization_id IS NOT DISTINCT FROM $4::TEXT
          AND (
              (client.scope_kind = 'platform' AND client.organization_id IS NULL)
              OR (
                  client.scope_kind = 'organization'
                  AND client.organization_id IS NOT NULL
                  AND EXISTS (
                      SELECT 1
                      FROM organizations AS organization
                      INNER JOIN organization_memberships AS membership
                          ON membership.organization_id = organization.id
                         AND membership.principal_id = principal.id
                      WHERE organization.id = client.organization_id
                        AND organization.status = 'active'
                        AND membership.status = 'active'
                  )
              )
          )
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(authorization_code_hash(raw_code))
    .bind(&authorization.client_id)
    .bind(&authorization.organization_id)
    .bind(&authorization.user_id)
    .bind(&authorization.redirect_uri)
    .bind(&authorization.scopes)
    .bind(&authorization.nonce)
    .bind(&authorization.code_challenge)
    .bind(authorization.expires_at)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() != 1 {
        anyhow::bail!("oidc_client_user_context_inactive");
    }
    transaction.commit().await?;
    Ok(())
}

/// Atomically mark a valid authorization code as consumed and return its immutable grant context.
pub async fn consume_authorization_code(
    pool: &PgPool,
    raw_code: &str,
) -> Result<Option<OidcAuthorizationCode>> {
    let Some(code) = get_active_authorization_code(pool, raw_code).await? else {
        return Ok(None);
    };
    consume_authorization_code_for_client(
        pool,
        raw_code,
        &code.client_id,
        code.organization_id.as_deref(),
    )
    .await
}

/// Atomically consume a code only while its exact client and user tenant context remains live.
pub async fn consume_authorization_code_for_client(
    pool: &PgPool,
    raw_code: &str,
    expected_client_id: &str,
    expected_organization_id: Option<&str>,
) -> Result<Option<OidcAuthorizationCode>> {
    let mut transaction = pool.begin().await?;
    if !set_oidc_source_scope(&mut transaction, expected_organization_id).await? {
        transaction.commit().await?;
        return Ok(None);
    }
    if let Some(organization_id) = expected_organization_id {
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT status = 'active' FROM organizations WHERE id = $1 FOR SHARE",
        )
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if active != Some(true) {
            return Ok(None);
        }
    }
    if !lock_active_oidc_registration(
        &mut transaction,
        expected_client_id,
        expected_organization_id,
    )
    .await?
    {
        return Ok(None);
    }
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            String,
            String,
            Vec<String>,
            Option<String>,
            String,
            i64,
        ),
    >(
        r#"
        UPDATE oidc_authorization_codes AS auth_code
        SET consumed_at = NOW()
        FROM oidc_clients AS client, users AS user_account, principals AS principal
        WHERE auth_code.code_hash = $1
          AND auth_code.consumed_at IS NULL
          AND auth_code.expires_at > NOW()
          AND auth_code.client_id = $2
          AND auth_code.organization_id IS NOT DISTINCT FROM $3::TEXT
          AND client.client_id = auth_code.client_id
          AND client.organization_id IS NOT DISTINCT FROM auth_code.organization_id
          AND client.active = TRUE
          AND user_account.id = auth_code.user_id
          AND user_account.active = TRUE
          AND principal.principal_type = 'user'
          AND principal.ref_id = user_account.id
          AND principal.active = TRUE
          AND (
              (client.scope_kind = 'platform' AND client.organization_id IS NULL)
              OR (
                  client.scope_kind = 'organization'
                  AND client.organization_id IS NOT NULL
                  AND EXISTS (
                      SELECT 1
                      FROM organizations AS organization
                      INNER JOIN organization_memberships AS membership
                          ON membership.organization_id = organization.id
                         AND membership.principal_id = principal.id
                      WHERE organization.id = client.organization_id
                        AND organization.status = 'active'
                        AND membership.status = 'active'
                  )
              )
          )
        RETURNING auth_code.client_id, auth_code.organization_id,
                  auth_code.user_id, auth_code.redirect_uri,
                  auth_code.scopes, auth_code.nonce,
                  auth_code.code_challenge,
                  extract(epoch from auth_code.expires_at)::bigint
        "#,
    )
    .bind(authorization_code_hash(raw_code))
    .bind(expected_client_id)
    .bind(expected_organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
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

/// Check a public relying-party lookup without exposing a disabled tenant as usable.
pub async fn oidc_client_context_is_active(pool: &PgPool, client_id: &str) -> Result<bool> {
    let (mut transaction, visible) = begin_oidc_client_scope_transaction(pool, client_id).await?;
    if !visible {
        transaction.commit().await?;
        return Ok(false);
    }
    let active = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM oidc_clients AS client
            LEFT JOIN organizations AS organization ON organization.id = client.organization_id
            WHERE client.client_id = $1
              AND client.active = TRUE
              AND (client.application_id IS NULL OR EXISTS (
                  SELECT 1 FROM applications AS app WHERE app.id = client.application_id
                    AND app.organization_id = client.organization_id AND app.status = 'active'
              ))
              AND (
                  (client.scope_kind = 'platform' AND client.organization_id IS NULL)
                  OR (
                      client.scope_kind = 'organization'
                      AND client.organization_id IS NOT NULL
                      AND organization.status = 'active'
                  )
              )
        )
        "#,
    )
    .bind(client_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(active)
}

/// Recheck exact client scope plus the human Principal and active membership.
/// This also serves issued access tokens at UserInfo, whose lifecycle is
/// unchanged by application status; new grants check the application separately.
pub async fn oidc_client_user_context_is_active(
    pool: &PgPool,
    client_id: &str,
    user_id: &str,
    expected_organization_id: Option<&str>,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    if !set_oidc_source_scope(&mut transaction, expected_organization_id).await? {
        return Ok(false);
    }
    let active = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM oidc_clients AS client
            INNER JOIN users AS user_account ON user_account.id = $2 AND user_account.active = TRUE
            INNER JOIN principals AS principal
                ON principal.principal_type = 'user'
               AND principal.ref_id = user_account.id
               AND principal.active = TRUE
            WHERE client.client_id = $1
              AND client.active = TRUE
              AND client.organization_id IS NOT DISTINCT FROM $3::TEXT
              AND (
                  (client.scope_kind = 'platform' AND client.organization_id IS NULL)
                  OR (
                      client.scope_kind = 'organization'
                      AND client.organization_id IS NOT NULL
                      AND EXISTS (
                          SELECT 1
                          FROM organizations AS organization
                          INNER JOIN organization_memberships AS membership
                              ON membership.organization_id = organization.id
                             AND membership.principal_id = principal.id
                          WHERE organization.id = client.organization_id
                            AND organization.status = 'active'
                            AND membership.status = 'active'
                      )
                  )
              )
        )
        "#,
    )
    .bind(client_id)
    .bind(user_id)
    .bind(expected_organization_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(active)
}
