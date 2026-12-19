use anyhow::Result;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::db::token_hash;

#[derive(Debug, Clone, serde::Serialize)]
pub struct RefreshSessionInfo {
    pub id: String,
    pub principal_id: String,
    pub client_id: String,
    pub organization_id: Option<String>,
    pub login_ip: Option<String>,
    pub user_agent: Option<String>,
    pub current_access_jti: String,
    pub issued_at: i64,
    pub rotated_at: Option<i64>,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub revoke_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedRefreshSession {
    pub session_id: String,
    pub principal_id: String,
    pub client_id: String,
    pub organization_id: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeRefreshSessionResult {
    Consumed(ConsumedRefreshSession),
    NotFound,
    Replayed { session_id: String },
    OrganizationScopeMismatch,
    OrganizationContextInactive,
}

pub struct CreateRefreshSessionParams<'a> {
    pub session_id: &'a str,
    pub principal_id: &'a str,
    pub client_id: &'a str,
    pub organization_id: Option<&'a str>,
    pub refresh_token_id: &'a str,
    pub refresh_token: &'a str,
    pub access_jti: &'a str,
    pub login_ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub expires_at: i64,
}

/// Start a refresh-session transaction in explicit Global scope.
///
/// Legacy compatibility operations often receive only a session, principal,
/// or client identifier. They may therefore span more than one Tenant and
/// must use Global scope unless an exact organization source is resolved in
/// the same transaction.
async fn begin_refresh_global_transaction<'a>(
    pool: &'a PgPool,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

/// Select the source scope for an organization-targeted compatibility query.
///
/// The organization and Tenant are resolved after Global scope is selected.
/// Active records narrow the transaction to the source Tenant. An inactive
/// organization remains in explicit Global scope so cleanup and revocation can
/// still close its rows. A missing organization is invalid persisted state and
/// fails closed.
async fn set_refresh_source_scope(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<()> {
    crate::db::set_global_scope(transaction).await?;
    let context = sqlx::query_as::<_, (String, String)>(
        "SELECT organization.status, tenant.status
         FROM organizations AS organization
         INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
         WHERE organization.id = $1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((organization_status, tenant_status)) = context else {
        anyhow::bail!("refresh_session_organization_not_found");
    };
    if organization_status == "active" && tenant_status == "active" {
        crate::db::set_public_tenant_context_for_organization(transaction, organization_id).await?;
    }
    Ok(())
}

/// Resolve the one non-platform organization used by a compatibility update.
///
/// These APIs do not accept an organization selector. Updating rows from more
/// than one Tenant in one unscoped statement would bypass the future RLS
/// boundary, so the operation fails closed when more than one organization is
/// present. Platform rows are handled separately in Global scope.
async fn resolve_single_refresh_organization(
    transaction: &mut Transaction<'_, Postgres>,
    principal_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<Option<String>> {
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT organization_id
         FROM refresh_sessions
         WHERE organization_id IS NOT NULL
           AND ($1::text IS NULL OR principal_id = $1)
           AND ($2::text IS NULL OR client_id = $2)
         ORDER BY organization_id",
    )
    .bind(principal_id)
    .bind(client_id)
    .fetch_all(&mut **transaction)
    .await?;
    match rows.as_slice() {
        [] => Ok(None),
        [organization_id] => Ok(Some(organization_id.clone())),
        _ => anyhow::bail!("refresh_session_multiple_organizations"),
    }
}

/// Lock the rows that make an organization-scoped session valid and report
/// whether the context is still usable. Lifecycle writers use the same lock
/// order, so the result is evaluated against a committed state before a
/// session is inserted or rotated.
async fn lock_active_organization_session_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    principal_id: &str,
) -> Result<bool> {
    let organization = sqlx::query(
        r#"
        SELECT status, kind
        FROM organizations
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(organization) = organization else {
        return Ok(false);
    };
    let organization_status: String = organization.get("status");
    let organization_kind: String = organization.get("kind");
    if organization_status != "active" {
        return Ok(false);
    }

    let principal = sqlx::query(
        r#"
        SELECT principal_type, ref_id, active
        FROM principals
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(principal_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(principal) = principal else {
        return Ok(false);
    };
    let principal_type: String = principal.get("principal_type");
    let principal_ref_id: String = principal.get("ref_id");
    let principal_active: bool = principal.get("active");
    if !principal_active || principal_type != "user" {
        return Ok(false);
    }

    let user = sqlx::query(
        r#"
        SELECT active, user_class
        FROM users
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(principal_ref_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(user) = user else {
        return Ok(false);
    };
    let user_active: bool = user.get("active");
    let user_class: Option<String> = user.get("user_class");
    let user_class_valid = matches!(
        user_class.as_deref(),
        Some("internal_employee" | "external_customer")
    );
    if !user_active
        || !user_class_valid
        || (user_class.as_deref() == Some("external_customer") && organization_kind != "customer")
    {
        return Ok(false);
    }

    let membership = sqlx::query(
        r#"
        SELECT status
        FROM organization_memberships
        WHERE organization_id = $1 AND principal_id = $2
        FOR UPDATE
        "#,
    )
    .bind(organization_id)
    .bind(principal_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(membership) = membership else {
        return Ok(false);
    };
    let membership_status: String = membership.get("status");
    Ok(membership_status == "active")
}

/// Creates a refresh session plus its first hashed token record.
///
/// When `organization_id` is set, the transaction rejects inactive organization
/// context with `organization_session_context_inactive` before writing either row.
pub async fn create_refresh_session(
    pool: &PgPool,
    params: CreateRefreshSessionParams<'_>,
) -> Result<()> {
    // Store the immutable session scope alongside the token hash so later
    // refreshes can prove that a signed organization context still matches it.
    let mut tx = begin_refresh_global_transaction(pool).await?;
    let refresh_token_hash = token_hash(params.refresh_token);

    if let Some(organization_id) = params.organization_id {
        if !lock_active_organization_session_context(&mut tx, organization_id, params.principal_id)
            .await?
        {
            anyhow::bail!("organization_session_context_inactive");
        }
        crate::db::set_tenant_context_for_organization(
            &mut tx,
            params.principal_id,
            organization_id,
        )
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO refresh_sessions
            (id, principal_id, client_id, current_refresh_token_id, current_access_jti,
             organization_id, login_ip, user_agent, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, to_timestamp($9))
        "#,
    )
    .bind(params.session_id)
    .bind(params.principal_id)
    .bind(params.client_id)
    .bind(params.refresh_token_id)
    .bind(params.access_jti)
    .bind(params.organization_id)
    .bind(params.login_ip)
    .bind(params.user_agent)
    .bind(params.expires_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO refresh_session_tokens (token_id, session_id, token_hash, expires_at)
        VALUES ($1, $2, $3, to_timestamp($4))
        "#,
    )
    .bind(params.refresh_token_id)
    .bind(params.session_id)
    .bind(refresh_token_hash)
    .bind(params.expires_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// Atomically consumes one refresh token and stores its replacement.
///
/// The signed `expected_organization_id` must match the persisted session scope;
/// a mismatch returns `OrganizationScopeMismatch` and leaves both token rows unchanged.
pub async fn consume_and_rotate_refresh_session(
    pool: &PgPool,
    refresh_token: &str,
    expected_organization_id: Option<&str>,
    new_refresh_token_id: &str,
    new_refresh_token: &str,
    new_access_jti: &str,
) -> Result<ConsumeRefreshSessionResult> {
    // Read the session identity first, then lock the organization context before
    // locking refresh rows. Lifecycle writers use that same order when revoking
    // sessions, which prevents a stale membership check from authorizing rotation.
    let mut tx = begin_refresh_global_transaction(pool).await?;
    let refresh_token_hash = token_hash(refresh_token);
    let new_refresh_token_hash = token_hash(new_refresh_token);

    let candidate = sqlx::query(
        r#"
        SELECT rst.session_id, rs.principal_id, rs.organization_id
        FROM refresh_session_tokens rst
        INNER JOIN refresh_sessions rs ON rs.id = rst.session_id
        WHERE rst.token_hash = $1
        "#,
    )
    .bind(&refresh_token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(candidate) = candidate else {
        tx.commit().await?;
        return Ok(ConsumeRefreshSessionResult::NotFound);
    };

    let candidate_session_id: String = candidate.get("session_id");
    let candidate_principal_id: String = candidate.get("principal_id");
    let candidate_organization_id: Option<String> = candidate.get("organization_id");
    if candidate_organization_id.as_deref() != expected_organization_id {
        // A mismatch must not consume the token or revoke the stored session:
        // callers map this to an invalid token without changing valid state.
        tx.commit().await?;
        return Ok(ConsumeRefreshSessionResult::OrganizationScopeMismatch);
    }

    if let Some(organization_id) = candidate_organization_id.as_deref() {
        let context_active = lock_active_organization_session_context(
            &mut tx,
            organization_id,
            &candidate_principal_id,
        )
        .await?;
        if !context_active {
            // Revoke the session while the context lock is held. The lifecycle
            // reason wins when another writer already revoked the same session.
            sqlx::query(
                r#"
                UPDATE refresh_sessions
                SET revoked_at = COALESCE(revoked_at, NOW()),
                    revoke_reason = COALESCE(revoke_reason, 'organization_context_inactive')
                WHERE id = $1
                "#,
            )
            .bind(&candidate_session_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(ConsumeRefreshSessionResult::OrganizationContextInactive);
        }
        crate::db::set_tenant_context_for_organization(
            &mut tx,
            &candidate_principal_id,
            organization_id,
        )
        .await?;
    }

    let row = sqlx::query(
        r#"
        SELECT
            rst.token_id,
            rst.session_id,
            rst.consumed_at,
            rst.revoked_at AS token_revoked_at,
            rst.expires_at > NOW() AS token_active,
            rs.principal_id,
            rs.client_id,
            rs.organization_id,
            rs.revoked_at AS session_revoked_at,
            rs.expires_at > NOW() AS session_active,
            extract(epoch from rs.expires_at)::bigint AS session_expires_at
        FROM refresh_session_tokens rst
        INNER JOIN refresh_sessions rs ON rs.id = rst.session_id
        WHERE rst.token_hash = $1
        FOR UPDATE OF rst, rs
        "#,
    )
    .bind(refresh_token_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.commit().await?;
        return Ok(ConsumeRefreshSessionResult::NotFound);
    };

    let session_id: String = row.get("session_id");
    let token_active: bool = row.get("token_active");
    let session_active: bool = row.get("session_active");
    let token_consumed = row
        .get::<Option<chrono::NaiveDateTime>, _>("consumed_at")
        .is_some();
    let token_revoked = row
        .get::<Option<chrono::NaiveDateTime>, _>("token_revoked_at")
        .is_some();
    let session_revoked = row
        .get::<Option<chrono::NaiveDateTime>, _>("session_revoked_at")
        .is_some();

    if !token_active || !session_active {
        tx.commit().await?;
        return Ok(ConsumeRefreshSessionResult::NotFound);
    }

    let organization_id: Option<String> = row.get("organization_id");

    if token_consumed || token_revoked || session_revoked {
        sqlx::query(
            r#"
            UPDATE refresh_sessions
            SET revoked_at = COALESCE(revoked_at, NOW()),
                revoke_reason = COALESCE(revoke_reason, 'refresh_token_replay')
            WHERE id = $1
            "#,
        )
        .bind(&session_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return Ok(ConsumeRefreshSessionResult::Replayed { session_id });
    }

    let session_expires_at: i64 = row.get("session_expires_at");
    let principal_id: String = row.get("principal_id");
    let client_id: String = row.get("client_id");

    sqlx::query(
        r#"
        UPDATE refresh_session_tokens
        SET consumed_at = NOW()
        WHERE token_hash = $1
        "#,
    )
    .bind(token_hash(refresh_token))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO refresh_session_tokens (token_id, session_id, token_hash, expires_at)
        VALUES ($1, $2, $3, to_timestamp($4))
        "#,
    )
    .bind(new_refresh_token_id)
    .bind(&session_id)
    .bind(new_refresh_token_hash)
    .bind(session_expires_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET current_refresh_token_id = $2,
            current_access_jti = $3,
            rotated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(&session_id)
    .bind(new_refresh_token_id)
    .bind(new_access_jti)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(ConsumeRefreshSessionResult::Consumed(
        ConsumedRefreshSession {
            session_id,
            principal_id,
            client_id,
            organization_id,
            expires_at: session_expires_at,
        },
    ))
}

pub async fn revoke_refresh_session(
    pool: &PgPool,
    session_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    let organization_id: Option<String> =
        sqlx::query_scalar("SELECT organization_id FROM refresh_sessions WHERE id = $1")
            .bind(session_id)
            .fetch_optional(&mut *transaction)
            .await?
            .flatten();
    if let Some(organization_id) = organization_id.as_deref() {
        set_refresh_source_scope(&mut transaction, organization_id).await?;
    }
    let result = sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = COALESCE(revoked_at, NOW()),
            revoke_reason = COALESCE(revoke_reason, $2)
        WHERE id = $1
        "#,
    )
    .bind(session_id)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(result.rows_affected() > 0)
}

pub async fn revoke_refresh_session_by_token(
    pool: &PgPool,
    refresh_token: &str,
    reason: Option<&str>,
) -> Result<Option<String>> {
    let mut tx = begin_refresh_global_transaction(pool).await?;
    let refresh_token_hash = token_hash(refresh_token);

    let row = sqlx::query(
        r#"
        SELECT refresh_session_tokens.session_id, refresh_sessions.organization_id
        FROM refresh_session_tokens
        INNER JOIN refresh_sessions
            ON refresh_sessions.id = refresh_session_tokens.session_id
        WHERE token_hash = $1
        FOR UPDATE
        "#,
    )
    .bind(&refresh_token_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.commit().await?;
        return Ok(None);
    };

    let session_id: String = row.get("session_id");
    let organization_id: Option<String> = row.get("organization_id");
    if let Some(organization_id) = organization_id.as_deref() {
        set_refresh_source_scope(&mut tx, organization_id).await?;
    }
    sqlx::query(
        r#"
        UPDATE refresh_session_tokens
        SET revoked_at = COALESCE(revoked_at, NOW())
        WHERE token_hash = $1
        "#,
    )
    .bind(&refresh_token_hash)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = COALESCE(revoked_at, NOW()),
            revoke_reason = COALESCE(revoke_reason, $2)
        WHERE id = $1
        "#,
    )
    .bind(&session_id)
    .bind(reason)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Some(session_id))
}

pub async fn list_refresh_sessions_for_principal(
    pool: &PgPool,
    principal_id: &str,
    include_revoked: bool,
) -> Result<Vec<RefreshSessionInfo>> {
    list_refresh_sessions_for_principal_paginated(pool, principal_id, include_revoked, i64::MAX, 0)
        .await
}

/// List one Principal's refresh sessions with the same bounded pagination contract as the
/// global session endpoint. The compatibility wrapper above keeps existing callers unbounded.
pub async fn list_refresh_sessions_for_principal_paginated(
    pool: &PgPool,
    principal_id: &str,
    include_revoked: bool,
    limit: i64,
    offset: i64,
) -> Result<Vec<RefreshSessionInfo>> {
    Ok(
        list_refresh_sessions_for_principal_page(
            pool,
            principal_id,
            include_revoked,
            limit,
            offset,
        )
        .await?
        .0,
    )
}

/// Lists one Principal's refresh-session page and reports whether another page exists.
pub async fn list_refresh_sessions_for_principal_page(
    pool: &PgPool,
    principal_id: &str,
    include_revoked: bool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<RefreshSessionInfo>, bool)> {
    list_refresh_sessions_in_organization_page(
        pool,
        None,
        include_revoked,
        Some(principal_id),
        None,
        None,
        limit,
        offset,
    )
    .await
}

pub async fn list_refresh_sessions(
    pool: &PgPool,
    include_revoked: bool,
    principal_id: Option<&str>,
    client_id: Option<&str>,
    login_ip: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<RefreshSessionInfo>> {
    list_refresh_sessions_in_organization(
        pool,
        None,
        include_revoked,
        principal_id,
        client_id,
        login_ip,
        limit,
        offset,
    )
    .await
}

/// List sessions with an optional exact organization filter; `None` keeps the
/// existing global view, while `Some(id)` exposes only that tenant's sessions.
#[allow(clippy::too_many_arguments)]
pub async fn list_refresh_sessions_in_organization(
    pool: &PgPool,
    organization_id: Option<&str>,
    include_revoked: bool,
    principal_id: Option<&str>,
    client_id: Option<&str>,
    login_ip: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<RefreshSessionInfo>> {
    Ok(list_refresh_sessions_in_organization_page(
        pool,
        organization_id,
        include_revoked,
        principal_id,
        client_id,
        login_ip,
        limit,
        offset,
    )
    .await?
    .0)
}

/// Lists one bounded refresh-session page and reports whether another page exists.
///
/// Session metadata is still selected without refresh-token material; the extra
/// row only supports the pagination flag and never escapes this function.
#[allow(clippy::too_many_arguments)]
pub async fn list_refresh_sessions_in_organization_page(
    pool: &PgPool,
    organization_id: Option<&str>,
    include_revoked: bool,
    principal_id: Option<&str>,
    client_id: Option<&str>,
    login_ip: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<RefreshSessionInfo>, bool)> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    if let Some(organization_id) = organization_id {
        set_refresh_source_scope(&mut transaction, organization_id).await?;
    }
    let limit = limit.max(0);
    let rows = sqlx::query(
        r#"
        SELECT
            id,
            principal_id,
            client_id,
            organization_id,
            login_ip,
            user_agent,
            current_access_jti,
            extract(epoch from issued_at)::bigint AS issued_at,
            extract(epoch from rotated_at)::bigint AS rotated_at,
            extract(epoch from expires_at)::bigint AS expires_at,
            extract(epoch from revoked_at)::bigint AS revoked_at,
            revoke_reason
        FROM refresh_sessions
        WHERE ($1 OR revoked_at IS NULL)
          AND ($2::text IS NULL OR organization_id = $2)
          AND ($3::text IS NULL OR principal_id = $3)
          AND ($4::text IS NULL OR client_id = $4)
          AND ($5::text IS NULL OR login_ip = $5)
        ORDER BY issued_at DESC, id DESC
        LIMIT $6 OFFSET $7
        "#,
    )
    .bind(include_revoked)
    .bind(organization_id)
    .bind(principal_id)
    .bind(client_id)
    .bind(login_ip)
    .bind(limit.saturating_add(1))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;

    let has_more = rows.len() > limit as usize;
    let mut sessions = rows
        .into_iter()
        .map(|row| RefreshSessionInfo {
            id: row.get("id"),
            principal_id: row.get("principal_id"),
            client_id: row.get("client_id"),
            organization_id: row.get("organization_id"),
            login_ip: row.get("login_ip"),
            user_agent: row.get("user_agent"),
            current_access_jti: row.get("current_access_jti"),
            issued_at: row.get("issued_at"),
            rotated_at: row.get("rotated_at"),
            expires_at: row.get("expires_at"),
            revoked_at: row.get("revoked_at"),
            revoke_reason: row.get("revoke_reason"),
        })
        .collect::<Vec<_>>();
    sessions.truncate(limit as usize);
    transaction.commit().await?;
    Ok((sessions, has_more))
}

/// List refresh sessions inside an explicitly verified Tenant or Global scope.
/// Tenant scope is derived from an active membership in the same transaction;
/// a missing principal or a mismatched organization fails before any rows are read.
#[allow(clippy::too_many_arguments)]
pub async fn list_refresh_sessions_in_verified_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    include_revoked: bool,
    filter_principal_id: Option<&str>,
    client_id: Option<&str>,
    login_ip: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<RefreshSessionInfo>, bool)> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    if let Some(organization_id) = organization_id {
        if let Some(principal_id) = principal_id {
            crate::db::set_tenant_context_for_organization(
                &mut transaction,
                principal_id,
                organization_id,
            )
            .await?;
        } else {
            // A Global administrator may use organization_id as a SQL filter.
            // Keep the transaction Global; never treat the filter as a Tenant
            // context without an active membership to verify.
            crate::db::set_global_scope(&mut transaction).await?;
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }

    let limit = limit.max(0);
    let rows = sqlx::query(
        r#"
        SELECT
            id,
            principal_id,
            client_id,
            organization_id,
            login_ip,
            user_agent,
            current_access_jti,
            extract(epoch from issued_at)::bigint AS issued_at,
            extract(epoch from rotated_at)::bigint AS rotated_at,
            extract(epoch from expires_at)::bigint AS expires_at,
            extract(epoch from revoked_at)::bigint AS revoked_at,
            revoke_reason
        FROM refresh_sessions
        WHERE ($1 OR revoked_at IS NULL)
          AND ($2::text IS NULL OR organization_id = $2)
          AND ($3::text IS NULL OR principal_id = $3)
          AND ($4::text IS NULL OR client_id = $4)
          AND ($5::text IS NULL OR login_ip = $5)
        ORDER BY issued_at DESC, id DESC
        LIMIT $6 OFFSET $7
        "#,
    )
    .bind(include_revoked)
    .bind(organization_id)
    .bind(filter_principal_id)
    .bind(client_id)
    .bind(login_ip)
    .bind(limit.saturating_add(1))
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;

    let has_more = rows.len() > limit as usize;
    let mut sessions = rows
        .into_iter()
        .map(|row| RefreshSessionInfo {
            id: row.get("id"),
            principal_id: row.get("principal_id"),
            client_id: row.get("client_id"),
            organization_id: row.get("organization_id"),
            login_ip: row.get("login_ip"),
            user_agent: row.get("user_agent"),
            current_access_jti: row.get("current_access_jti"),
            issued_at: row.get("issued_at"),
            rotated_at: row.get("rotated_at"),
            expires_at: row.get("expires_at"),
            revoked_at: row.get("revoked_at"),
            revoke_reason: row.get("revoke_reason"),
        })
        .collect::<Vec<_>>();
    sessions.truncate(limit as usize);
    transaction.commit().await?;
    Ok((sessions, has_more))
}

/// Revoke one refresh session only inside an explicitly verified scope.
pub async fn revoke_refresh_session_in_verified_scope(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    session_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    if let Some(organization_id) = organization_id {
        if let Some(principal_id) = principal_id {
            crate::db::set_tenant_context_for_organization(
                &mut transaction,
                principal_id,
                organization_id,
            )
            .await?;
        } else {
            // Keep a platform administrator's organization filter in SQL
            // while retaining explicit Global scope for the transaction.
            crate::db::set_global_scope(&mut transaction).await?;
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let result = sqlx::query(
        "UPDATE refresh_sessions
         SET revoked_at = COALESCE(revoked_at, NOW()),
             revoke_reason = COALESCE(revoke_reason, $2)
         WHERE id = $1
           AND ($3::text IS NULL OR organization_id = $3)",
    )
    .bind(session_id)
    .bind(reason)
    .bind(organization_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Revoke all sessions for one principal inside an explicit scope.
pub async fn revoke_principal_refresh_sessions_in_verified_scope(
    pool: &PgPool,
    scope_principal_id: Option<&str>,
    target_principal_id: &str,
    organization_id: Option<&str>,
    reason: Option<&str>,
) -> Result<u64> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    if let Some(organization_id) = organization_id {
        if let Some(scope_principal_id) = scope_principal_id {
            crate::db::set_tenant_context_for_organization(
                &mut transaction,
                scope_principal_id,
                organization_id,
            )
            .await?;
        } else {
            // Preserve the organization predicate while using Global scope
            // for a platform administrator's filtered operation.
            crate::db::set_global_scope(&mut transaction).await?;
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let result = sqlx::query(
        "UPDATE refresh_sessions
         SET revoked_at = COALESCE(revoked_at, NOW()),
             revoke_reason = COALESCE(revoke_reason, $2)
         WHERE principal_id = $1
           AND revoked_at IS NULL
           AND ($3::text IS NULL OR organization_id = $3)",
    )
    .bind(target_principal_id)
    .bind(reason)
    .bind(organization_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected())
}

pub async fn revoke_principal_refresh_sessions(
    pool: &PgPool,
    principal_id: &str,
    reason: Option<&str>,
) -> Result<u64> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    let organization_id =
        resolve_single_refresh_organization(&mut transaction, Some(principal_id), None).await?;
    let mut revoked = sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = COALESCE(revoked_at, NOW()),
            revoke_reason = COALESCE(revoke_reason, $2)
        WHERE principal_id = $1
          AND organization_id IS NULL
          AND revoked_at IS NULL
        "#,
    )
    .bind(principal_id)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    let mut rows_affected = revoked.rows_affected();
    if let Some(organization_id) = organization_id {
        set_refresh_source_scope(&mut transaction, &organization_id).await?;
        revoked = sqlx::query(
            r#"
            UPDATE refresh_sessions
            SET revoked_at = COALESCE(revoked_at, NOW()),
                revoke_reason = COALESCE(revoke_reason, $2)
            WHERE principal_id = $1
              AND organization_id = $3
              AND revoked_at IS NULL
            "#,
        )
        .bind(principal_id)
        .bind(reason)
        .bind(&organization_id)
        .execute(&mut *transaction)
        .await?;
        rows_affected += revoked.rows_affected();
    }
    transaction.commit().await?;

    Ok(rows_affected)
}

/// Revoke only unexpired, unrevoked sessions bound to one organization.
/// Platform sessions and sessions in every other organization remain untouched.
pub async fn revoke_organization_refresh_sessions(
    pool: &PgPool,
    organization_id: &str,
    reason: Option<&str>,
) -> Result<u64> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    set_refresh_source_scope(&mut transaction, organization_id).await?;
    let result = sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = NOW(),
            revoke_reason = COALESCE(revoke_reason, $2)
        WHERE organization_id = $1
          AND revoked_at IS NULL
          AND expires_at > NOW()
        "#,
    )
    .bind(organization_id)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(result.rows_affected())
}

pub async fn revoke_client_refresh_sessions(
    pool: &PgPool,
    client_id: &str,
    reason: Option<&str>,
) -> Result<u64> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    let organization_id =
        resolve_single_refresh_organization(&mut transaction, None, Some(client_id)).await?;
    let mut revoked = sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = COALESCE(revoked_at, NOW()),
            revoke_reason = COALESCE(revoke_reason, $2)
        WHERE client_id = $1
          AND organization_id IS NULL
          AND revoked_at IS NULL
        "#,
    )
    .bind(client_id)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    let mut rows_affected = revoked.rows_affected();
    if let Some(organization_id) = organization_id {
        set_refresh_source_scope(&mut transaction, &organization_id).await?;
        revoked = sqlx::query(
            r#"
            UPDATE refresh_sessions
            SET revoked_at = COALESCE(revoked_at, NOW()),
                revoke_reason = COALESCE(revoke_reason, $2)
            WHERE client_id = $1
              AND organization_id = $3
              AND revoked_at IS NULL
            "#,
        )
        .bind(client_id)
        .bind(reason)
        .bind(&organization_id)
        .execute(&mut *transaction)
        .await?;
        rows_affected += revoked.rows_affected();
    }
    transaction.commit().await?;

    Ok(rows_affected)
}

/// Revoke one principal's sessions for one login client without affecting other users of that client.
pub async fn revoke_principal_client_refresh_sessions(
    pool: &PgPool,
    principal_id: &str,
    client_id: &str,
    reason: Option<&str>,
) -> Result<u64> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    let organization_id =
        resolve_single_refresh_organization(&mut transaction, Some(principal_id), Some(client_id))
            .await?;
    let mut revoked = sqlx::query(
        r#"
        UPDATE refresh_sessions
        SET revoked_at = COALESCE(revoked_at, NOW()),
            revoke_reason = COALESCE(revoke_reason, $3)
        WHERE principal_id = $1
          AND client_id = $2
          AND organization_id IS NULL
          AND revoked_at IS NULL
        "#,
    )
    .bind(principal_id)
    .bind(client_id)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    let mut rows_affected = revoked.rows_affected();
    if let Some(organization_id) = organization_id {
        set_refresh_source_scope(&mut transaction, &organization_id).await?;
        revoked = sqlx::query(
            r#"
            UPDATE refresh_sessions
            SET revoked_at = COALESCE(revoked_at, NOW()),
                revoke_reason = COALESCE(revoke_reason, $3)
            WHERE principal_id = $1
              AND client_id = $2
              AND organization_id = $4
              AND revoked_at IS NULL
            "#,
        )
        .bind(principal_id)
        .bind(client_id)
        .bind(reason)
        .bind(&organization_id)
        .execute(&mut *transaction)
        .await?;
        rows_affected += revoked.rows_affected();
    }
    transaction.commit().await?;

    Ok(rows_affected)
}

pub async fn has_active_refresh_session_for_principal(
    pool: &PgPool,
    principal_id: &str,
) -> Result<bool> {
    let mut transaction = begin_refresh_global_transaction(pool).await?;
    let organization_id =
        resolve_single_refresh_organization(&mut transaction, Some(principal_id), None).await?;
    let platform_row = sqlx::query(
        r#"
        SELECT 1
        FROM refresh_sessions
        WHERE principal_id = $1
          AND organization_id IS NULL
          AND revoked_at IS NULL
          AND expires_at > NOW()
        LIMIT 1
        "#,
    )
    .bind(principal_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if platform_row.is_some() {
        transaction.commit().await?;
        return Ok(true);
    }

    let active = if let Some(organization_id) = organization_id {
        set_refresh_source_scope(&mut transaction, &organization_id).await?;
        sqlx::query(
            r#"
            SELECT 1
            FROM refresh_sessions
            WHERE principal_id = $1
              AND organization_id = $2
              AND revoked_at IS NULL
              AND expires_at > NOW()
            LIMIT 1
            "#,
        )
        .bind(principal_id)
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?
        .is_some()
    } else {
        false
    };
    transaction.commit().await?;

    Ok(active)
}
