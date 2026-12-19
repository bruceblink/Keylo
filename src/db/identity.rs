use anyhow::Result;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    IdentitySource, LinkedOidcIdentitySource, OidcIdentitySourceLink,
    IDENTITY_SOURCE_ORGANIZATION_STRATEGY_FIXED, IDENTITY_SOURCE_ORGANIZATION_STRATEGY_NONE,
    IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER, IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE,
};

pub struct CreateIdentitySourceParams<'a> {
    pub name: &'a str,
    pub source_type: &'a str,
    pub display_name: &'a str,
    pub description: Option<&'a str>,
    pub config: &'a Value,
    pub claim_mapping: &'a Value,
    pub jit_enabled: bool,
    pub auto_link_enabled: bool,
    pub active: bool,
    pub allowed_user_class: &'a str,
    pub organization_strategy: &'a str,
    pub organization_id: Option<&'a str>,
}

pub struct UpdateIdentitySourceParams<'a> {
    pub id: &'a str,
    pub display_name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub config: Option<&'a Value>,
    pub claim_mapping: Option<&'a Value>,
    pub jit_enabled: Option<bool>,
    pub auto_link_enabled: Option<bool>,
    pub active: Option<bool>,
    pub allowed_user_class: Option<&'a str>,
    pub organization_strategy: Option<&'a str>,
    pub organization_id: Option<&'a str>,
}

/// Audit and session-revocation metadata for one external identity unlink.
#[derive(Debug, Clone, Copy)]
pub struct ExternalIdentityUnlinkAudit<'a> {
    pub revoke_reason: &'a str,
    pub audit_event: &'a str,
    pub audit_actor: Option<&'a str>,
    pub audit_detail: Option<&'a str>,
}

/// Start an identity-source transaction with an explicit Tenant or Global scope.
/// A Tenant scope always uses the verified active membership supplied by the caller.
async fn begin_identity_scope_transaction<'a>(
    pool: &'a PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    // Resolve organization metadata from an explicit Global scope first. The
    // helper may then narrow the same transaction to the verified Tenant.
    crate::db::set_global_scope(&mut transaction).await?;
    if let Some(organization_id) = organization_id {
        let principal_id = principal_id
            .ok_or_else(|| anyhow::anyhow!("identity_source_tenant_scope_requires_principal"))?;
        crate::db::set_tenant_context_for_organization(
            &mut transaction,
            principal_id,
            organization_id,
        )
        .await?;
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    Ok(transaction)
}

/// Start a transaction anchored to the active identity source's Tenant.
///
/// Public OIDC callbacks do not have an authenticated Keylo principal yet.
/// The source itself is the trusted boundary for this short onboarding step,
/// so the organization and Tenant are checked before any mapping or membership
/// write is performed.
async fn begin_identity_source_public_scope_transaction<'a>(
    pool: &'a PgPool,
    source: &IdentitySource,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source_is_active: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM identity_sources
            WHERE id = $1
              AND active = TRUE
              AND source_type = 'oidc_upstream'
              AND organization_id IS NOT DISTINCT FROM $2
        )",
    )
    .bind(&source.id)
    .bind(source.organization_id.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    if !source_is_active {
        anyhow::bail!("identity_source_not_active");
    }
    match source.organization_id.as_deref() {
        Some(organization_id) => {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
        None => crate::db::set_global_scope(&mut transaction).await?,
    }
    Ok(transaction)
}

/// Start a scope for a user-owned identity operation. A user with one active
/// Tenant uses that verified membership; a platform-only user uses Global.
async fn begin_user_identity_scope_transaction<'a>(
    pool: &'a PgPool,
    user_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    Ok(transaction)
}

/// Enforce the closed user-class and organization-strategy combinations.
fn validate_policy_values(
    allowed_user_class: &str,
    organization_strategy: &str,
    organization_id: Option<&str>,
) -> Result<()> {
    if !matches!(
        allowed_user_class,
        IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER | IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE
    ) {
        anyhow::bail!("identity_source_allowed_user_class_invalid");
    }
    match organization_strategy {
        IDENTITY_SOURCE_ORGANIZATION_STRATEGY_NONE if organization_id.is_none() => Ok(()),
        IDENTITY_SOURCE_ORGANIZATION_STRATEGY_FIXED if organization_id.is_some() => Ok(()),
        _ => anyhow::bail!("identity_source_organization_policy_invalid"),
    }
}

/// Validate a fixed source against a live organization before persisting policy.
async fn validate_fixed_organization(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    allowed_user_class: &str,
    organization_strategy: &str,
    organization_id: Option<&str>,
) -> Result<()> {
    validate_policy_values(allowed_user_class, organization_strategy, organization_id)?;
    let Some(organization_id) = organization_id else {
        return Ok(());
    };
    let row = sqlx::query("SELECT kind, status FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(organization_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("identity_source_organization_not_found"))?;
    let kind: String = sqlx::Row::get(&row, "kind");
    let status: String = sqlx::Row::get(&row, "status");
    if status != "active" {
        anyhow::bail!("identity_source_organization_not_active");
    }
    if allowed_user_class == IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER && kind != "customer" {
        anyhow::bail!("identity_source_external_customer_requires_customer_organization");
    }
    if allowed_user_class == IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE && kind != "internal" {
        anyhow::bail!("identity_source_internal_employee_requires_internal_organization");
    }
    Ok(())
}

pub async fn create_identity_source(
    pool: &PgPool,
    params: CreateIdentitySourceParams<'_>,
) -> Result<IdentitySource> {
    let id = Uuid::new_v4().to_string();
    let mut transaction = pool.begin().await?;
    // This compatibility entry point receives no verified Tenant actor. The
    // fixed-organization validation must still read organizations through an
    // explicit Global scope before FORCE RLS evaluates the lookup.
    crate::db::set_global_scope(&mut transaction).await?;
    validate_fixed_organization(
        &mut transaction,
        params.allowed_user_class,
        params.organization_strategy,
        params.organization_id,
    )
    .await?;

    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        INSERT INTO identity_sources (
            id, name, source_type, display_name, description, config, claim_mapping,
            jit_enabled, auto_link_enabled, active, allowed_user_class,
            organization_strategy, organization_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING id, name, source_type, display_name, description, config, claim_mapping,
                  jit_enabled, auto_link_enabled, active, allowed_user_class,
                  organization_strategy, organization_id, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(params.name)
    .bind(params.source_type)
    .bind(params.display_name)
    .bind(params.description)
    .bind(params.config)
    .bind(params.claim_mapping)
    .bind(params.jit_enabled)
    .bind(params.auto_link_enabled)
    .bind(params.active)
    .bind(params.allowed_user_class)
    .bind(params.organization_strategy)
    .bind(params.organization_id)
    .fetch_one(&mut *transaction)
    .await?;

    transaction.commit().await?;

    Ok(source)
}

/// Create an identity source inside an explicitly verified Tenant or Global scope.
pub async fn create_identity_source_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    scope_organization_id: Option<&str>,
    params: CreateIdentitySourceParams<'_>,
) -> Result<IdentitySource> {
    if let Some(scope_organization_id) = scope_organization_id {
        if params.organization_id != Some(scope_organization_id) {
            anyhow::bail!("identity_source_organization_scope_mismatch");
        }
    }
    let id = Uuid::new_v4().to_string();
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, scope_organization_id).await?;
    validate_fixed_organization(
        &mut transaction,
        params.allowed_user_class,
        params.organization_strategy,
        params.organization_id,
    )
    .await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        INSERT INTO identity_sources (
            id, name, source_type, display_name, description, config, claim_mapping,
            jit_enabled, auto_link_enabled, active, allowed_user_class,
            organization_strategy, organization_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING id, name, source_type, display_name, description, config, claim_mapping,
                  jit_enabled, auto_link_enabled, active, allowed_user_class,
                  organization_strategy, organization_id, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(params.name)
    .bind(params.source_type)
    .bind(params.display_name)
    .bind(params.description)
    .bind(params.config)
    .bind(params.claim_mapping)
    .bind(params.jit_enabled)
    .bind(params.auto_link_enabled)
    .bind(params.active)
    .bind(params.allowed_user_class)
    .bind(params.organization_strategy)
    .bind(params.organization_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(source)
}

/// List one identity-source page and report whether another page exists.
pub async fn list_identity_sources_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<IdentitySource>, bool)> {
    list_identity_sources_page_scoped(pool, None, None, limit, offset).await
}

/// List identity sources inside an explicitly verified Tenant or Global scope.
pub async fn list_identity_sources_page_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<IdentitySource>, bool)> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let limit = limit.max(0);
    let mut sources = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE ($1::text IS NULL OR organization_id = $1)
        ORDER BY created_at DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(organization_id)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = sources.len() > limit as usize;
    sources.truncate(limit as usize);
    transaction.commit().await?;
    Ok((sources, has_more))
}

pub async fn list_identity_sources(pool: &PgPool) -> Result<Vec<IdentitySource>> {
    list_identity_sources_scoped(pool, None, None).await
}

/// List all identity sources inside an explicitly verified Tenant or Global scope.
pub async fn list_identity_sources_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
) -> Result<Vec<IdentitySource>> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let sources = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE ($1::text IS NULL OR organization_id = $1)
        ORDER BY created_at DESC
        "#,
    )
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(sources)
}

pub async fn get_identity_source(pool: &PgPool, id: &str) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(source) = source.as_ref() {
        if let Some(organization_id) = source.organization_id.as_deref() {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
    }
    transaction.commit().await?;
    Ok(source)
}

/// Read one identity source inside an explicitly verified Tenant or Global scope.
pub async fn get_identity_source_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    id: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE id = $1 AND ($2::text IS NULL OR organization_id = $2)
        "#,
    )
    .bind(id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(source)
}

/// Read an identity source inside the caller's user-derived Tenant scope.
pub async fn get_identity_source_for_user_scoped(
    pool: &PgPool,
    user_id: &str,
    id: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = begin_user_identity_scope_transaction(pool, user_id).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(source)
}

/// Find an active identity source by its stable public name.
pub async fn get_active_identity_source_by_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping, jit_enabled, auto_link_enabled, active, allowed_user_class, organization_strategy, organization_id, created_at, updated_at FROM identity_sources WHERE name = $1 AND active = TRUE",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(source) = source.as_ref() {
        if let Some(organization_id) = source.organization_id.as_deref() {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
    }
    transaction.commit().await?;
    Ok(source)
}

/// Resolve one active upstream source for a public browser redirect while
/// binding the read to the source's active Tenant or explicit Global scope.
pub async fn get_active_identity_source_by_name_public(
    pool: &PgPool,
    name: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping,
                jit_enabled, auto_link_enabled, active, allowed_user_class,
                organization_strategy, organization_id, created_at, updated_at
         FROM identity_sources
         WHERE name = $1 AND active = TRUE AND source_type = 'oidc_upstream'",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(source) = source.as_ref() {
        match source.organization_id.as_deref() {
            Some(organization_id) => {
                crate::db::set_public_tenant_context_for_organization(
                    &mut transaction,
                    organization_id,
                )
                .await?;
            }
            None => crate::db::set_global_scope(&mut transaction).await?,
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    transaction.commit().await?;
    Ok(source)
}

/// Resolve an upstream source for a consumed public callback transaction.
/// The source row establishes the Tenant/Global scope before it is returned.
pub async fn get_identity_source_for_public_callback(
    pool: &PgPool,
    source_id: &str,
) -> Result<Option<IdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        "SELECT id, name, source_type, display_name, description, config, claim_mapping,
                jit_enabled, auto_link_enabled, active, allowed_user_class,
                organization_strategy, organization_id, created_at, updated_at
         FROM identity_sources
         WHERE id = $1 AND active = TRUE AND source_type = 'oidc_upstream'",
    )
    .bind(source_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(source) = source else {
        transaction.commit().await?;
        return Ok(None);
    };
    match source.organization_id.as_deref() {
        Some(organization_id) => {
            crate::db::set_public_tenant_context_for_organization(
                &mut transaction,
                organization_id,
            )
            .await?;
        }
        None => crate::db::set_global_scope(&mut transaction).await?,
    }
    transaction.commit().await?;
    Ok(Some(source))
}

/// List only the upstream OIDC sources associated with a user, without exposing credentials.
pub async fn list_linked_oidc_identity_sources(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<LinkedOidcIdentitySource>> {
    list_linked_oidc_identity_sources_scoped(pool, user_id).await
}

/// List linked upstream sources inside the user's verified Tenant scope.
/// A user without an active membership remains in explicit Global scope so
/// platform-scoped links retain the existing behavior without leaking a
/// transaction-local setting into the pool.
pub async fn list_linked_oidc_identity_sources_scoped(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<LinkedOidcIdentitySource>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let sources = sqlx::query_as::<_, LinkedOidcIdentitySource>(
        r#"
        SELECT source.id AS source_id, source.name, source.display_name,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN identity_sources AS source
            ON mapping.provider = CONCAT('oidc_upstream:', source.id)
        WHERE mapping.user_id = $1 AND source.source_type = 'oidc_upstream'
        ORDER BY mapping.created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(sources)
}

/// List local users linked to one upstream source without returning external subject values.
pub async fn list_oidc_identity_source_links(
    pool: &PgPool,
    source_id: &str,
) -> Result<Vec<OidcIdentitySourceLink>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let organization_id: Option<String> = sqlx::query_scalar(
        "SELECT organization_id FROM identity_sources
         WHERE id = $1 AND source_type = 'oidc_upstream'",
    )
    .bind(source_id)
    .fetch_optional(&mut *transaction)
    .await?
    .flatten();
    if let Some(organization_id) = organization_id {
        crate::db::set_public_tenant_context_for_organization(&mut transaction, &organization_id)
            .await?;
    }
    let links = sqlx::query_as::<_, OidcIdentitySourceLink>(
        r#"
        SELECT user_record.id AS user_id,
               user_record.username,
               user_record.email,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN users AS user_record ON user_record.id = mapping.user_id
        WHERE mapping.provider = CONCAT('oidc_upstream:', $1)
        ORDER BY mapping.created_at DESC, user_record.id
        "#,
    )
    .bind(source_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(links)
}

/// List users linked to one source after checking the administrator's scope.
pub async fn list_oidc_identity_source_links_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    source_id: &str,
) -> Result<Vec<OidcIdentitySourceLink>> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let links = sqlx::query_as::<_, OidcIdentitySourceLink>(
        r#"
        SELECT user_record.id AS user_id,
               user_record.username,
               user_record.email,
               mapping.created_at AS linked_at
        FROM external_user_mappings AS mapping
        INNER JOIN users AS user_record ON user_record.id = mapping.user_id
        INNER JOIN identity_sources AS source
            ON source.id = $1
           AND mapping.provider = CONCAT('oidc_upstream:', source.id)
        WHERE ($2::text IS NULL OR source.organization_id = $2)
        ORDER BY mapping.created_at DESC, user_record.id
        "#,
    )
    .bind(source_id)
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(links)
}

/// Remove one linked source inside a verified Tenant or Global transaction.
/// The last-login-method guard matches the existing user-domain operation;
/// this wrapper only adds the database scope and connection-pool boundary.
pub async fn unlink_external_user_mapping_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    provider: &str,
    user_id: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    transaction.commit().await?;
    Ok(result)
}

/// Remove one external identity, revoke sessions issued by that identity source,
/// and record the security event in the same verified Tenant/Global transaction.
pub async fn unlink_external_user_mapping_and_revoke_sessions_scoped(
    pool: &PgPool,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    provider: &str,
    user_id: &str,
    audit: ExternalIdentityUnlinkAudit<'_>,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, organization_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    if result != crate::db::ExternalUserMappingUnlinkResult::Unlinked {
        transaction.commit().await?;
        return Ok(result);
    }

    let principal_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let revoked_sessions = if let Some(principal_id) = principal_id {
        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = COALESCE(revoked_at, NOW()),
                 revoke_reason = COALESCE(revoke_reason, $3)
             WHERE principal_id = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(principal_id)
        .bind(provider)
        .bind(audit.revoke_reason)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
    } else {
        0
    };
    let detail = match audit.audit_detail {
        Some(detail) => format!("{}; revoked_refresh_sessions={revoked_sessions}", detail),
        None => format!("revoked_refresh_sessions={revoked_sessions}"),
    };
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(audit.audit_event)
    .bind(audit.audit_actor)
    .bind(detail)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result)
}

/// Apply the last-login-method guard and remove one external mapping.
async fn unlink_external_user_mapping_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    provider: &str,
    user_id: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let user = sqlx::query(
        "SELECT password_hash IS NOT NULL AS has_password FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(user) = user else {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::NotFound);
    };
    let mapping_exists = sqlx::query(
        "SELECT 1 FROM external_user_mappings WHERE provider = $1 AND user_id = $2 LIMIT 1",
    )
    .bind(provider)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .is_some();
    if !mapping_exists {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::NotFound);
    }

    let has_password: bool = user.get("has_password");
    let has_other_external_mapping = sqlx::query(
        "SELECT 1 FROM external_user_mappings WHERE user_id = $1 AND provider <> $2 LIMIT 1",
    )
    .bind(user_id)
    .bind(provider)
    .fetch_optional(&mut **transaction)
    .await?
    .is_some();
    let has_oauth_account =
        sqlx::query("SELECT 1 FROM user_oauth_accounts WHERE user_id = $1 LIMIT 1")
            .bind(user_id)
            .fetch_optional(&mut **transaction)
            .await?
            .is_some();
    if !has_password && !has_other_external_mapping && !has_oauth_account {
        return Ok(crate::db::ExternalUserMappingUnlinkResult::LastLoginMethod);
    }

    sqlx::query("DELETE FROM external_user_mappings WHERE provider = $1 AND user_id = $2")
        .bind(provider)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    Ok(crate::db::ExternalUserMappingUnlinkResult::Unlinked)
}

/// Remove one linked source for the current user after deriving its scope from
/// active memberships. The client cannot select a Tenant identifier here.
pub async fn unlink_external_user_mapping_for_user_scoped(
    pool: &PgPool,
    user_id: &str,
    provider: &str,
) -> Result<crate::db::ExternalUserMappingUnlinkResult> {
    let mut transaction = begin_user_identity_scope_transaction(pool, user_id).await?;
    let result =
        unlink_external_user_mapping_in_transaction(&mut transaction, provider, user_id).await?;
    transaction.commit().await?;
    Ok(result)
}

/// Load one external mapping inside the identity source's verified Tenant or Global scope.
pub async fn get_external_user_mapping_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
) -> Result<Option<crate::db::ExternalUserMapping>> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let external_subject_hash = crate::db::external_subject_hash(external_user_id);
    let row = sqlx::query(
        "SELECT user_id, metadata FROM external_user_mappings
         WHERE provider = $1 AND external_user_id = $2",
    )
    .bind(provider)
    .bind(external_subject_hash)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(|row| crate::db::ExternalUserMapping {
        user_id: row.get("user_id"),
        metadata: row.get("metadata"),
    }))
}

/// Create one immutable external mapping in the identity source's scope.
pub async fn create_external_user_mapping_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
    user_id: &str,
    metadata: Option<&Value>,
) -> Result<()> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    sqlx::query(
        "INSERT INTO external_user_mappings
             (id, provider, external_user_id, user_id, metadata, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(provider)
    .bind(crate::db::external_subject_hash(external_user_id))
    .bind(user_id)
    .bind(metadata)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Update observed email metadata without changing the immutable subject binding.
pub async fn update_external_user_mapping_email_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    provider: &str,
    external_user_id: &str,
    user_id: &str,
    metadata: &Value,
) -> Result<bool> {
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let result = sqlx::query(
        "UPDATE external_user_mappings
         SET metadata = $4, updated_at = NOW()
         WHERE provider = $1 AND external_user_id = $2 AND user_id = $3
           AND metadata IS DISTINCT FROM $4",
    )
    .bind(provider)
    .bind(crate::db::external_subject_hash(external_user_id))
    .bind(user_id)
    .bind(metadata)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected() > 0)
}

/// Update one source and atomically invalidate OIDC state when its trust boundary changes.
///
/// The actor is recorded with the security event, so a failed audit write rolls back the
/// configuration update rather than leaving changed trust settings without an audit trail.
pub async fn update_identity_source(
    pool: &PgPool,
    params: UpdateIdentitySourceParams<'_>,
    actor: Option<&str>,
    principal_id: Option<&str>,
    scope_organization_id: Option<&str>,
) -> Result<Option<IdentitySource>> {
    let mut transaction =
        begin_identity_scope_transaction(pool, principal_id, scope_organization_id).await?;
    let previous = sqlx::query_as::<_, IdentitySource>(
        r#"
        SELECT id, name, source_type, display_name, description, config, claim_mapping,
               jit_enabled, auto_link_enabled, active, allowed_user_class,
               organization_strategy, organization_id, created_at, updated_at
        FROM identity_sources
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(params.id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(previous) = previous else {
        transaction.commit().await?;
        return Ok(None);
    };
    if let Some(scope_organization_id) = scope_organization_id {
        if previous.organization_id.as_deref() != Some(scope_organization_id) {
            anyhow::bail!("identity_source_organization_scope_mismatch");
        }
    }
    let new_allowed_user_class = params
        .allowed_user_class
        .unwrap_or(&previous.allowed_user_class);
    let new_organization_strategy = params
        .organization_strategy
        .unwrap_or(&previous.organization_strategy);
    let new_organization_id =
        if new_organization_strategy == IDENTITY_SOURCE_ORGANIZATION_STRATEGY_NONE {
            None
        } else {
            params
                .organization_id
                .or(previous.organization_id.as_deref())
        };
    validate_fixed_organization(
        &mut transaction,
        new_allowed_user_class,
        new_organization_strategy,
        new_organization_id,
    )
    .await?;
    let source = sqlx::query_as::<_, IdentitySource>(
        r#"
        UPDATE identity_sources
        SET display_name = COALESCE($2, display_name),
            description = COALESCE($3, description),
            config = COALESCE($4, config),
            claim_mapping = COALESCE($5, claim_mapping),
            jit_enabled = COALESCE($6, jit_enabled),
            auto_link_enabled = COALESCE($7, auto_link_enabled),
            active = COALESCE($8, active),
            allowed_user_class = $9,
            organization_strategy = $10,
            organization_id = $11,
            updated_at = NOW()
        WHERE id = $1
        RETURNING id, name, source_type, display_name, description, config, claim_mapping,
                  jit_enabled, auto_link_enabled, active, allowed_user_class,
                  organization_strategy, organization_id, created_at, updated_at
        "#,
    )
    .bind(params.id)
    .bind(params.display_name)
    .bind(params.description)
    .bind(params.config)
    .bind(params.claim_mapping)
    .bind(params.jit_enabled)
    .bind(params.auto_link_enabled)
    .bind(params.active)
    .bind(new_allowed_user_class)
    .bind(new_organization_strategy)
    .bind(new_organization_id)
    .fetch_one(&mut *transaction)
    .await?;

    let source_reconfigured = previous.active
        && source.active
        && previous.source_type == "oidc_upstream"
        && (previous.config != source.config
            || previous.claim_mapping != source.claim_mapping
            || previous.allowed_user_class != source.allowed_user_class
            || previous.organization_strategy != source.organization_strategy
            || previous.organization_id != source.organization_id);
    let source_disabled =
        previous.active && !source.active && previous.source_type == "oidc_upstream";
    if source_disabled || source_reconfigured {
        let (revoke_reason, audit_event) = if source_disabled {
            ("identity_source_disabled", "identity_source.disabled")
        } else {
            (
                "identity_source_reconfigured",
                "identity_source.reconfigured",
            )
        };
        let provider = format!("oidc_upstream:{}", source.id);
        let revoked_sessions = sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = COALESCE(revoked_at, NOW()),
                 revoke_reason = COALESCE(revoke_reason, $2)
             WHERE client_id = $1 AND revoked_at IS NULL",
        )
        .bind(&provider)
        .bind(revoke_reason)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        let invalidated_authorizations = sqlx::query(
            "DELETE FROM oidc_upstream_authorizations WHERE source_id = $1 AND consumed_at IS NULL",
        )
        .bind(&source.id)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        sqlx::query(
            "INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(audit_event)
        .bind(actor)
        .bind(format!(
            "source_id={}; revoked_sessions={}; invalidated_authorizations={}",
            source.id, revoked_sessions, invalidated_authorizations
        ))
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;

    Ok(Some(source))
}

/// Create the active membership explicitly authorized by a fixed identity-source policy.
pub async fn ensure_identity_source_membership(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<()> {
    ensure_identity_source_membership_scoped(pool, source, user_id).await
}

/// Create a fixed source membership inside the source's verified Tenant scope.
pub async fn ensure_identity_source_membership_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<()> {
    let Some(organization_id) = source.organization_id.as_deref() else {
        return Ok(());
    };
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let principal_id: String = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("identity_source_user_principal_not_found"))?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM organization_memberships
            WHERE organization_id = $1 AND principal_id = $2
        )",
    )
    .bind(organization_id)
    .bind(&principal_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        sqlx::query(
            "INSERT INTO organization_memberships
                 (organization_id, principal_id, status, joined_at, invited_by, updated_at)
             VALUES ($1, $2, 'active', NOW(), $3, NOW())",
        )
        .bind(organization_id)
        .bind(&principal_id)
        .bind(format!("identity_source:{}", source.id))
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Return a fixed source's organization only when the user's membership is live.
pub async fn identity_source_login_organization(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<Option<String>> {
    identity_source_login_organization_scoped(pool, source, user_id).await
}

/// Return a fixed source organization only after checking the user's live membership
/// inside the source Tenant scope.
pub async fn identity_source_login_organization_scoped(
    pool: &PgPool,
    source: &IdentitySource,
    user_id: &str,
) -> Result<Option<String>> {
    let Some(organization_id) = source.organization_id.as_deref() else {
        return Ok(None);
    };
    let mut transaction = begin_identity_source_public_scope_transaction(pool, source).await?;
    let principal_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM principals
         WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let result = if let Some(principal_id) = principal_id {
        sqlx::query_scalar(
            "SELECT organization_id FROM organization_memberships
             WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'",
        )
        .bind(organization_id)
        .bind(principal_id)
        .fetch_optional(&mut *transaction)
        .await?
    } else {
        None
    };
    transaction.commit().await?;
    Ok(result)
}
