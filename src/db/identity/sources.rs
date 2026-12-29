//! Create, read and update identity sources.

use super::*;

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
        super::invalidation::invalidate(
            &mut transaction,
            &source.id,
            actor,
            revoke_reason,
            audit_event,
        )
        .await?;
    }
    transaction.commit().await?;

    Ok(Some(source))
}
