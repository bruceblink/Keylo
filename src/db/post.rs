use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{CreatePostRequest, Post, UpdatePostRequest};

fn required_value(field: &str, value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    Ok(value.to_string())
}

fn required_organization_id(organization_id: &str) -> Result<String> {
    required_value("organization_id", organization_id)
}

fn validate_sort_order(sort_order: i32) -> Result<()> {
    if sort_order < 0 {
        bail!("post_sort_order_invalid");
    }
    Ok(())
}

async fn lock_post_organization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    require_active: bool,
) -> Result<String> {
    let row = sqlx::query(
        "SELECT tenant_id, status
         FROM organizations
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        bail!("organization_not_found");
    };
    let tenant_id: String = sqlx::Row::try_get(&row, "tenant_id")?;
    let status: String = sqlx::Row::try_get(&row, "status")?;
    if require_active && status != "active" {
        bail!("organization_not_active");
    }
    Ok(tenant_id)
}

async fn list_posts_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Post>, bool)> {
    let limit = limit.clamp(1, 200);
    let mut posts = sqlx::query_as::<_, Post>(
        "SELECT id, tenant_id, organization_id, code, name,
                active, sort_order, created_at, updated_at
         FROM posts
         WHERE organization_id = $1
           AND ($2::BOOLEAN IS NULL OR active = $2)
         ORDER BY sort_order, code, id
         LIMIT $3 OFFSET $4",
    )
    .bind(organization_id)
    .bind(active)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(&mut **transaction)
    .await?;
    let has_more = posts.len() > limit as usize;
    posts.truncate(limit as usize);
    Ok((posts, has_more))
}

async fn create_post_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    organization_id: &str,
    code: &str,
    name: &str,
    sort_order: i32,
) -> Result<Post> {
    let code = required_value("post_code", code)?;
    let name = required_value("post_name", name)?;
    validate_sort_order(sort_order)?;

    let post = sqlx::query_as::<_, Post>(
        "INSERT INTO posts
            (id, tenant_id, organization_id, code, name, active, sort_order)
         VALUES ($1, $2, $3, $4, $5, TRUE, $6)
         RETURNING id, tenant_id, organization_id, code, name,
                   active, sort_order, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(organization_id)
    .bind(code)
    .bind(name)
    .bind(sort_order)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(post)
}

async fn update_post_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    post_id: &str,
    request: &UpdatePostRequest,
) -> Result<Option<Post>> {
    let current = sqlx::query_as::<_, Post>(
        "SELECT id, tenant_id, organization_id, code, name,
                active, sort_order, created_at, updated_at
         FROM posts
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(post_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(current) = current else {
        return Ok(None);
    };

    let code = request
        .code
        .as_deref()
        .map(|value| required_value("post_code", value))
        .transpose()?
        .unwrap_or(current.code);
    let name = request
        .name
        .as_deref()
        .map(|value| required_value("post_name", value))
        .transpose()?
        .unwrap_or(current.name);
    let sort_order = request.sort_order.unwrap_or(current.sort_order);
    validate_sort_order(sort_order)?;

    let post = sqlx::query_as::<_, Post>(
        "UPDATE posts
         SET code = $3,
             name = $4,
             sort_order = $5,
             updated_at = NOW()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, tenant_id, organization_id, code, name,
                   active, sort_order, created_at, updated_at",
    )
    .bind(post_id)
    .bind(organization_id)
    .bind(code)
    .bind(name)
    .bind(sort_order)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(Some(post))
}

async fn deactivate_post_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    post_id: &str,
) -> Result<Option<Post>> {
    let post = sqlx::query_as::<_, Post>(
        "UPDATE posts
         SET active = FALSE,
             updated_at = NOW()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, tenant_id, organization_id, code, name,
                   active, sort_order, created_at, updated_at",
    )
    .bind(post_id)
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(post)
}

/// List posts through an explicit platform Global scope.
pub async fn list_posts_for_platform(
    pool: &PgPool,
    organization_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Post>, bool)> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_post_organization(&mut transaction, &organization_id, false).await?;
    let result =
        list_posts_in_transaction(&mut transaction, &organization_id, active, limit, offset)
            .await?;
    transaction.commit().await?;
    Ok(result)
}

/// List posts after rechecking an organization's live manager membership.
pub async fn list_posts_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    active: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Post>, bool)> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let result =
        list_posts_in_transaction(&mut transaction, &organization_id, active, limit, offset)
            .await?;
    transaction.commit().await?;
    Ok(result)
}

/// Create a post in a platform-selected Organization.
pub async fn create_post_for_platform(
    pool: &PgPool,
    organization_id: &str,
    request: &CreatePostRequest,
) -> Result<Post> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let tenant_id = lock_post_organization(&mut transaction, &organization_id, true).await?;
    let post = create_post_in_transaction(
        &mut transaction,
        &tenant_id,
        &organization_id,
        &request.code,
        &request.name,
        request.sort_order.unwrap_or(0),
    )
    .await?;
    transaction.commit().await?;
    Ok(post)
}

/// Create a post after rechecking an organization's live manager membership.
pub async fn create_post_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    request: &CreatePostRequest,
) -> Result<Post> {
    let organization_id = required_organization_id(organization_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let tenant_id: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .fetch_one(&mut *transaction)
        .await?;
    let post = create_post_in_transaction(
        &mut transaction,
        &tenant_id,
        &organization_id,
        &request.code,
        &request.name,
        request.sort_order.unwrap_or(0),
    )
    .await?;
    transaction.commit().await?;
    Ok(post)
}

/// Update post metadata in a platform-selected Organization.
pub async fn update_post_for_platform(
    pool: &PgPool,
    organization_id: &str,
    post_id: &str,
    request: &UpdatePostRequest,
) -> Result<Option<Post>> {
    let organization_id = required_organization_id(organization_id)?;
    let post_id = required_value("post_id", post_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_post_organization(&mut transaction, &organization_id, false).await?;
    let post =
        update_post_in_transaction(&mut transaction, &organization_id, &post_id, request).await?;
    transaction.commit().await?;
    Ok(post)
}

/// Update post metadata after rechecking an organization's live manager membership.
pub async fn update_post_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    post_id: &str,
    request: &UpdatePostRequest,
) -> Result<Option<Post>> {
    let organization_id = required_organization_id(organization_id)?;
    let post_id = required_value("post_id", post_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let post =
        update_post_in_transaction(&mut transaction, &organization_id, &post_id, request).await?;
    transaction.commit().await?;
    Ok(post)
}

/// Deactivate one post without deleting its stable ID or history.
pub async fn deactivate_post_for_platform(
    pool: &PgPool,
    organization_id: &str,
    post_id: &str,
) -> Result<Option<Post>> {
    let organization_id = required_organization_id(organization_id)?;
    let post_id = required_value("post_id", post_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    lock_post_organization(&mut transaction, &organization_id, false).await?;
    let post = deactivate_post_in_transaction(&mut transaction, &organization_id, &post_id).await?;
    transaction.commit().await?;
    Ok(post)
}

/// Deactivate one post after rechecking an organization's live manager membership.
pub async fn deactivate_post_as_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    post_id: &str,
) -> Result<Option<Post>> {
    let organization_id = required_organization_id(organization_id)?;
    let post_id = required_value("post_id", post_id)?;
    let mut transaction = pool.begin().await?;
    crate::db::lock_active_organization_manager(
        &mut transaction,
        &organization_id,
        actor_principal_id,
    )
    .await?;
    let post = deactivate_post_in_transaction(&mut transaction, &organization_id, &post_id).await?;
    transaction.commit().await?;
    Ok(post)
}
