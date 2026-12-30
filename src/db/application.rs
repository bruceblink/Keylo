use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use url::Url;
use uuid::Uuid;

use crate::models::{
    is_valid_application_kind, is_valid_application_status, Application, ApplicationListQuery,
    CreateApplicationRequest, UpdateApplicationRequest, APPLICATION_STATUS_ACTIVE,
    APPLICATION_STATUS_ARCHIVED, APPLICATION_STATUS_DISABLED,
};

pub(crate) fn required_text(field: &str, value: &str, max_len: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    if value.len() > max_len || value.chars().any(char::is_control) {
        bail!("{field}_invalid");
    }
    Ok(value.to_owned())
}

pub(crate) fn normalize_slug(value: &str) -> Result<String> {
    let value = required_text("application_slug", value, 64)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
    {
        bail!("application_slug_invalid");
    }
    Ok(value)
}

pub(crate) fn normalize_optional_text(
    field: &str,
    value: Option<&str>,
    max_len: usize,
) -> Result<Option<String>> {
    value
        .map(|value| required_text(field, value, max_len).map(Some))
        .unwrap_or(Ok(None))
}

pub(crate) fn normalize_contact_email(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = normalize_optional_text("application_contact_email", value, 254)? else {
        return Ok(None);
    };
    let valid = value.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    });
    if !valid {
        bail!("application_contact_email_invalid");
    }
    Ok(Some(value))
}

pub(crate) fn normalize_api_base_url(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = normalize_optional_text("application_api_base_url", value, 2048)? else {
        return Ok(None);
    };
    let parsed =
        Url::parse(&value).map_err(|_| anyhow::anyhow!("application_api_base_url_invalid"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() || parsed.fragment().is_some() {
        bail!("application_api_base_url_invalid");
    }
    Ok(Some(value))
}

fn validate_status_transition(current: &str, next: &str) -> Result<()> {
    if !is_valid_application_status(next) {
        bail!("application_status_invalid");
    }
    if current == next
        || matches!(
            (current, next),
            (APPLICATION_STATUS_ACTIVE, APPLICATION_STATUS_DISABLED)
                | (APPLICATION_STATUS_ACTIVE, APPLICATION_STATUS_ARCHIVED)
                | (APPLICATION_STATUS_DISABLED, APPLICATION_STATUS_ACTIVE)
                | (APPLICATION_STATUS_DISABLED, APPLICATION_STATUS_ARCHIVED)
                | (APPLICATION_STATUS_ARCHIVED, APPLICATION_STATUS_ACTIVE)
        )
    {
        return Ok(());
    }
    bail!("application_status_transition_invalid");
}

fn validate_create(request: &CreateApplicationRequest) -> Result<ValidatedApplicationCreate> {
    let slug = normalize_slug(&request.slug)?;
    let name = required_text("application_name", &request.name, 120)?;
    let kind = required_text("application_kind", &request.kind, 32)?;
    if !is_valid_application_kind(&kind) {
        bail!("application_kind_invalid");
    }
    Ok(ValidatedApplicationCreate {
        slug,
        name,
        description: normalize_optional_text(
            "application_description",
            request.description.as_deref(),
            2000,
        )?,
        kind,
        contact_email: normalize_contact_email(request.contact_email.as_deref())?,
        api_base_url: normalize_api_base_url(request.api_base_url.as_deref())?,
    })
}

struct ValidatedApplicationCreate {
    slug: String,
    name: String,
    description: Option<String>,
    kind: String,
    contact_email: Option<String>,
    api_base_url: Option<String>,
}

async fn global_or_manager_transaction<'a>(
    pool: &'a PgPool,
    organization_id: &str,
    actor_principal_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::organization::lock_active_organization_manager(
        &mut transaction,
        organization_id,
        actor_principal_id,
    )
    .await?;
    Ok(transaction)
}

async fn organization_tenant_id(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<String> {
    sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(organization_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("organization_not_found"))
}

async fn insert_application_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: &str,
    application: &Application,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(format!(
        "application_id={};organization_id={};slug={};status={}",
        application.id, application.organization_id, application.slug, application.status
    ))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub async fn create_application_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    request: &CreateApplicationRequest,
) -> Result<Application> {
    let input = validate_create(request)?;
    let mut transaction =
        global_or_manager_transaction(pool, organization_id, actor_principal_id).await?;
    let tenant_id = organization_tenant_id(&mut transaction, organization_id).await?;
    let application = sqlx::query_as::<_, Application>(
        "INSERT INTO applications
            (id, tenant_id, organization_id, slug, name, description, kind,
             contact_email, api_base_url, status, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, tenant_id, organization_id, slug, name, description, kind,
                   contact_email, api_base_url, status, created_by, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(organization_id)
    .bind(&input.slug)
    .bind(&input.name)
    .bind(&input.description)
    .bind(&input.kind)
    .bind(&input.contact_email)
    .bind(&input.api_base_url)
    .bind(APPLICATION_STATUS_ACTIVE)
    .bind(actor_principal_id)
    .fetch_one(&mut *transaction)
    .await?;
    insert_application_audit(
        &mut transaction,
        "application.created",
        actor_principal_id,
        &application,
    )
    .await?;
    transaction.commit().await?;
    Ok(application)
}

pub async fn list_applications_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    query: &ApplicationListQuery,
) -> Result<(Vec<Application>, bool, i64, i64)> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    if let Some(status) = query.status.as_deref() {
        if !is_valid_application_status(status) {
            bail!("application_status_invalid");
        }
    }
    let mut transaction =
        global_or_manager_transaction(pool, organization_id, actor_principal_id).await?;
    let mut rows = sqlx::query_as::<_, Application>(
        "SELECT id, tenant_id, organization_id, slug, name, description, kind,
                contact_email, api_base_url, status, created_by, created_at, updated_at
         FROM applications
         WHERE organization_id = $1
           AND ($2::TEXT IS NULL OR status = $2)
         ORDER BY created_at DESC, id DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(organization_id)
    .bind(&query.status)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    transaction.commit().await?;
    Ok((rows, has_more, limit, offset))
}

pub async fn get_application_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    application_id: &str,
) -> Result<Option<Application>> {
    let mut transaction =
        global_or_manager_transaction(pool, organization_id, actor_principal_id).await?;
    let application = sqlx::query_as::<_, Application>(
        "SELECT id, tenant_id, organization_id, slug, name, description, kind,
                contact_email, api_base_url, status, created_by, created_at, updated_at
         FROM applications WHERE id = $1 AND organization_id = $2",
    )
    .bind(application_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(application)
}

pub async fn update_application_as_organization_manager(
    pool: &PgPool,
    organization_id: &str,
    actor_principal_id: &str,
    application_id: &str,
    request: &UpdateApplicationRequest,
) -> Result<Option<Application>> {
    let name = request
        .name
        .as_deref()
        .map(|value| required_text("application_name", value, 120))
        .transpose()?;
    let description = normalize_optional_text(
        "application_description",
        request.description.as_deref(),
        2000,
    )?;
    let kind = request
        .kind
        .as_deref()
        .map(|value| {
            let value = required_text("application_kind", value, 32)?;
            if !is_valid_application_kind(&value) {
                bail!("application_kind_invalid");
            }
            Ok(value)
        })
        .transpose()?;
    let contact_email = request
        .contact_email
        .as_deref()
        .map(|value| normalize_contact_email(Some(value)))
        .transpose()?
        .flatten();
    let api_base_url = request
        .api_base_url
        .as_deref()
        .map(|value| normalize_api_base_url(Some(value)))
        .transpose()?
        .flatten();
    let mut transaction =
        global_or_manager_transaction(pool, organization_id, actor_principal_id).await?;
    let previous = sqlx::query_as::<_, Application>(
        "SELECT id, tenant_id, organization_id, slug, name, description, kind,
                contact_email, api_base_url, status, created_by, created_at, updated_at
         FROM applications WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(application_id)
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(previous) = previous else {
        transaction.commit().await?;
        return Ok(None);
    };
    let next_status = request.status.as_deref().unwrap_or(&previous.status);
    validate_status_transition(&previous.status, next_status)?;
    let application = sqlx::query_as::<_, Application>(
        "UPDATE applications
         SET name = COALESCE($2, name), description = COALESCE($3, description),
             kind = COALESCE($4, kind), contact_email = COALESCE($5, contact_email),
             api_base_url = COALESCE($6, api_base_url), status = $7, updated_at = NOW()
         WHERE id = $1 AND organization_id = $8
         RETURNING id, tenant_id, organization_id, slug, name, description, kind,
                   contact_email, api_base_url, status, created_by, created_at, updated_at",
    )
    .bind(application_id)
    .bind(name)
    .bind(description)
    .bind(kind)
    .bind(contact_email)
    .bind(api_base_url)
    .bind(next_status)
    .bind(organization_id)
    .fetch_one(&mut *transaction)
    .await?;
    let event = if previous.status != application.status {
        "application.status_changed"
    } else {
        "application.updated"
    };
    insert_application_audit(&mut transaction, event, actor_principal_id, &application).await?;
    transaction.commit().await?;
    Ok(Some(application))
}
