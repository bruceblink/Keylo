//! Read only catalog fields within the authorized organization transaction.

use super::{
    application_input::{public_base_url, ApplicationInput},
    application_query::ApplicationQuery,
    organization_pagination::PageResult,
};
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(Serialize, FromRow)]
pub(super) struct ApplicationView {
    id: String,
    name: String,
    slug: String,
    kind: String,
    status: String,
}

// strpos treats percent and underscore as literal characters.
const FILTER: &str = "FROM applications WHERE organization_id = $1
    AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0
        OR strpos(lower(slug), lower($2)) > 0)
    AND ($3::text IS NULL OR status = $3)";

/// Count and select using the same organization and filters in one snapshot.
pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    query: &ApplicationQuery,
) -> Result<PageResult<ApplicationView>> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {FILTER}")))
        .bind(organization)
        .bind(&query.q)
        .bind(query.status)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT id, name, slug, kind, status {FILTER} ORDER BY name, id LIMIT $4 OFFSET $5"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(organization)
        .bind(&query.q)
        .bind(query.status)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(count as u64),
    })
}

#[derive(Serialize, FromRow)]
pub(super) struct ApplicationDetail {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub contact_email: Option<String>,
    pub api_base_url: Option<String>,
    pub status: String,
    #[serde(skip)]
    version: i64,
}

impl ApplicationDetail {
    pub fn etag(&self, org: &str) -> String {
        let bytes =
            serde_json::to_vec(&(org, self.version, self)).expect("application fields serialize");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

const DETAIL: &str = "SELECT id, slug, name, kind, description, contact_email, api_base_url,
    status, console_version AS version FROM applications WHERE organization_id = $1 AND id = $2";

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
) -> Result<Option<ApplicationDetail>> {
    let mut item: Option<ApplicationDetail> = sqlx::query_as(DETAIL)
        .bind(org)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    if let Some(item) = &mut item {
        if item
            .api_base_url
            .as_deref()
            .is_some_and(|url| !public_base_url(url))
        {
            item.api_base_url = None;
        }
    }
    Ok(item)
}

/// Lock the same row that the legacy application update locks.
pub(super) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
) -> Result<Option<ApplicationDetail>> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id FROM applications WHERE organization_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(org)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    if found.is_none() {
        return Ok(None);
    }
    get(tx, org, id).await
}

pub(super) async fn slug_taken(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    slug: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM applications WHERE organization_id = $1 AND slug = $2)",
    )
    .bind(org)
    .bind(slug)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    actor: &str,
    input: &ApplicationInput,
) -> Result<bool> {
    let count = sqlx::query(
        "INSERT INTO applications (id, tenant_id, organization_id, slug, name, kind, description,
            contact_email, api_base_url, status, created_by)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6, $7, $8, 'active', $9)
         ON CONFLICT (organization_id, slug) DO NOTHING",
    )
    .bind(id)
    .bind(org)
    .bind(input.slug.as_deref().expect("create slug"))
    .bind(&input.name)
    .bind(&input.kind)
    .bind(&input.description)
    .bind(&input.contact_email)
    .bind(&input.api_base_url)
    .bind(actor)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(count == 1)
}

pub(super) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    input: &ApplicationInput,
) -> Result<()> {
    let count = sqlx::query(
        "UPDATE applications SET name = $3, kind = $4, description = $5, contact_email = $6,
            api_base_url = $7, updated_at = clock_timestamp()
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(org)
    .bind(id)
    .bind(&input.name)
    .bind(&input.kind)
    .bind(&input.description)
    .bind(&input.contact_email)
    .bind(&input.api_base_url)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(count == 1, "application not updated");
    Ok(())
}

pub(super) async fn status(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    status: &str,
) -> Result<()> {
    let count = sqlx::query(
        "UPDATE applications SET status = $3, updated_at = clock_timestamp()
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(org)
    .bind(id)
    .bind(status)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(count == 1, "application status not updated");
    Ok(())
}
