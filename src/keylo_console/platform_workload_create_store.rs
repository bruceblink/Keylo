//! Platform-only lookups and inserts for workload binding creation.

use super::{
    directory_query::DirectoryQuery,
    organization_pagination::PageResult,
    platform_workload_create_input::{PrincipalChoice, ValidatedWorkload},
};
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

const CANDIDATES: &str = " FROM principals p
    LEFT JOIN device_principal_scopes d ON d.principal_id = p.id
    LEFT JOIN service_clients s ON p.principal_type = 'service' AND s.service_id = p.ref_id
    WHERE p.active AND (
        (p.principal_type = 'device' AND d.scope_kind = 'platform'
            AND d.organization_id IS NULL AND d.tenant_id IS NULL)
        OR (p.principal_type = 'service' AND s.active AND s.scope_kind = 'platform'
            AND s.organization_id IS NULL AND s.tenant_id IS NULL))";

#[derive(FromRow, Serialize)]
pub(super) struct Candidate {
    principal_id: String,
    principal_type: String,
    display_name: String,
}

pub(super) async fn candidates(
    tx: &mut Transaction<'_, Postgres>,
    query: &DirectoryQuery,
) -> Result<PageResult<Candidate>> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let filter = format!(
        "{CANDIDATES} AND ($1::text IS NULL OR
        strpos(lower(p.display_name), lower($1)) > 0 OR strpos(lower(p.id), lower($1)) > 0)"
    );
    let count = format!("SELECT count(*){filter}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(query.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT p.id AS principal_id, p.principal_type, p.display_name
        {filter} ORDER BY p.display_name, p.id LIMIT $2 OFFSET $3"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(query.q.as_deref())
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

/// Lock the domain and selected Principal before checking their current state.
pub(super) async fn domain_active(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
) -> Result<Option<bool>> {
    Ok(sqlx::query_scalar(
        "SELECT status = 'active' FROM trust_domains
        WHERE name = $1 AND organization_id IS NULL AND tenant_id IS NULL FOR SHARE",
    )
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(super) async fn principal_active(tx: &mut Transaction<'_, Postgres>, id: &str) -> Result<bool> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT principal_type FROM principals WHERE id = $1 AND active
         AND principal_type IN ('device', 'service') FOR SHARE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    let query = match kind.as_deref() {
        Some("device") => {
            "SELECT true FROM device_principal_scopes WHERE principal_id = $1
            AND scope_kind = 'platform' AND organization_id IS NULL AND tenant_id IS NULL FOR SHARE"
        }
        Some("service") => {
            "SELECT true FROM service_clients s JOIN principals p ON p.ref_id = s.service_id
            WHERE p.id = $1 AND s.active AND s.scope_kind = 'platform'
            AND s.organization_id IS NULL AND s.tenant_id IS NULL FOR SHARE OF s"
        }
        _ => return Ok(false),
    };
    Ok(sqlx::query_scalar(query)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(false))
}

pub(super) async fn binding_exists(
    tx: &mut Transaction<'_, Postgres>,
    input: &ValidatedWorkload,
) -> Result<bool> {
    let cert = &input.certificate;
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM machine_certificate_bindings
        WHERE certificate_sha256 = $1 OR (tenant_id IS NULL AND uri_san = $2))",
    )
    .bind(&cert.sha256)
    .bind(cert.identity.canonical_uri())
    .fetch_one(&mut **tx)
    .await?)
}

/// Insert the optional device and binding inside a caller-owned savepoint.
pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    input: &ValidatedWorkload,
    id: &str,
) -> Result<bool> {
    let principal_id = match &input.principal {
        PrincipalChoice::Existing { principal_id } => principal_id.clone(),
        PrincipalChoice::NewDevice { display_name } => {
            let device_id = Uuid::new_v4().to_string();
            let principal_id = format!("device-{device_id}");
            sqlx::query(
                "INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
                VALUES ($1, 'device', $2, $3, $4, TRUE)",
            )
            .bind(&principal_id)
            .bind(format!("device:{device_id}"))
            .bind(&device_id)
            .bind(display_name)
            .execute(&mut **tx)
            .await?;
            sqlx::query(
                "INSERT INTO device_principal_scopes (principal_id, scope_kind)
                VALUES ($1, 'platform')",
            )
            .bind(&principal_id)
            .execute(&mut **tx)
            .await?;
            principal_id
        }
    };
    let cert = &input.certificate;
    let inserted = sqlx::query("INSERT INTO machine_certificate_bindings
        (id, principal_id, trust_domain, workload_path, uri_san, certificate_sha256, not_before, not_after)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING")
        .bind(id).bind(principal_id).bind(cert.identity.trust_domain())
        .bind(cert.identity.workload_path()).bind(cert.identity.canonical_uri())
        .bind(&cert.sha256).bind(cert.not_before).bind(cert.not_after)
        .execute(&mut **tx).await?.rows_affected();
    Ok(inserted == 1)
}
