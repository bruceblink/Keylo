//! Platform-wide certificate metadata inventory.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::PgPool;

use crate::models::IssuedCertificate;

use super::{global_transaction, CERTIFICATE_COLUMNS};

/// Read one extra row to determine whether the caller should request another page.
/// The cursor uses the same descending columns as the query's ordering.
pub async fn list_certificate_inventory(
    pool: &PgPool,
    status: Option<&str>,
    trust_domain_id: Option<&str>,
    after: Option<(NaiveDateTime, &str)>,
    limit: i64,
) -> Result<Vec<IssuedCertificate>> {
    ensure!(
        (1..=101).contains(&limit),
        "private_ca_inventory_limit_invalid"
    );
    let mut tx = global_transaction(pool).await?;
    let (created_at, id) = match after {
        Some((created_at, id)) => (Some(created_at), Some(id)),
        None => (None, None),
    };
    let rows = sqlx::query_as::<_, IssuedCertificate>(sqlx::AssertSqlSafe(format!(
        "SELECT {CERTIFICATE_COLUMNS} FROM issued_certificates
         WHERE ($1::text IS NULL OR status = $1)
           AND ($2::text IS NULL OR trust_domain_id = $2)
           AND ($3::timestamp IS NULL OR (created_at, id) < ($3, $4::text))
         ORDER BY created_at DESC, id DESC LIMIT $5"
    )))
    .bind(status)
    .bind(trust_domain_id)
    .bind(created_at)
    .bind(id)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows)
}
