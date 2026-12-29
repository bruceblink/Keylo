//! Read and disable platform trust domains without changing child records.

use super::platform_trust_domains::TrustDomainEntry;
use anyhow::{anyhow, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::NaiveDateTime;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

#[derive(FromRow)]
pub(super) struct DomainVersion {
    #[sqlx(flatten)]
    pub entry: TrustDomainEntry,
    #[sqlx(rename = "updated_at")]
    revision: NaiveDateTime,
}

impl DomainVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&("platform.trust_domain", &self.entry, self.revision))
            .expect("trust domain metadata serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }

    pub fn response(self) -> Response {
        let etag = self.etag();
        let mut response = Json(self.entry).into_response();
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
        );
        response
    }
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    lock: bool,
) -> Result<Option<DomainVersion>> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT id, name, status, updated_at FROM trust_domains
        WHERE id = $1 AND organization_id IS NULL AND tenant_id IS NULL{suffix}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// The caller holds the platform row lock and has checked the active state.
pub(super) async fn disable(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    actor: &str,
) -> Result<DomainVersion> {
    crate::db::private_ca::disable_trust_domain_in_transaction(tx, id)
        .await?
        .ok_or_else(|| anyhow!("trust domain disappeared"))?;
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4().to_string())
        .bind("private_ca.trust_domain.disabled")
        .bind(actor)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    get(tx, id, false)
        .await?
        .ok_or_else(|| anyhow!("disabled trust domain disappeared"))
}
