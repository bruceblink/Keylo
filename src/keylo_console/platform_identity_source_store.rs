//! Read public identity-source fields and update only platform status.

use super::platform_identity_sources::IdentitySourceEntry;
use crate::db::identity::invalidation;
use anyhow::Result;
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow)]
pub(super) struct SourceVersion {
    #[sqlx(flatten)]
    pub entry: IdentitySourceEntry,
    #[sqlx(rename = "console_revision")]
    revision: i64,
}

impl SourceVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&("platform.identity_source", &self.entry, self.revision))
            .expect("identity source serializes");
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
) -> Result<Option<SourceVersion>> {
    let query = if lock {
        "SELECT id, name, display_name, source_type, active, console_revision FROM identity_sources
         WHERE id = $1 AND organization_id IS NULL FOR UPDATE"
    } else {
        "SELECT id, name, display_name, source_type, active, console_revision FROM identity_sources
         WHERE id = $1 AND organization_id IS NULL"
    };
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// The caller holds the source row lock. OIDC revocation shares the status transaction.
pub(super) async fn update(
    tx: &mut Transaction<'_, Postgres>,
    current: &SourceVersion,
    active: bool,
    actor: &str,
) -> Result<SourceVersion> {
    sqlx::query(
        "UPDATE identity_sources SET active = $2, updated_at = clock_timestamp()
         WHERE id = $1 AND organization_id IS NULL",
    )
    .bind(&current.entry.id)
    .bind(active)
    .execute(&mut **tx)
    .await?;
    if !active && current.entry.source_type == "oidc_upstream" {
        invalidation::invalidate(
            tx,
            &current.entry.id,
            Some(actor),
            "identity_source_disabled",
            "identity_source.disabled",
        )
        .await?;
    }
    get(tx, &current.entry.id, false)
        .await?
        .ok_or_else(|| anyhow::anyhow!("updated identity source disappeared"))
}
