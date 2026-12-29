//! Read and change one platform binding. The database trigger records invalidation.

use super::platform_workload_identities::WorkloadIdentityEntry;
use anyhow::{anyhow, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::NaiveDateTime;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow)]
pub(super) struct BindingVersion {
    #[sqlx(flatten)]
    pub entry: WorkloadIdentityEntry,
    revision: NaiveDateTime,
}

impl BindingVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&("platform.workload_identity", &self.entry, self.revision))
            .expect("binding metadata serializes");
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
) -> Result<Option<BindingVersion>> {
    let suffix = if lock { " FOR UPDATE OF binding" } else { "" };
    let query = format!("SELECT binding.id, binding.principal_id, principal.principal_type,
        binding.trust_domain, binding.workload_path, binding.status,
        binding.not_before AT TIME ZONE 'UTC' AS not_before,
        binding.not_after AT TIME ZONE 'UTC' AS not_after, binding.updated_at AS revision
        FROM machine_certificate_bindings AS binding JOIN principals AS principal ON principal.id = binding.principal_id
        WHERE binding.id = $1 AND binding.organization_id IS NULL AND binding.tenant_id IS NULL
          AND principal.principal_type IN ('device', 'service'){suffix}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// The caller holds the platform binding lock and has checked its active state.
pub(super) async fn change(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    status: &str,
    reason: Option<&str>,
) -> Result<BindingVersion> {
    if !crate::db::machine_certificate::update_machine_certificate_binding_status_in_transaction(
        tx, id, status, reason,
    )
    .await?
    {
        return Err(anyhow!("workload binding disappeared"));
    }
    get(tx, id, false)
        .await?
        .ok_or_else(|| anyhow!("changed workload binding disappeared"))
}
