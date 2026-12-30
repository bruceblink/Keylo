//! Read public certificate metadata and revoke within the caller's transaction.

use super::platform_certificates::CertificateEntry;
use crate::db::private_ca_revocation;
use anyhow::{anyhow, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::NaiveDateTime;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

#[derive(FromRow)]
pub(super) struct CertificateVersion {
    #[sqlx(flatten)]
    pub entry: CertificateEntry,
    #[sqlx(rename = "updated_at")]
    revision: NaiveDateTime,
}

impl CertificateVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&("platform.certificate", &self.entry, self.revision))
            .expect("certificate metadata serializes");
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
) -> Result<Option<CertificateVersion>, sqlx::Error> {
    let suffix = if lock {
        " FOR UPDATE OF certificate"
    } else {
        ""
    };
    let query = format!("SELECT certificate.id, serial_number, subject, domain.name AS trust_domain,
        certificate.status, not_before AT TIME ZONE 'UTC' AS not_before,
        not_after AT TIME ZONE 'UTC' AS not_after, certificate.updated_at
        FROM issued_certificates AS certificate JOIN trust_domains AS domain ON domain.id = certificate.trust_domain_id
        WHERE certificate.id = $1 AND certificate.organization_id IS NULL AND certificate.tenant_id IS NULL
          AND domain.organization_id IS NULL AND domain.tenant_id IS NULL{suffix}");
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
}

/// The caller holds the platform certificate lock. The system audit links to the
/// platform operation, which records the human actor. No reason enters either audit.
pub(super) async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    reason: &str,
    operation_id: &str,
) -> Result<CertificateVersion> {
    let revocation = private_ca_revocation::revoke_certificate_in_transaction(tx, id, reason)
        .await?
        .ok_or_else(|| anyhow!("certificate disappeared during revocation"))?;
    let detail =
        json!({"certificate_id":id,"revocation_id":revocation.id,"operation_id":operation_id})
            .to_string();
    sqlx::query("INSERT INTO audit_logs (id, event_type, detail) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4().to_string())
        .bind("private_ca.certificate.revoked")
        .bind(detail)
        .execute(&mut **tx)
        .await?;
    get(tx, id, false)
        .await?
        .ok_or_else(|| anyhow!("revoked certificate disappeared"))
}
