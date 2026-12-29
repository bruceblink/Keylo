//! Platform profile details and activation under a lock on the profile and its parent domain.

use super::platform_certificate_profiles::CertificateProfileEntry;
use anyhow::{anyhow, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::NaiveDateTime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

#[derive(FromRow, Serialize)]
pub(super) struct ProfileVersion {
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub entry: CertificateProfileEntry,
    pub activation_available: bool,
    #[serde(skip)]
    domain_status: String,
    #[sqlx(rename = "profile_updated_at")]
    #[serde(skip)]
    profile_revision: NaiveDateTime,
    #[sqlx(rename = "domain_updated_at")]
    #[serde(skip)]
    domain_revision: NaiveDateTime,
}

impl ProfileVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&(
            "platform.certificate_profile",
            self,
            &self.domain_status,
            self.profile_revision,
            self.domain_revision,
        ))
        .expect("profile metadata serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }

    pub fn response(self) -> Response {
        let etag = self.etag();
        let mut response = Json(self).into_response();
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
) -> Result<Option<ProfileVersion>> {
    let suffix = if lock {
        " FOR UPDATE OF profile, domain"
    } else {
        ""
    };
    let query = format!("SELECT profile.id, profile.name, profile.trust_domain_id,
        domain.name AS trust_domain, profile.version::text AS version, profile.profile_type, profile.status,
        (profile.status = 'draft' AND domain.status = 'active') AS activation_available,
        domain.status AS domain_status, profile.updated_at AS profile_updated_at, domain.updated_at AS domain_updated_at
        FROM certificate_profiles AS profile JOIN trust_domains AS domain ON domain.id = profile.trust_domain_id
        WHERE profile.id = $1 AND profile.organization_id IS NULL AND profile.tenant_id IS NULL
          AND domain.organization_id IS NULL AND domain.tenant_id IS NULL{suffix}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// The caller holds both locks and has checked the draft and parent states.
pub(super) async fn activate(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    actor: &str,
) -> Result<ProfileVersion> {
    let changed = sqlx::query(
        "UPDATE certificate_profiles SET status = 'active' WHERE id = $1 AND status = 'draft'",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(anyhow!("profile disappeared"));
    }
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4().to_string())
        .bind("private_ca.profile.activated")
        .bind(actor)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    get(tx, id, false)
        .await?
        .ok_or_else(|| anyhow!("activated profile disappeared"))
}
