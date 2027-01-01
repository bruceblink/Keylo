//! Read public identity-source fields and update only platform status.

use super::platform_identity_sources::IdentitySourceEntry;
use crate::db::identity::invalidation;
use anyhow::Result;
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{types::Json as SqlJson, FromRow, Postgres, Transaction};

#[derive(Deserialize, Serialize)]
pub(super) struct Connection {
    issuer: String,
    client_id: String,
    redirect_uri: String,
    credential_configured: bool,
}

impl Connection {
    fn public(&self) -> bool {
        fn safe_url(value: &str) -> bool {
            url::Url::parse(value).is_ok_and(|url| {
                matches!(url.scheme(), "https" | "http")
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
        }
        safe_url(&self.issuer)
            && safe_url(&self.redirect_uri)
            && !self.client_id.is_empty()
            && !self.client_id.chars().any(char::is_control)
    }
}

#[derive(FromRow)]
pub(super) struct SourceVersion {
    #[sqlx(flatten)]
    pub entry: IdentitySourceEntry,
    #[sqlx(rename = "console_revision")]
    revision: i64,
    connection: Option<SqlJson<Connection>>,
}

impl SourceVersion {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&("platform.identity_source", &self.entry, self.revision))
            .expect("identity source serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }

    pub fn public_body(self) -> serde_json::Value {
        let mut body = serde_json::to_value(self.entry).expect("identity source serializes");
        let connection = self.connection.filter(|value| value.0.public());
        body["connection"] = serde_json::to_value(connection).expect("connection serializes");
        body
    }

    pub fn response(self) -> Response {
        let etag = self.etag();
        let mut response = Json(self.public_body()).into_response();
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
        );
        response
    }
}

/// Names are globally unique, including sources owned by an organization.
pub(super) async fn name_exists(tx: &mut Transaction<'_, Postgres>, name: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM identity_sources WHERE name = $1)")
            .bind(name)
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub(super) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    name: &str,
    display_name: &str,
    config: &serde_json::Value,
) -> Result<bool> {
    let inserted = sqlx::query(
        "INSERT INTO identity_sources
        (id, name, display_name, source_type, config, claim_mapping, active, jit_enabled,
         auto_link_enabled, allowed_user_class, organization_strategy, organization_id)
        VALUES ($1, $2, $3, 'oidc_upstream', $4, '{}'::jsonb, false, false, false,
                'external_customer', 'none', NULL) ON CONFLICT (name) DO NOTHING",
    )
    .bind(id)
    .bind(name)
    .bind(display_name)
    .bind(config)
    .execute(&mut **tx)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

/// The caller holds the platform source lock and has checked the version.
pub(super) async fn edit(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    display_name: &str,
    encrypted: Option<&str>,
    actor: &str,
) -> Result<()> {
    sqlx::query("UPDATE identity_sources SET display_name = $2,
        config = CASE WHEN $3::text IS NULL THEN config ELSE
          config || jsonb_build_object('client_secret', $3::text, 'keylo_credential_format', 'provider-secret:v1') END,
        updated_at = clock_timestamp() WHERE id = $1 AND organization_id IS NULL")
        .bind(id).bind(display_name).bind(encrypted).execute(&mut **tx).await?;
    if encrypted.is_some() {
        invalidation::invalidate(
            tx,
            id,
            Some(actor),
            "identity_source_credential_rotated",
            "identity_source.credential_rotated",
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    lock: bool,
) -> Result<Option<SourceVersion>> {
    // Select only public connection fields. The credential remains in PostgreSQL.
    let query = format!(
        "SELECT id, name, display_name, source_type, active, console_revision,
        CASE WHEN source_type = 'oidc_upstream' AND jsonb_typeof(config->'issuer') = 'string'
          AND jsonb_typeof(config->'client_id') = 'string'
          AND jsonb_typeof(config->'redirect_uri') = 'string'
        THEN jsonb_build_object('issuer', config->>'issuer', 'client_id', config->>'client_id',
          'redirect_uri', config->>'redirect_uri', 'credential_configured',
          coalesce(length(config->>'client_secret') > 0, false)) END AS connection
        FROM identity_sources WHERE id = $1 AND organization_id IS NULL {}",
        if lock { "FOR UPDATE" } else { "" }
    );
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
