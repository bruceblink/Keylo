use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    CreateTrustBundleVersionParams, TrustBundleVersion, TRUST_BUNDLE_STATUS_ACTIVE,
    TRUST_BUNDLE_STATUS_RETIRED, TRUST_BUNDLE_STATUS_REVOKED,
};

const SELECT_BUNDLE: &str = "SELECT id, tenant_id, organization_id, trust_domain,
    version, bundle_sha256, certificate_count, status, not_before, not_after,
    activated_at, retired_at, revoked_at, revoke_reason, created_at, updated_at
    FROM trust_bundle_versions";

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn required_text(value: &str, name: &str, max_len: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_len {
        bail!("{name}_invalid");
    }
    Ok(value.to_owned())
}

fn normalize_scope(value: Option<&str>) -> Result<Option<String>> {
    value
        .map(|value| required_text(value, "trust_bundle_organization_id", 255))
        .transpose()
}

fn normalize_trust_domain(value: &str) -> Result<String> {
    let value = required_text(value, "trust_bundle_trust_domain", 253)?.to_ascii_lowercase();
    if !value.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
    }) || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
    {
        bail!("trust_bundle_trust_domain_invalid");
    }
    Ok(value)
}

fn normalize_fingerprint(value: &str) -> Result<String> {
    let value = required_text(value, "trust_bundle_sha256", 64)?.to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("trust_bundle_sha256_invalid");
    }
    Ok(value)
}

fn validate_create(params: &CreateTrustBundleVersionParams<'_>) -> Result<(String, String)> {
    if params.version <= 0 {
        bail!("trust_bundle_version_invalid");
    }
    if params.certificate_count < 0 {
        bail!("trust_bundle_certificate_count_invalid");
    }
    if params.not_after <= params.not_before {
        bail!("trust_bundle_validity_invalid");
    }
    Ok((
        normalize_trust_domain(params.trust_domain)?,
        normalize_fingerprint(params.bundle_sha256)?,
    ))
}

/// Create one staged trust-bundle metadata row. It records a digest and
/// validity window only; it does not load trust or store certificate material.
pub async fn create_trust_bundle_version(
    pool: &PgPool,
    params: CreateTrustBundleVersionParams<'_>,
) -> Result<TrustBundleVersion> {
    let organization_id = normalize_scope(params.organization_id)?;
    let (trust_domain, bundle_sha256) = validate_create(&params)?;
    let mut transaction = global_transaction(pool).await?;
    if let Some(organization_id) = organization_id.as_deref() {
        let status = sqlx::query_as::<_, (String, String)>(
            "SELECT organization.status, tenant.status
             FROM organizations AS organization
             INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
             WHERE organization.id = $1",
        )
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if status
            .as_ref()
            .is_none_or(|(organization, tenant)| organization != "active" || tenant != "active")
        {
            bail!("trust_bundle_organization_not_active");
        }
    }
    let bundle = sqlx::query_as::<_, TrustBundleVersion>(
        "INSERT INTO trust_bundle_versions
            (id, organization_id, trust_domain, version, bundle_sha256,
             certificate_count, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, tenant_id, organization_id, trust_domain, version,
                   bundle_sha256, certificate_count, status, not_before, not_after,
                   activated_at, retired_at, revoked_at, revoke_reason,
                   created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(organization_id)
    .bind(trust_domain)
    .bind(params.version)
    .bind(bundle_sha256)
    .bind(params.certificate_count)
    .bind(params.not_before)
    .bind(params.not_after)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(bundle)
}

/// List rows in one exact platform or organization scope.
pub async fn list_trust_bundle_versions(
    pool: &PgPool,
    organization_id: Option<&str>,
    trust_domain: Option<&str>,
) -> Result<Vec<TrustBundleVersion>> {
    let organization_id = normalize_scope(organization_id)?;
    let trust_domain = trust_domain.map(normalize_trust_domain).transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let rows = sqlx::query_as::<_, TrustBundleVersion>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BUNDLE}
         WHERE organization_id IS NOT DISTINCT FROM $1
           AND ($2::TEXT IS NULL OR trust_domain = $2)
         ORDER BY trust_domain, version DESC, id"
    )))
    .bind(organization_id)
    .bind(trust_domain)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

/// Read one metadata row by ID.
pub async fn get_trust_bundle_version(
    pool: &PgPool,
    bundle_id: &str,
) -> Result<Option<TrustBundleVersion>> {
    let bundle_id = required_text(bundle_id, "trust_bundle_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TrustBundleVersion>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BUNDLE} WHERE id = $1"
    )))
    .bind(bundle_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// Select only the explicitly requested active and currently valid version.
/// There is no latest-version or default fallback.
pub async fn select_active_trust_bundle_version(
    pool: &PgPool,
    organization_id: Option<&str>,
    trust_domain: &str,
    version: i64,
) -> Result<Option<TrustBundleVersion>> {
    let organization_id = normalize_scope(organization_id)?;
    let trust_domain = normalize_trust_domain(trust_domain)?;
    if version <= 0 {
        bail!("trust_bundle_version_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, TrustBundleVersion>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BUNDLE}
         WHERE organization_id IS NOT DISTINCT FROM $1
           AND trust_domain = $2
           AND version = $3
           AND status = 'active'
           AND not_before <= NOW()
           AND not_after > NOW()"
    )))
    .bind(organization_id)
    .bind(trust_domain)
    .bind(version)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// Activate a staged row. Multiple valid active versions may overlap.
pub async fn activate_trust_bundle_version(
    pool: &PgPool,
    bundle_id: &str,
) -> Result<Option<TrustBundleVersion>> {
    update_status(pool, bundle_id, TRUST_BUNDLE_STATUS_ACTIVE, None).await
}

/// Retire an active or staged row without deleting its history.
pub async fn retire_trust_bundle_version(
    pool: &PgPool,
    bundle_id: &str,
) -> Result<Option<TrustBundleVersion>> {
    update_status(pool, bundle_id, TRUST_BUNDLE_STATUS_RETIRED, None).await
}

/// Revoke a row. Revocation is terminal and remains visible for audit.
pub async fn revoke_trust_bundle_version(
    pool: &PgPool,
    bundle_id: &str,
    reason: Option<&str>,
) -> Result<Option<TrustBundleVersion>> {
    let reason = reason
        .map(|value| required_text(value, "trust_bundle_revoke_reason", 2048))
        .transpose()?;
    update_status(
        pool,
        bundle_id,
        TRUST_BUNDLE_STATUS_REVOKED,
        reason.as_deref(),
    )
    .await
}

async fn update_status(
    pool: &PgPool,
    bundle_id: &str,
    status: &str,
    reason: Option<&str>,
) -> Result<Option<TrustBundleVersion>> {
    let bundle_id = required_text(bundle_id, "trust_bundle_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, TrustBundleVersion>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BUNDLE} WHERE id = $1 FOR UPDATE"
    )))
    .bind(&bundle_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if current.status == status {
        if reason.is_some() && current.revoke_reason.as_deref() != reason {
            bail!("trust_bundle_lifecycle_metadata_immutable");
        }
        transaction.commit().await?;
        return Ok(Some(current));
    }
    let row = sqlx::query_as::<_, TrustBundleVersion>(sqlx::AssertSqlSafe(
        "UPDATE trust_bundle_versions
         SET status = $2, revoke_reason = CASE WHEN $2 = 'revoked' THEN $3 ELSE revoke_reason END
         WHERE id = $1
         RETURNING id, tenant_id, organization_id, trust_domain, version,
                   bundle_sha256, certificate_count, status, not_before, not_after,
                   activated_at, retired_at, revoked_at, revoke_reason,
                   created_at, updated_at"
            .to_owned(),
    ))
    .bind(bundle_id)
    .bind(status)
    .bind(reason)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Some(row))
}
