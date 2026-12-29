use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    CreateMachineCertificateBindingParams, MachineCertificateBinding,
    MACHINE_CERTIFICATE_STATUS_DISABLED, MACHINE_CERTIFICATE_STATUS_REVOKED,
};
use crate::mtls_identity::SpiffeUriSanCandidate;

const SELECT_BINDING: &str = "SELECT machine_certificate_bindings.id,
    machine_certificate_bindings.principal_id, machine_certificate_bindings.tenant_id,
    machine_certificate_bindings.organization_id, machine_certificate_bindings.trust_domain,
    machine_certificate_bindings.workload_path, machine_certificate_bindings.uri_san,
    machine_certificate_bindings.certificate_sha256, machine_certificate_bindings.status,
    machine_certificate_bindings.not_before, machine_certificate_bindings.not_after,
    machine_certificate_bindings.revoked_at, machine_certificate_bindings.revoke_reason,
    machine_certificate_bindings.disabled_at, machine_certificate_bindings.created_at,
    machine_certificate_bindings.updated_at
    FROM machine_certificate_bindings";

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

fn normalize_trust_domain(value: &str) -> Result<String> {
    let value = required_text(value, "certificate_trust_domain", 253)?.to_ascii_lowercase();
    if !value.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
    }) || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
    {
        bail!("certificate_trust_domain_invalid");
    }
    Ok(value)
}

fn normalize_workload_path(value: &str) -> Result<String> {
    let value = required_text(value, "certificate_workload_path", 2048)?;
    if !value.starts_with('/') || value.contains(['?', '#']) {
        bail!("certificate_workload_path_invalid");
    }
    Ok(value)
}

fn normalize_uri_san(value: &str, trust_domain: &str, workload_path: &str) -> Result<String> {
    let value = required_text(value, "certificate_uri_san", 4096)?;
    let expected = format!("spiffe://{trust_domain}{workload_path}");
    if value != expected {
        bail!("certificate_uri_san_mismatch");
    }
    Ok(value)
}

fn normalize_fingerprint(value: &str) -> Result<String> {
    let value = required_text(value, "certificate_sha256", 64)?.to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("certificate_sha256_invalid");
    }
    Ok(value)
}

/// Create one certificate credential binding under an explicit Global scope.
/// The database trigger verifies Principal type, active state and immutable
/// device/service organization scope before the row is inserted.
pub async fn create_machine_certificate_binding(
    pool: &PgPool,
    params: CreateMachineCertificateBindingParams<'_>,
) -> Result<MachineCertificateBinding> {
    let principal_id = required_text(params.principal_id, "certificate_principal_id", 255)?;
    let organization_id = params
        .organization_id
        .map(|value| required_text(value, "certificate_organization_id", 255))
        .transpose()?;
    let trust_domain = normalize_trust_domain(params.trust_domain)?;
    let workload_path = normalize_workload_path(params.workload_path)?;
    let uri_san = normalize_uri_san(params.uri_san, &trust_domain, &workload_path)?;
    let certificate_sha256 = normalize_fingerprint(params.certificate_sha256)?;
    if params.not_after <= params.not_before {
        bail!("certificate_validity_invalid");
    }

    let mut transaction = global_transaction(pool).await?;
    let binding = sqlx::query_as::<_, MachineCertificateBinding>(
        "INSERT INTO machine_certificate_bindings
            (id, principal_id, organization_id, trust_domain, workload_path,
             uri_san, certificate_sha256, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, principal_id, tenant_id, organization_id, trust_domain,
                   workload_path, uri_san, certificate_sha256, status,
                   not_before, not_after, revoked_at, revoke_reason, disabled_at,
                   created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(principal_id)
    .bind(organization_id)
    .bind(trust_domain)
    .bind(workload_path)
    .bind(uri_san)
    .bind(certificate_sha256)
    .bind(params.not_before)
    .bind(params.not_after)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(binding)
}

/// List bindings in one exact persisted platform or organization scope.
pub async fn list_machine_certificate_bindings(
    pool: &PgPool,
    organization_id: Option<&str>,
) -> Result<Vec<MachineCertificateBinding>> {
    let mut transaction = global_transaction(pool).await?;
    let rows = sqlx::query_as::<_, MachineCertificateBinding>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BINDING}
         WHERE organization_id IS NOT DISTINCT FROM $1
         ORDER BY created_at DESC, id"
    )))
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

/// Resolve one currently usable binding by certificate fingerprint.
/// Expired, revoked, disabled, inactive, and inactive-organization rows fail
/// closed and return no binding.
pub async fn lookup_active_machine_certificate_binding(
    pool: &PgPool,
    certificate_sha256: &str,
) -> Result<Option<MachineCertificateBinding>> {
    let fingerprint = normalize_fingerprint(certificate_sha256)?;
    let mut transaction = global_transaction(pool).await?;
    let binding = sqlx::query_as::<_, MachineCertificateBinding>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BINDING}
         INNER JOIN principals AS principal ON principal.id = machine_certificate_bindings.principal_id
         LEFT JOIN organizations AS organization ON organization.id = machine_certificate_bindings.organization_id
         LEFT JOIN tenants AS tenant ON tenant.id = machine_certificate_bindings.tenant_id
         WHERE machine_certificate_bindings.certificate_sha256 = $1
           AND machine_certificate_bindings.status = 'active'
           AND machine_certificate_bindings.not_before <= NOW()
           AND machine_certificate_bindings.not_after > NOW()
           AND principal.active = TRUE
           AND (machine_certificate_bindings.organization_id IS NULL
                OR (organization.status = 'active' AND tenant.status = 'active'))"
    )))
    .bind(fingerprint)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(binding)
}

/// Resolve a verified transport fingerprint and URI SAN candidate to a stable
/// device/service Principal in one exact organization scope. The caller must
/// obtain the fingerprint from `VerifiedPeerContext`; this function never
/// treats the fingerprint as a Principal identifier.
pub async fn lookup_active_machine_certificate_binding_for_candidate(
    pool: &PgPool,
    leaf_certificate_sha256: &str,
    candidate: &SpiffeUriSanCandidate,
    organization_id: Option<&str>,
) -> Result<Option<MachineCertificateBinding>> {
    let fingerprint = normalize_fingerprint(leaf_certificate_sha256)?;
    let expected_organization_id = organization_id
        .map(|value| required_text(value, "certificate_organization_id", 255))
        .transpose()?;
    let canonical_uri = candidate.canonical_uri();
    let mut transaction = global_transaction(pool).await?;
    let binding = sqlx::query_as::<_, MachineCertificateBinding>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BINDING}
         INNER JOIN principals AS principal ON principal.id = machine_certificate_bindings.principal_id
         LEFT JOIN organizations AS organization ON organization.id = machine_certificate_bindings.organization_id
         LEFT JOIN tenants AS tenant ON tenant.id = machine_certificate_bindings.tenant_id
         WHERE machine_certificate_bindings.certificate_sha256 = $1
           AND machine_certificate_bindings.uri_san = $2
           AND machine_certificate_bindings.trust_domain = $3
           AND machine_certificate_bindings.workload_path = $4
           AND machine_certificate_bindings.organization_id IS NOT DISTINCT FROM $5
           AND machine_certificate_bindings.status = 'active'
           AND machine_certificate_bindings.not_before <= NOW()
           AND machine_certificate_bindings.not_after > NOW()
           AND principal.principal_type IN ('device', 'service')
           AND principal.active = TRUE
           AND (machine_certificate_bindings.organization_id IS NULL
                OR (organization.status = 'active' AND tenant.status = 'active'))"
    )))
    .bind(fingerprint)
    .bind(canonical_uri)
    .bind(candidate.trust_domain())
    .bind(candidate.workload_path())
    .bind(expected_organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(binding)
}

/// Verify that a verified leaf and URI SAN are bound to the requested service
/// client. The binding and service must share the same organization/Tenant
/// boundary and all lifecycle checks must be active at query time.
pub async fn machine_certificate_binding_matches_service(
    pool: &PgPool,
    service_id: &str,
    leaf_certificate_sha256: &str,
    candidate: &SpiffeUriSanCandidate,
) -> Result<bool> {
    let fingerprint = normalize_fingerprint(leaf_certificate_sha256)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query(
        r#"
        SELECT 1
        FROM machine_certificate_bindings AS binding
        INNER JOIN principals AS principal
            ON principal.id = binding.principal_id
           AND principal.principal_type = 'service'
           AND principal.ref_id = $1
           AND principal.active = TRUE
        INNER JOIN service_clients AS service_client
            ON service_client.service_id = principal.ref_id
           AND service_client.active = TRUE
        LEFT JOIN organizations AS organization
            ON organization.id = binding.organization_id
        LEFT JOIN tenants AS tenant
            ON tenant.id = binding.tenant_id
        WHERE binding.certificate_sha256 = $2
          AND binding.uri_san = $3
          AND binding.trust_domain = $4
          AND binding.workload_path = $5
          AND binding.organization_id IS NOT DISTINCT FROM service_client.organization_id
          AND binding.tenant_id IS NOT DISTINCT FROM service_client.tenant_id
          AND binding.status = 'active'
          AND binding.not_before <= NOW()
          AND binding.not_after > NOW()
          AND (binding.organization_id IS NULL
               OR (organization.status = 'active' AND tenant.status = 'active'))
        LIMIT 1
        "#,
    )
    .bind(service_id)
    .bind(fingerprint)
    .bind(candidate.canonical_uri())
    .bind(candidate.trust_domain())
    .bind(candidate.workload_path())
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.is_some())
}

/// Revoke a binding and retain its historical row for audit/recovery review.
pub async fn revoke_machine_certificate_binding(
    pool: &PgPool,
    binding_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    update_binding_status(pool, binding_id, MACHINE_CERTIFICATE_STATUS_REVOKED, reason).await
}

/// Disable a binding without deleting its historical credential record.
pub async fn disable_machine_certificate_binding(
    pool: &PgPool,
    binding_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    update_binding_status(
        pool,
        binding_id,
        MACHINE_CERTIFICATE_STATUS_DISABLED,
        reason,
    )
    .await
}

async fn update_binding_status(
    pool: &PgPool,
    binding_id: &str,
    status: &str,
    reason: Option<&str>,
) -> Result<bool> {
    let binding_id = required_text(binding_id, "certificate_binding_id", 255)?;
    let reason = reason
        .map(|value| required_text(value, "certificate_revoke_reason", 2048))
        .transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let updated = update_machine_certificate_binding_status_in_transaction(
        &mut transaction,
        &binding_id,
        status,
        reason.as_deref(),
    )
    .await?;
    transaction.commit().await?;
    Ok(updated)
}

/// Change only an active binding. The caller owns the transaction and its scope.
/// The database trigger records the revocation event in the same transaction.
pub(crate) async fn update_machine_certificate_binding_status_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    binding_id: &str,
    status: &str,
    reason: Option<&str>,
) -> Result<bool> {
    let updated = sqlx::query(
        "UPDATE machine_certificate_bindings
         SET status = $2,
             revoked_at = CASE WHEN $2 = 'revoked' THEN COALESCE(revoked_at, NOW()) ELSE revoked_at END,
             disabled_at = CASE WHEN $2 = 'disabled' THEN COALESCE(disabled_at, NOW()) ELSE disabled_at END,
             revoke_reason = COALESCE($3, revoke_reason),
             updated_at = NOW()
         WHERE id = $1 AND status = 'active'",
    )
    .bind(binding_id)
    .bind(status)
    .bind(reason)
    .execute(&mut **transaction)
    .await?
    .rows_affected();
    Ok(updated == 1)
}

/// Check whether this exact verified binding is terminal or expired.
/// An application-specific denial must never revoke the entire certificate.
pub async fn machine_certificate_binding_is_inactive_for_candidate(
    pool: &PgPool,
    fingerprint: &str,
    candidate: &SpiffeUriSanCandidate,
    organization_id: Option<&str>,
) -> Result<bool> {
    let fingerprint = required_text(fingerprint, "certificate_sha256", 64)?.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("certificate_sha256_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let inactive = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM machine_certificate_bindings
            WHERE certificate_sha256 = $1 AND uri_san = $2
              AND trust_domain = $3 AND workload_path = $4
              AND organization_id IS NOT DISTINCT FROM $5
              AND (status <> 'active' OR not_after <= NOW())
         )",
    )
    .bind(fingerprint)
    .bind(candidate.canonical_uri())
    .bind(candidate.trust_domain())
    .bind(candidate.workload_path())
    .bind(organization_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(inactive)
}

/// Return the effective status for a row without exposing a raw certificate.
pub async fn get_machine_certificate_binding(
    pool: &PgPool,
    binding_id: &str,
) -> Result<Option<MachineCertificateBinding>> {
    let binding_id = required_text(binding_id, "certificate_binding_id", 255)?;
    let mut transaction = global_transaction(pool).await?;
    let binding = sqlx::query_as::<_, MachineCertificateBinding>(sqlx::AssertSqlSafe(format!(
        "{SELECT_BINDING} WHERE id = $1"
    )))
    .bind(binding_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(binding)
}
