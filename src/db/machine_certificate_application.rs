use std::collections::HashSet;

use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    CreateMachineCertificateApplicationConstraintParams, MachineCertificateApplicationConstraint,
    ResolvedMachineCertificateApplicationIdentity, MACHINE_CERTIFICATE_APPLICATION_STATUS_DISABLED,
    MACHINE_CERTIFICATE_APPLICATION_STATUS_REVOKED,
};
use crate::mtls_identity::SpiffeUriSanCandidate;

const SELECT_CONSTRAINT: &str = "SELECT id, machine_certificate_binding_id,
    application_id, tenant_id, organization_id, allowed_scopes, allowed_audiences,
    status, revoked_at, revoke_reason, disabled_at, created_at, updated_at
    FROM machine_certificate_application_constraints";

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn required_text(value: &str, name: &str, max_len: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        bail!("{name}_invalid");
    }
    Ok(value.to_owned())
}

fn normalize_capabilities(
    values: &[String],
    name: &str,
    allow_wildcard: bool,
) -> Result<Vec<String>> {
    if values.is_empty() {
        bail!("{name}_empty");
    }
    let mut normalized = Vec::with_capacity(values.len());
    let mut seen = HashSet::with_capacity(values.len());
    for value in values {
        let value = required_text(value, name, 255)?;
        if value == "*" && !allow_wildcard {
            bail!("{name}_wildcard_invalid");
        }
        if seen.insert(value.clone()) {
            normalized.push(value);
        }
    }
    if normalized.is_empty() {
        bail!("{name}_empty");
    }
    Ok(normalized)
}

fn normalize_id(value: &str, name: &str) -> Result<String> {
    required_text(value, name, 255)
}

/// Create one active application constraint. The database trigger verifies
/// that binding, application and organization/Tenant scopes are identical.
pub async fn create_machine_certificate_application_constraint(
    pool: &PgPool,
    params: CreateMachineCertificateApplicationConstraintParams<'_>,
) -> Result<MachineCertificateApplicationConstraint> {
    let binding_id = normalize_id(
        params.machine_certificate_binding_id,
        "certificate_binding_id",
    )?;
    let application_id = normalize_id(params.application_id, "application_id")?;
    let organization_id = normalize_id(params.organization_id, "certificate_organization_id")?;
    let allowed_scopes = normalize_capabilities(params.allowed_scopes, "allowed_scopes", false)?;
    let allowed_audiences =
        normalize_capabilities(params.allowed_audiences, "allowed_audiences", true)?;

    let mut transaction = global_transaction(pool).await?;
    let tenant_id = sqlx::query_scalar::<_, String>(
        "SELECT tenant_id FROM applications
         WHERE id = $1 AND organization_id = $2 AND status = 'active'",
    )
    .bind(&application_id)
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("application_not_active_or_scope_mismatch"))?;
    let row = sqlx::query_as::<_, MachineCertificateApplicationConstraint>(
        "INSERT INTO machine_certificate_application_constraints
            (id, machine_certificate_binding_id, application_id, tenant_id,
             organization_id, allowed_scopes, allowed_audiences)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, machine_certificate_binding_id, application_id, tenant_id,
                   organization_id, allowed_scopes, allowed_audiences, status,
                   revoked_at, revoke_reason, disabled_at, created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(binding_id)
    .bind(application_id)
    .bind(tenant_id)
    .bind(organization_id)
    .bind(&allowed_scopes)
    .bind(&allowed_audiences)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// List constraints in one exact organization scope.
pub async fn list_machine_certificate_application_constraints(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Vec<MachineCertificateApplicationConstraint>> {
    let organization_id = normalize_id(organization_id, "certificate_organization_id")?;
    let mut transaction = global_transaction(pool).await?;
    let rows =
        sqlx::query_as::<_, MachineCertificateApplicationConstraint>(sqlx::AssertSqlSafe(format!(
            "{SELECT_CONSTRAINT}
             WHERE organization_id = $1
             ORDER BY created_at DESC, id"
        )))
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(rows)
}

/// Return one constraint by ID without exposing a certificate secret.
pub async fn get_machine_certificate_application_constraint(
    pool: &PgPool,
    constraint_id: &str,
) -> Result<Option<MachineCertificateApplicationConstraint>> {
    let constraint_id = normalize_id(constraint_id, "certificate_constraint_id")?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, MachineCertificateApplicationConstraint>(sqlx::AssertSqlSafe(
        format!("{SELECT_CONSTRAINT} WHERE id = $1"),
    ))
    .bind(constraint_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// Revoke or disable one active constraint while retaining its history.
pub async fn revoke_machine_certificate_application_constraint(
    pool: &PgPool,
    constraint_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    update_constraint_status(
        pool,
        constraint_id,
        MACHINE_CERTIFICATE_APPLICATION_STATUS_REVOKED,
        reason,
    )
    .await
}

pub async fn disable_machine_certificate_application_constraint(
    pool: &PgPool,
    constraint_id: &str,
    reason: Option<&str>,
) -> Result<bool> {
    update_constraint_status(
        pool,
        constraint_id,
        MACHINE_CERTIFICATE_APPLICATION_STATUS_DISABLED,
        reason,
    )
    .await
}

async fn update_constraint_status(
    pool: &PgPool,
    constraint_id: &str,
    status: &str,
    reason: Option<&str>,
) -> Result<bool> {
    let constraint_id = normalize_id(constraint_id, "certificate_constraint_id")?;
    let reason = reason
        .map(|value| required_text(value, "certificate_constraint_revoke_reason", 2048))
        .transpose()?;
    let mut transaction = global_transaction(pool).await?;
    let updated = sqlx::query(
        "UPDATE machine_certificate_application_constraints
         SET status = $2,
             revoked_at = CASE WHEN $2 = 'revoked' THEN COALESCE(revoked_at, NOW()) ELSE revoked_at END,
             disabled_at = CASE WHEN $2 = 'disabled' THEN COALESCE(disabled_at, NOW()) ELSE disabled_at END,
             revoke_reason = COALESCE($3, revoke_reason),
             updated_at = NOW()
         WHERE id = $1 AND status = 'active'",
    )
    .bind(constraint_id)
    .bind(status)
    .bind(reason)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    transaction.commit().await?;
    Ok(updated == 1)
}

/// Resolve one verified mTLS fingerprint and URI SAN candidate to stable
/// Principal/application metadata. Every transport, scope, lifecycle, and
/// capability predicate is checked in this one transaction; any mismatch
/// returns `None` and never infers identity from request metadata.
pub async fn resolve_machine_certificate_application_identity(
    pool: &PgPool,
    leaf_certificate_sha256: &str,
    candidate: &SpiffeUriSanCandidate,
    expected_organization_id: Option<&str>,
    application_id: &str,
    required_scope: &str,
    required_audience: &str,
) -> Result<Option<ResolvedMachineCertificateApplicationIdentity>> {
    let fingerprint =
        normalize_id(leaf_certificate_sha256, "certificate_sha256")?.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("certificate_sha256_invalid");
    }
    let expected_organization_id = expected_organization_id
        .map(|value| normalize_id(value, "certificate_organization_id"))
        .transpose()?;
    let application_id = normalize_id(application_id, "application_id")?;
    let required_scope = required_text(required_scope, "required_scope", 255)?;
    let required_audience = required_text(required_audience, "required_audience", 255)?;
    if required_scope == "*" || required_audience == "*" {
        bail!("required_capability_wildcard_invalid");
    }
    let canonical_uri = candidate.canonical_uri();

    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, ResolvedMachineCertificateApplicationIdentity>(
        r#"
        SELECT principal.id AS principal_id,
               principal.principal_type,
               principal.subject AS principal_subject,
               principal.display_name AS principal_display_name,
               binding.id AS machine_certificate_binding_id,
               application.id AS application_id,
               application.slug AS application_slug,
               application.name AS application_name,
               constraint_row.tenant_id,
               constraint_row.organization_id,
               constraint_row.id AS constraint_id,
               constraint_row.allowed_scopes,
               constraint_row.allowed_audiences
        FROM machine_certificate_bindings AS binding
        INNER JOIN machine_certificate_application_constraints AS constraint_row
            ON constraint_row.machine_certificate_binding_id = binding.id
        INNER JOIN applications AS application
            ON application.id = constraint_row.application_id
        INNER JOIN principals AS principal
            ON principal.id = binding.principal_id
        LEFT JOIN organizations AS organization
            ON organization.id = binding.organization_id
        LEFT JOIN tenants AS tenant
            ON tenant.id = binding.tenant_id
        WHERE binding.certificate_sha256 = $1
          AND binding.uri_san = $2
          AND binding.trust_domain = $3
          AND binding.workload_path = $4
          AND binding.organization_id IS NOT DISTINCT FROM $5
          AND binding.status = 'active'
          AND binding.not_before <= NOW()
          AND binding.not_after > NOW()
          AND constraint_row.status = 'active'
          AND application.id = $6
          AND application.status = 'active'
          AND application.organization_id = constraint_row.organization_id
          AND application.tenant_id = constraint_row.tenant_id
          AND principal.principal_type IN ('device', 'service')
          AND principal.active = TRUE
          AND (binding.organization_id IS NULL
               OR (organization.status = 'active' AND tenant.status = 'active'))
          AND (
              (principal.principal_type = 'device' AND EXISTS (
                  SELECT 1 FROM device_principal_scopes AS device_scope
                  WHERE device_scope.principal_id = principal.id
                    AND device_scope.organization_id IS NOT DISTINCT FROM binding.organization_id
                    AND device_scope.tenant_id IS NOT DISTINCT FROM binding.tenant_id
              ))
              OR (principal.principal_type = 'service' AND EXISTS (
                  SELECT 1 FROM service_clients AS service_client
                  WHERE service_client.service_id = principal.ref_id
                    AND service_client.active = TRUE
                    AND service_client.organization_id IS NOT DISTINCT FROM binding.organization_id
                    AND service_client.tenant_id IS NOT DISTINCT FROM binding.tenant_id
              ))
          )
          AND $7 = ANY(constraint_row.allowed_scopes)
          AND ($8 = ANY(constraint_row.allowed_audiences)
               OR '*' = ANY(constraint_row.allowed_audiences))
        "#,
    )
    .bind(fingerprint)
    .bind(canonical_uri)
    .bind(candidate.trust_domain())
    .bind(candidate.workload_path())
    .bind(expected_organization_id)
    .bind(application_id)
    .bind(required_scope)
    .bind(required_audience)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

/// Check whether an otherwise matching certificate/application relation was
/// rejected by a lifecycle state. Capability mismatches return `false` so a
/// caller does not revoke a certificate merely because it requested another
/// scope or audience.
pub async fn machine_certificate_application_identity_is_revoked(
    pool: &PgPool,
    leaf_certificate_sha256: &str,
    candidate: &SpiffeUriSanCandidate,
    expected_organization_id: Option<&str>,
    application_id: &str,
) -> Result<bool> {
    let fingerprint =
        normalize_id(leaf_certificate_sha256, "certificate_sha256")?.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("certificate_sha256_invalid");
    }
    let expected_organization_id = expected_organization_id
        .map(|value| normalize_id(value, "certificate_organization_id"))
        .transpose()?;
    let application_id = normalize_id(application_id, "application_id")?;
    let mut transaction = global_transaction(pool).await?;
    let revoked = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM machine_certificate_bindings AS binding
            INNER JOIN machine_certificate_application_constraints AS constraint_row
                ON constraint_row.machine_certificate_binding_id = binding.id
            INNER JOIN applications AS application
                ON application.id = constraint_row.application_id
            WHERE binding.certificate_sha256 = $1
              AND binding.uri_san = $2
              AND binding.trust_domain = $3
              AND binding.workload_path = $4
              AND binding.organization_id IS NOT DISTINCT FROM $5
              AND application.id = $6
              AND (
                  binding.status <> 'active'
                  OR binding.not_before > NOW()
                  OR binding.not_after <= NOW()
                  OR constraint_row.status <> 'active'
                  OR application.status <> 'active'
              )
        )
        "#,
    )
    .bind(fingerprint)
    .bind(candidate.canonical_uri())
    .bind(candidate.trust_domain())
    .bind(candidate.workload_path())
    .bind(expected_organization_id)
    .bind(application_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(revoked)
}
