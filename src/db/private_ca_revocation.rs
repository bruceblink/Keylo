use anyhow::Result;
use chrono::NaiveDateTime;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use super::private_ca::{global_transaction, required};
use crate::models::{
    CertificateRenewalCandidate, CertificateRevocation, CertificateRevocationListEntry,
    CertificateRevocationListSnapshot, RevokeCertificateParams, TrustDomain,
    CERTIFICATE_STATUS_REVOKED, TRUST_DOMAIN_STATUS_ACTIVE,
};

const TRUST_DOMAIN_COLUMNS: &str =
    "id, tenant_id, organization_id, name, status, created_at, updated_at";
const RENEWAL_CANDIDATE_COLUMNS: &str = "certificate.id, certificate.tenant_id, certificate.organization_id, certificate.order_id, certificate.trust_domain_id, certificate.profile_id, certificate.serial_number, certificate.certificate_sha256, certificate.subject, certificate.not_before, certificate.not_after";
const REVOCATION_COLUMNS: &str =
    "id, tenant_id, organization_id, certificate_id, reason, revoked_at, created_at";

const CRL_ENTRY_COLUMNS: &str = "revocation.id,
     revocation.tenant_id,
     revocation.organization_id,
     domain.id AS trust_domain_id,
     domain.name AS trust_domain,
     certificate.id AS certificate_id,
     certificate.serial_number,
     certificate.certificate_sha256,
     revocation.revoked_at,
     revocation.reason";

/// Read a metadata-only CRL source for one active trust domain.
///
/// The function uses an explicit Global transaction because a CRL producer
/// must inspect rows across tenant scopes. It validates the requested domain
/// before reading entries. It joins PKI revocations to issued certificates
/// and ACME revocations to immutable ACME certificate/order metadata, with
/// matching tenant/organization scope. Entries are ordered by
/// `(revoked_at, source id)`. No certificate bytes, PEM, CSR or private key
/// material is selected.
pub async fn list_certificate_revocation_list_snapshot(
    pool: &PgPool,
    trust_domain_id: &str,
) -> Result<CertificateRevocationListSnapshot> {
    let mut transaction = global_transaction(pool).await?;
    let snapshot =
        list_certificate_revocation_list_snapshot_in_transaction(&mut transaction, trust_domain_id)
            .await?;
    transaction.commit().await?;
    Ok(snapshot)
}

pub(crate) async fn list_certificate_revocation_list_snapshot_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
) -> Result<CertificateRevocationListSnapshot> {
    let snapshot =
        list_unvalidated_crl_entries_in_transaction(transaction, trust_domain_id).await?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// Read the entries before issuer selection. A serial may occur under two
/// different issuers, so the caller must validate after selecting one issuer.
pub(crate) async fn list_unvalidated_crl_entries_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
) -> Result<CertificateRevocationListSnapshot> {
    let trust_domain_id = required(trust_domain_id, "trust_domain_id", 255)?;
    let domain = sqlx::query_as::<_, TrustDomain>(sqlx::AssertSqlSafe(format!(
        "SELECT {TRUST_DOMAIN_COLUMNS}
         FROM trust_domains
         WHERE id = $1 AND status = $2"
    )))
    .bind(&trust_domain_id)
    .bind(TRUST_DOMAIN_STATUS_ACTIVE)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_trust_domain_not_active"))?;

    let entries =
        sqlx::query_as::<_, CertificateRevocationListEntry>(sqlx::AssertSqlSafe(format!(
            "SELECT * FROM (
             SELECT {CRL_ENTRY_COLUMNS}
             FROM certificate_revocations AS revocation
             INNER JOIN issued_certificates AS certificate
                 ON certificate.id = revocation.certificate_id
             INNER JOIN trust_domains AS domain
                 ON domain.id = certificate.trust_domain_id
             WHERE domain.id = $1
               AND domain.status = $2
               AND certificate.status = $3
               AND certificate.trust_domain_id = domain.id
               AND certificate.tenant_id IS NOT DISTINCT FROM domain.tenant_id
               AND certificate.organization_id IS NOT DISTINCT FROM domain.organization_id
               AND revocation.tenant_id IS NOT DISTINCT FROM certificate.tenant_id
               AND revocation.organization_id IS NOT DISTINCT FROM certificate.organization_id
             UNION ALL
             SELECT
                 'private-acme-revocation:' || revocation.id AS id,
                 revocation.tenant_id,
                 revocation.organization_id,
                 domain.id AS trust_domain_id,
                 domain.name AS trust_domain,
                 'private-acme-certificate:' || revocation.admission_id AS certificate_id,
                 revocation.serial_number,
                 revocation.certificate_sha256,
                 revocation.revoked_at,
                 revocation.reason
             FROM private_acme_certificate_revocations AS revocation
             INNER JOIN private_acme_certificates AS certificate
                 ON certificate.admission_id = revocation.admission_id
                AND certificate.order_id = revocation.order_id
             INNER JOIN private_acme_orders AS order_row
                 ON order_row.id = certificate.order_id
             INNER JOIN trust_domains AS domain
                 ON domain.id = certificate.trust_domain_id
             WHERE domain.id = $1
               AND domain.status = $2
               AND order_row.status = 'valid'
               AND certificate.tenant_id IS NOT DISTINCT FROM domain.tenant_id
               AND certificate.organization_id IS NOT DISTINCT FROM domain.organization_id
               AND revocation.tenant_id IS NOT DISTINCT FROM certificate.tenant_id
               AND revocation.organization_id IS NOT DISTINCT FROM certificate.organization_id
               AND revocation.trust_domain_id = certificate.trust_domain_id
               AND revocation.account_id = certificate.account_id
               AND revocation.issuer_provider_id = certificate.issuer_provider_id
               AND revocation.issuer_root_sha256 = certificate.issuer_root_sha256
               AND revocation.certificate_sha256 = certificate.certificate_sha256
               AND revocation.serial_number = certificate.serial_number
         ) AS snapshot_entries
         ORDER BY revoked_at ASC, id ASC"
        )))
        .bind(&domain.id)
        .bind(TRUST_DOMAIN_STATUS_ACTIVE)
        .bind(CERTIFICATE_STATUS_REVOKED)
        .fetch_all(&mut **transaction)
        .await?;
    let snapshot = CertificateRevocationListSnapshot::new(
        domain.id,
        domain.name,
        domain.tenant_id,
        domain.organization_id,
        entries,
    );
    Ok(snapshot)
}

pub async fn revoke_certificate(
    pool: &PgPool,
    params: RevokeCertificateParams<'_>,
) -> Result<Option<CertificateRevocation>> {
    let certificate_id = required(params.certificate_id, "certificate_id", 255)?;
    let reason = required(params.reason, "revocation_reason", 2048)?;
    let mut transaction = global_transaction(pool).await?;
    let result =
        revoke_certificate_in_transaction(&mut transaction, &certificate_id, &reason).await?;
    transaction.commit().await?;
    Ok(result)
}

/// Insert the revocation and update certificate status in the caller's transaction.
/// Repeated legacy requests return the existing immutable revocation.
pub(crate) async fn revoke_certificate_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    certificate_id: &str,
    reason: &str,
) -> Result<Option<CertificateRevocation>> {
    let certificate = sqlx::query(
        "SELECT tenant_id, organization_id, status FROM issued_certificates
         WHERE id = $1 FOR UPDATE",
    )
    .bind(certificate_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(certificate) = certificate else {
        return Ok(None);
    };
    if let Some(existing) =
        sqlx::query_as::<_, CertificateRevocation>(sqlx::AssertSqlSafe(format!(
            "SELECT {REVOCATION_COLUMNS} FROM certificate_revocations WHERE certificate_id = $1"
        )))
        .bind(certificate_id)
        .fetch_optional(&mut **transaction)
        .await?
    {
        return Ok(Some(existing));
    }
    if certificate.get::<String, _>("status") == CERTIFICATE_STATUS_REVOKED {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, CertificateRevocation>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO certificate_revocations
            (id, tenant_id, organization_id, certificate_id, reason)
         VALUES ($1, $2, $3, $4, $5) RETURNING {REVOCATION_COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(certificate.get::<Option<String>, _>("tenant_id"))
    .bind(certificate.get::<Option<String>, _>("organization_id"))
    .bind(certificate_id)
    .bind(reason)
    .fetch_one(&mut **transaction)
    .await?;
    sqlx::query("UPDATE issued_certificates SET status = $2 WHERE id = $1")
        .bind(certificate_id)
        .bind(CERTIFICATE_STATUS_REVOKED)
        .execute(&mut **transaction)
        .await?;
    Ok(Some(row))
}

/// Metadata used to revalidate one parsed certificate renewal task.
///
/// The scheduler owns the parsed task type. This database-only view keeps the
/// query boundary independent from that module while preserving every field
/// that must match the live certificate graph.
#[derive(Clone, Copy)]
pub(crate) struct CertificateRenewalRevalidationParams<'a> {
    pub certificate_id: &'a str,
    pub order_id: &'a str,
    pub profile_id: &'a str,
    pub trust_domain_id: &'a str,
    pub tenant_id: Option<&'a str>,
    pub organization_id: Option<&'a str>,
    pub subject: &'a str,
    pub serial_number: &'a str,
    pub certificate_sha256: &'a str,
    pub not_after: NaiveDateTime,
}
/// Revalidate renewal metadata against the live private CA graph.
///
/// The caller supplies only parsed metadata. This query deliberately selects
/// metadata columns and never reads certificate bytes, CSRs, private keys or
/// signer/provider credentials. `None` means the task is stale because its
/// certificate, parent graph, validity window or revocation state no longer
/// matches the task payload.
pub(crate) async fn revalidate_certificate_renewal_candidate(
    pool: &PgPool,
    params: CertificateRenewalRevalidationParams<'_>,
    as_of: NaiveDateTime,
) -> Result<Option<CertificateRenewalCandidate>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, CertificateRenewalCandidate>(sqlx::AssertSqlSafe(format!(
        "SELECT {RENEWAL_CANDIDATE_COLUMNS}
         FROM issued_certificates AS certificate
         INNER JOIN certificate_orders AS order_row
             ON order_row.id = certificate.order_id
         INNER JOIN certificate_enrollments AS enrollment
             ON enrollment.id = order_row.enrollment_id
         INNER JOIN certificate_profiles AS profile
             ON profile.id = order_row.profile_id
         INNER JOIN trust_domains AS domain
             ON domain.id = order_row.trust_domain_id
         WHERE certificate.id = $1
           AND certificate.status = 'issued'
           AND certificate.not_before <= $2
           AND certificate.not_after > $2
           AND certificate.order_id = $3
           AND certificate.profile_id = $4
           AND certificate.trust_domain_id = $5
           AND certificate.tenant_id IS NOT DISTINCT FROM $6
           AND certificate.organization_id IS NOT DISTINCT FROM $7
           AND certificate.subject = $8
           AND certificate.serial_number = $9
           AND certificate.certificate_sha256 = $10
           AND certificate.not_after = $11
           AND order_row.status = 'issued'
           AND order_row.id = $3
           AND order_row.tenant_id IS NOT DISTINCT FROM $6
           AND order_row.organization_id IS NOT DISTINCT FROM $7
           AND order_row.profile_id = profile.id
           AND order_row.trust_domain_id = domain.id
           AND enrollment.tenant_id IS NOT DISTINCT FROM $6
           AND enrollment.organization_id IS NOT DISTINCT FROM $7
           AND enrollment.profile_id = profile.id
           AND enrollment.trust_domain_id = domain.id
           AND enrollment.subject = $8
           AND profile.id = $4
           AND profile.tenant_id IS NOT DISTINCT FROM $6
           AND profile.organization_id IS NOT DISTINCT FROM $7
           AND profile.trust_domain_id = domain.id
           AND domain.id = $5
           AND domain.tenant_id IS NOT DISTINCT FROM $6
           AND domain.organization_id IS NOT DISTINCT FROM $7
           AND NOT EXISTS (
               SELECT 1
               FROM certificate_revocations AS revocation
               WHERE revocation.certificate_id = certificate.id
           )"
    )))
    .bind(params.certificate_id)
    .bind(as_of)
    .bind(params.order_id)
    .bind(params.profile_id)
    .bind(params.trust_domain_id)
    .bind(params.tenant_id)
    .bind(params.organization_id)
    .bind(params.subject)
    .bind(params.serial_number)
    .bind(params.certificate_sha256)
    .bind(params.not_after)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}
