//! Durable revocation state for verified ACME certificate artifacts.

use anyhow::{ensure, Result};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::models::{
    PrivateAcmeCertificateRevocation, RecordPrivateAcmeCertificateRevocationParams,
};

#[cfg(unix)]
use crate::{
    private_ca_crl_signer::bind_verified_crl_signer_result,
    private_ca_crl_signer_client::PrivateCaCrlSignerClient,
    private_ca_crl_signer_execution::execute_private_ca_crl_signing,
};

use crate::db::private_ca::{global_transaction, required};

const REVOCATION_COLUMNS: &str = "id, tenant_id, organization_id, trust_domain_id, account_id,
    order_id, admission_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
    serial_number, reason, revoked_at, created_at";

const ALLOWED_REASONS: &[&str] = &[
    "unspecified",
    "keyCompromise",
    "cACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
    "privilegeWithdrawn",
    "aACompromise",
];

#[derive(Debug, FromRow)]
struct RevocationSource {
    admission_id: String,
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    issuer_provider_id: String,
    issuer_root_sha256: String,
    certificate_sha256: String,
    serial_number: String,
}

#[cfg(unix)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum PrivateAcmeCertificateRevocationOutcome {
    Created { replay_nonce: String },
    AlreadyRevoked,
    CertificateNotFound,
}

#[cfg(unix)]
#[derive(Clone)]
pub(crate) enum PrivateAcmeCertificateRevocationActor {
    Account(String),
    CertificateKey(String),
}

#[cfg(unix)]
impl PrivateAcmeCertificateRevocationActor {
    fn audit_value(self) -> String {
        match self {
            Self::Account(account_id) => format!("private_acme.account:{account_id}"),
            Self::CertificateKey(certificate_sha256) => {
                format!("private_acme.certificate_key:{certificate_sha256}")
            }
        }
    }
}

#[cfg(unix)]
struct RevocationTransactionParameters<'a> {
    trust_domain_id: &'a str,
    account_id: &'a str,
    certificate_sha256: &'a str,
    serial_number: &'a str,
    reason: &'a str,
    actor: PrivateAcmeCertificateRevocationActor,
}

/// Commit one revocation only after a current snapshot and signer result bind.
/// The signed CRL DER stays in memory and is not stored or published here.
#[cfg(unix)]
pub(crate) async fn revoke_private_acme_certificate_with_crl_signer(
    pool: &PgPool,
    params: RecordPrivateAcmeCertificateRevocationParams<'_>,
    actor: PrivateAcmeCertificateRevocationActor,
    signer: &PrivateCaCrlSignerClient,
) -> Result<PrivateAcmeCertificateRevocationOutcome> {
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required(params.account_id, "account_id", 255)?;
    let certificate_sha256 = required(params.certificate_sha256, "certificate_sha256", 64)?;
    let serial_number = required(params.serial_number, "serial_number", 255)?;
    let reason = required(params.reason, "revocation_reason", 64)?;
    validate_digest(&certificate_sha256)?;
    validate_reason(&reason)?;

    let mut transaction = global_transaction(pool).await?;
    let outcome = record_and_sign_in_transaction(
        &mut transaction,
        RevocationTransactionParameters {
            trust_domain_id: &trust_domain_id,
            account_id: &account_id,
            certificate_sha256: &certificate_sha256,
            serial_number: &serial_number,
            reason: &reason,
            actor,
        },
        signer,
    )
    .await;
    match outcome {
        Ok(outcome) => {
            transaction.commit().await?;
            Ok(outcome)
        }
        Err(error) => {
            transaction.rollback().await?;
            Err(error)
        }
    }
}

#[cfg(unix)]
async fn record_and_sign_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    parameters: RevocationTransactionParameters<'_>,
    signer: &PrivateCaCrlSignerClient,
) -> Result<PrivateAcmeCertificateRevocationOutcome> {
    let RevocationTransactionParameters {
        trust_domain_id,
        account_id,
        certificate_sha256,
        serial_number,
        reason,
        actor,
    } = parameters;
    let order_ids = find_order_ids(
        transaction,
        trust_domain_id,
        account_id,
        certificate_sha256,
        serial_number,
    )
    .await?;
    let Some(order_id) = unique_order_id(order_ids)? else {
        return Ok(PrivateAcmeCertificateRevocationOutcome::CertificateNotFound);
    };
    let source = lock_bound_source(
        transaction,
        trust_domain_id,
        account_id,
        &order_id,
        certificate_sha256,
        serial_number,
    )
    .await?;
    if let PrivateAcmeCertificateRevocationActor::Account(requester_account_id) = &actor {
        if !account_is_active_for_certificate(transaction, requester_account_id, &source).await? {
            return Ok(PrivateAcmeCertificateRevocationOutcome::CertificateNotFound);
        }
        if requester_account_id != &source.account_id
            && !account_has_all_certificate_authorizations(
                transaction,
                requester_account_id,
                &source,
            )
            .await?
        {
            return Ok(PrivateAcmeCertificateRevocationOutcome::CertificateNotFound);
        }
    }
    if find_existing(transaction, &source.order_id)
        .await?
        .is_some()
    {
        return Ok(PrivateAcmeCertificateRevocationOutcome::AlreadyRevoked);
    }

    let revocation = insert_revocation(transaction, &source, reason).await?;
    let snapshot =
        crate::db::private_ca_revocation::list_certificate_revocation_list_snapshot_in_transaction(
            transaction,
            trust_domain_id,
        )
        .await?;
    ensure!(
        snapshot.entries.iter().any(|entry| {
            entry.certificate_id == format!("private-acme-certificate:{}", revocation.admission_id)
                && entry.serial_number == revocation.serial_number
                && entry.certificate_sha256 == revocation.certificate_sha256
        }),
        "private_acme_certificate_revocation_missing_from_snapshot"
    );
    let signer_input = execute_private_ca_crl_signing(&snapshot, signer)
        .await
        .map_err(anyhow::Error::new)?;
    bind_verified_crl_signer_result(
        signer_input.der(),
        signer_input.issuer_der(),
        &snapshot,
        signer_input.signer_result(),
    )
    .map_err(anyhow::Error::new)?;
    insert_revocation_audit(transaction, &revocation, actor).await?;
    let replay_nonce = crate::db::private_acme::issue_private_acme_nonce_in_transaction(
        transaction,
        trust_domain_id,
        300,
    )
    .await?;
    Ok(PrivateAcmeCertificateRevocationOutcome::Created { replay_nonce })
}

#[cfg(unix)]
async fn account_is_active_for_certificate(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    requester_account_id: &str,
    certificate: &RevocationSource,
) -> Result<bool> {
    let active_account: Option<String> = sqlx::query_scalar(
        "SELECT id FROM private_acme_accounts
         WHERE id = $1 AND trust_domain_id = $2 AND status = 'valid'
           AND tenant_id IS NOT DISTINCT FROM $3
           AND organization_id IS NOT DISTINCT FROM $4
         FOR SHARE",
    )
    .bind(requester_account_id)
    .bind(&certificate.trust_domain_id)
    .bind(&certificate.tenant_id)
    .bind(&certificate.organization_id)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(active_account.is_some())
}

#[cfg(unix)]
/// Check the requesting account's persisted, unexpired authorization for every target name.
async fn account_has_all_certificate_authorizations(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    requester_account_id: &str,
    certificate: &RevocationSource,
) -> Result<bool> {
    let now: chrono::NaiveDateTime =
        sqlx::query_scalar("SELECT clock_timestamp() AT TIME ZONE 'UTC'")
            .fetch_one(&mut **transaction)
            .await?;
    let target_names: Vec<String> = sqlx::query_scalar(
        "SELECT dns_name FROM private_acme_order_names
         WHERE order_id = $1 AND trust_domain_id = $2
           AND tenant_id IS NOT DISTINCT FROM $3
           AND organization_id IS NOT DISTINCT FROM $4
         ORDER BY dns_name",
    )
    .bind(&certificate.order_id)
    .bind(&certificate.trust_domain_id)
    .bind(&certificate.tenant_id)
    .bind(&certificate.organization_id)
    .fetch_all(&mut **transaction)
    .await?;
    if target_names.is_empty() {
        return Ok(false);
    }

    let authorized_names: Vec<String> = sqlx::query_scalar(
        "SELECT order_name.dns_name
         FROM private_acme_order_names AS order_name
         INNER JOIN private_acme_orders AS order_record
           ON order_record.id = order_name.order_id
          AND order_record.account_id = order_name.account_id
          AND order_record.trust_domain_id = order_name.trust_domain_id
         WHERE order_name.account_id = $1
           AND order_name.trust_domain_id = $2
           AND order_name.tenant_id IS NOT DISTINCT FROM $3
           AND order_name.organization_id IS NOT DISTINCT FROM $4
           AND order_name.authorization_status = 'valid'
           AND order_name.expires_at > $5
           AND order_record.expires_at > $5
           AND order_record.protocol_request_digest IS NOT NULL
         ORDER BY order_name.dns_name",
    )
    .bind(requester_account_id)
    .bind(&certificate.trust_domain_id)
    .bind(&certificate.tenant_id)
    .bind(&certificate.organization_id)
    .bind(now)
    .fetch_all(&mut **transaction)
    .await?;
    let authorized_names = authorized_names
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    Ok(target_names
        .iter()
        .all(|dns_name| authorized_names.contains(dns_name)))
}

#[cfg(unix)]
async fn insert_revocation_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    revocation: &PrivateAcmeCertificateRevocation,
    actor: PrivateAcmeCertificateRevocationActor,
) -> Result<()> {
    let detail = format!(
        "order_id={};admission_id={};issuer_provider_id={};certificate_sha256={};serial_number={};reason={}",
        revocation.order_id,
        revocation.admission_id,
        revocation.issuer_provider_id,
        revocation.certificate_sha256,
        revocation.serial_number,
        revocation.reason
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'private_acme.certificate.revoked', $2, $3)",
    )
    .bind(Uuid::new_v4().simple().to_string())
    .bind(actor.audit_value())
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Find the single stored owner of an exact ACME certificate identity.
#[cfg(unix)]
pub(crate) async fn find_private_acme_certificate_owner(
    pool: &PgPool,
    trust_domain_id: &str,
    certificate_sha256: &str,
    serial_number: &str,
) -> Result<Option<String>> {
    let mut transaction = global_transaction(pool).await?;
    let account_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT account_id FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND certificate_sha256 = $2 AND serial_number = $3
         ORDER BY account_id LIMIT 2",
    )
    .bind(trust_domain_id)
    .bind(certificate_sha256)
    .bind(serial_number)
    .fetch_all(&mut *transaction)
    .await?;
    ensure!(
        account_ids.len() <= 1,
        "private_acme_certificate_revocation_certificate_ambiguous"
    );
    transaction.commit().await?;
    Ok(account_ids.into_iter().next())
}

/// Record one revocation only for the exact immutable ACME certificate row.
/// The caller supplies the leaf digest and serial from the received DER. The
/// transaction locks order, certificate and revocation in that fixed order.
pub async fn record_private_acme_certificate_revocation(
    pool: &PgPool,
    params: RecordPrivateAcmeCertificateRevocationParams<'_>,
) -> Result<Option<PrivateAcmeCertificateRevocation>> {
    let trust_domain_id = required(params.trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required(params.account_id, "account_id", 255)?;
    let certificate_sha256 = required(params.certificate_sha256, "certificate_sha256", 64)?;
    let serial_number = required(params.serial_number, "serial_number", 255)?;
    let reason = required(params.reason, "revocation_reason", 64)?;
    validate_digest(&certificate_sha256)?;
    validate_reason(&reason)?;

    let mut transaction = global_transaction(pool).await?;
    let order_ids = find_order_ids(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &certificate_sha256,
        &serial_number,
    )
    .await?;
    let Some(order_id) = unique_order_id(order_ids)? else {
        transaction.commit().await?;
        return Ok(None);
    };
    let source = lock_bound_source(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &order_id,
        &certificate_sha256,
        &serial_number,
    )
    .await?;
    if let Some(existing) = find_existing(&mut transaction, &source.order_id).await? {
        validate_replay(&existing, &source, &reason)?;
        transaction.commit().await?;
        return Ok(Some(existing));
    }

    let revocation = insert_revocation(&mut transaction, &source, &reason).await?;
    transaction.commit().await?;
    Ok(Some(revocation))
}

async fn find_order_ids(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    certificate_sha256: &str,
    serial_number: &str,
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT order_id FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND account_id = $2
           AND certificate_sha256 = $3 AND serial_number = $4
         ORDER BY order_id LIMIT 2",
    )
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(certificate_sha256)
    .bind(serial_number)
    .fetch_all(&mut **transaction)
    .await?)
}

fn unique_order_id(mut order_ids: Vec<String>) -> Result<Option<String>> {
    ensure!(
        order_ids.len() <= 1,
        "private_acme_certificate_revocation_certificate_ambiguous"
    );
    Ok(order_ids.pop())
}

async fn lock_bound_source(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    certificate_sha256: &str,
    serial_number: &str,
) -> Result<RevocationSource> {
    let order_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM private_acme_orders
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3 FOR UPDATE",
    )
    .bind(order_id)
    .bind(trust_domain_id)
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await?;
    ensure!(
        order_status.as_deref() == Some("valid"),
        "private_acme_certificate_revocation_order_not_valid"
    );
    let source = sqlx::query_as::<_, RevocationSource>(
        "SELECT admission_id, tenant_id, organization_id, trust_domain_id, account_id,
                order_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
                serial_number
         FROM private_acme_certificates
         WHERE order_id = $1 AND trust_domain_id = $2 AND account_id = $3
           AND certificate_sha256 = $4 AND serial_number = $5 FOR UPDATE",
    )
    .bind(order_id)
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(certificate_sha256)
    .bind(serial_number)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(source)
}

async fn find_existing(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    order_id: &str,
) -> Result<Option<PrivateAcmeCertificateRevocation>> {
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificateRevocation>(sqlx::AssertSqlSafe(format!(
            "SELECT {REVOCATION_COLUMNS} FROM private_acme_certificate_revocations
             WHERE order_id = $1 FOR UPDATE"
        )))
        .bind(order_id)
        .fetch_optional(&mut **transaction)
        .await?,
    )
}

fn validate_replay(
    existing: &PrivateAcmeCertificateRevocation,
    source: &RevocationSource,
    reason: &str,
) -> Result<()> {
    ensure!(
        existing.admission_id == source.admission_id
            && existing.tenant_id == source.tenant_id
            && existing.organization_id == source.organization_id
            && existing.trust_domain_id == source.trust_domain_id
            && existing.account_id == source.account_id
            && existing.order_id == source.order_id
            && existing.issuer_provider_id == source.issuer_provider_id
            && existing.issuer_root_sha256 == source.issuer_root_sha256
            && existing.certificate_sha256 == source.certificate_sha256
            && existing.serial_number == source.serial_number
            && existing.reason == reason,
        "private_acme_certificate_revocation_replay_mismatch"
    );
    Ok(())
}

async fn insert_revocation(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source: &RevocationSource,
    reason: &str,
) -> Result<PrivateAcmeCertificateRevocation> {
    let query = format!(
        "INSERT INTO private_acme_certificate_revocations
         (id, tenant_id, organization_id, trust_domain_id, account_id, order_id,
          admission_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
          serial_number, reason)
         SELECT $1, certificate.tenant_id, certificate.organization_id,
                certificate.trust_domain_id, certificate.account_id, certificate.order_id,
                certificate.admission_id, certificate.issuer_provider_id,
                certificate.issuer_root_sha256, certificate.certificate_sha256,
                certificate.serial_number, $2
         FROM private_acme_certificates AS certificate
         WHERE certificate.admission_id = $3 AND certificate.order_id = $4
           AND certificate.trust_domain_id = $5 AND certificate.account_id = $6
           AND certificate.issuer_provider_id = $7
           AND certificate.issuer_root_sha256 = $8
           AND certificate.certificate_sha256 = $9 AND certificate.serial_number = $10
         RETURNING {REVOCATION_COLUMNS}"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeCertificateRevocation>(sqlx::AssertSqlSafe(query))
            .bind(Uuid::new_v4().to_string())
            .bind(reason)
            .bind(&source.admission_id)
            .bind(&source.order_id)
            .bind(&source.trust_domain_id)
            .bind(&source.account_id)
            .bind(&source.issuer_provider_id)
            .bind(&source.issuer_root_sha256)
            .bind(&source.certificate_sha256)
            .bind(&source.serial_number)
            .fetch_one(&mut **transaction)
            .await?,
    )
}

fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "private_acme_certificate_revocation_digest_invalid"
    );
    Ok(())
}

fn validate_reason(reason: &str) -> Result<()> {
    ensure!(
        ALLOWED_REASONS.contains(&reason),
        "private_acme_certificate_revocation_reason_invalid"
    );
    Ok(())
}
