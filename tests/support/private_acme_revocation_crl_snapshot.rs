//! Fresh-database checks for durable ACME revocation and CRL snapshot binding.

use anyhow::{ensure, Context, Result};
use keylo::db;
use sqlx::{FromRow, PgPool};

#[path = "private_acme_revocation_binding_acceptance.rs"]
mod binding_acceptance;
#[path = "private_acme_certificate_identity_test.rs"]
mod certificate_identity;
#[path = "private_acme_pki_crl_baseline.rs"]
mod pki_baseline;

use super::order_support::DomainSetup;

pub(super) async fn run(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    first_order_id: &str,
    second_order_id: &str,
    third_order_id: &str,
) -> Result<()> {
    let (first, second, third) = load_real_certificates(
        pool,
        setup,
        account_id,
        first_order_id,
        second_order_id,
        third_order_id,
    )
    .await?;
    certificate_identity::verify(pool, &first, &second).await?;
    certificate_identity::verify(pool, &first, &third).await?;
    binding_acceptance::verify_invalid_bindings(pool, setup, account_id, &first, second_order_id)
        .await?;
    let pki_baseline =
        create_and_compare_pki_only_baseline(pool, setup, &first, &second, &third).await?;
    verify_unmatched_requests(pool, setup, account_id, &first).await?;
    let first_revocation = record_concurrent_revocation(pool, setup, account_id, &first).await?;
    let second_revocation =
        replay_existing_revocation(pool, setup, account_id, &second, "unspecified").await?;
    let third_revocation =
        replay_existing_revocation(pool, setup, account_id, &third, "unspecified").await?;
    verify_combined_snapshot(
        pool,
        setup,
        &pki_baseline,
        (&first_revocation, &first),
        (&second_revocation, &second),
        (&third_revocation, &third),
    )
    .await?;
    println!(
        "T6.2-B validated PKI baseline and three real ACME revocations, rejected invalid bindings, and returned a stable metadata-only CRL snapshot."
    );
    Ok(())
}

async fn load_real_certificates(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    first_order_id: &str,
    second_order_id: &str,
    third_order_id: &str,
) -> Result<(
    PrivateAcmeCertificateMetadata,
    PrivateAcmeCertificateMetadata,
    PrivateAcmeCertificateMetadata,
)> {
    let first = load_certificate_metadata(pool, &setup.trust_domain_id, account_id, first_order_id)
        .await?
        .context("first real D3-C certificate metadata is missing")?;
    let second =
        load_certificate_metadata(pool, &setup.trust_domain_id, account_id, second_order_id)
            .await?
            .context("second real D3-C certificate metadata is missing")?;
    let third = load_certificate_metadata(pool, &setup.trust_domain_id, account_id, third_order_id)
        .await?
        .context("C2b multi-name certificate metadata is missing")?;
    ensure!(
        first.trust_domain_id == setup.trust_domain_id
            && first.account_id == account_id
            && second.trust_domain_id == setup.trust_domain_id
            && second.account_id == account_id
            && third.trust_domain_id == setup.trust_domain_id
            && third.account_id == account_id
            && first.certificate_sha256 != second.certificate_sha256
            && first.certificate_sha256 != third.certificate_sha256
            && second.certificate_sha256 != third.certificate_sha256
            && first.serial_number != second.serial_number
            && first.serial_number != third.serial_number
            && second.serial_number != third.serial_number,
        "real ACME rows must bind the requested scope and distinct certificate identities"
    );
    Ok((first, second, third))
}

#[derive(Debug, FromRow)]
struct PrivateAcmeCertificateMetadata {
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

async fn load_certificate_metadata(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<Option<PrivateAcmeCertificateMetadata>> {
    Ok(sqlx::query_as::<_, PrivateAcmeCertificateMetadata>(
        "SELECT admission_id, tenant_id, organization_id, trust_domain_id, account_id,
                order_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
                serial_number
         FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND account_id = $2 AND order_id = $3",
    )
    .bind(trust_domain_id)
    .bind(account_id)
    .bind(order_id)
    .fetch_optional(pool)
    .await?)
}

async fn create_and_compare_pki_only_baseline(
    pool: &PgPool,
    setup: &DomainSetup,
    first_certificate: &PrivateAcmeCertificateMetadata,
    second_certificate: &PrivateAcmeCertificateMetadata,
    third_certificate: &PrivateAcmeCertificateMetadata,
) -> Result<keylo::models::CertificateRevocationListSnapshot> {
    let baseline = pki_baseline::create_and_read(pool, &setup.trust_domain_id).await?;
    let current =
        db::list_certificate_revocation_list_snapshot(pool, &setup.trust_domain_id).await?;
    ensure!(
        current.entries.len() == baseline.entries.len() + 3,
        "snapshot must retain the PKI baseline and all three HTTP ACME revocations"
    );
    for entry in &baseline.entries {
        ensure!(
            current.entries.contains(entry),
            "ACME revocation changed a PKI baseline entry"
        );
    }
    let current_pki_entries = current
        .entries
        .iter()
        .filter(|entry| !entry.id.starts_with("private-acme-revocation:"))
        .cloned()
        .collect();
    let current_pki_only = keylo::models::CertificateRevocationListSnapshot::new(
        current.trust_domain_id.clone(),
        current.trust_domain.clone(),
        current.tenant_id.clone(),
        current.organization_id.clone(),
        current_pki_entries,
    );
    ensure!(
        current_pki_only.canonical_sha256()? == baseline.canonical_sha256()?,
        "ACME revocation changed the PKI-only canonical snapshot digest"
    );
    ensure!(
        current.canonical_sha256()? != baseline.canonical_sha256()?,
        "ACME revocation must change the combined snapshot digest"
    );
    let acme_entry = current
        .entries
        .iter()
        .find(|entry| {
            entry.certificate_id
                == format!(
                    "private-acme-certificate:{}",
                    first_certificate.admission_id
                )
        })
        .context("C1 ACME revocation is missing from the current snapshot")?;
    ensure!(
        acme_entry.serial_number == first_certificate.serial_number
            && acme_entry.certificate_sha256 == first_certificate.certificate_sha256
            && acme_entry.reason == "unspecified",
        "C1 ACME revocation does not match the first issued certificate"
    );
    let c2a_entry = current
        .entries
        .iter()
        .find(|entry| {
            entry.certificate_id
                == format!(
                    "private-acme-certificate:{}",
                    second_certificate.admission_id
                )
        })
        .context("C2a ACME revocation is missing from the current snapshot")?;
    ensure!(
        c2a_entry.serial_number == second_certificate.serial_number
            && c2a_entry.certificate_sha256 == second_certificate.certificate_sha256
            && c2a_entry.reason == "unspecified",
        "C2a ACME revocation does not match the second issued certificate"
    );
    let c2b_entry = current
        .entries
        .iter()
        .find(|entry| {
            entry.certificate_id
                == format!(
                    "private-acme-certificate:{}",
                    third_certificate.admission_id
                )
        })
        .context("C2b ACME revocation is missing from the current snapshot")?;
    ensure!(
        c2b_entry.serial_number == third_certificate.serial_number
            && c2b_entry.certificate_sha256 == third_certificate.certificate_sha256
            && c2b_entry.reason == "unspecified",
        "C2b ACME revocation does not match the multi-name certificate"
    );
    Ok(baseline)
}

async fn verify_unmatched_requests(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    certificate: &PrivateAcmeCertificateMetadata,
) -> Result<()> {
    assert_unmatched(
        pool,
        revocation_params(
            &setup.trust_domain_id,
            "wrong-account",
            certificate,
            "keyCompromise",
        ),
        "wrong account",
    )
    .await?;
    assert_unmatched(
        pool,
        revocation_params(
            "wrong-trust-domain",
            account_id,
            certificate,
            "keyCompromise",
        ),
        "wrong trust domain",
    )
    .await?;
    let digest = certificate_identity::different_digest(&certificate.certificate_sha256);
    assert_unmatched(
        pool,
        RecordParams::new(
            &setup.trust_domain_id,
            account_id,
            &digest,
            &certificate.serial_number,
            "keyCompromise",
        )
        .params(),
        "wrong leaf digest",
    )
    .await?;
    assert_unmatched(
        pool,
        RecordParams::new(
            &setup.trust_domain_id,
            account_id,
            &certificate.certificate_sha256,
            "wrong-serial",
            "keyCompromise",
        )
        .params(),
        "wrong serial",
    )
    .await
}

async fn assert_unmatched(
    pool: &PgPool,
    params: keylo::models::RecordPrivateAcmeCertificateRevocationParams<'_>,
    description: &str,
) -> Result<()> {
    ensure!(
        db::record_private_acme_certificate_revocation(pool, params)
            .await?
            .is_none(),
        "{description} must not match an ACME certificate"
    );
    Ok(())
}

async fn record_concurrent_revocation(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    certificate: &PrivateAcmeCertificateMetadata,
) -> Result<keylo::models::PrivateAcmeCertificateRevocation> {
    let params = revocation_params(
        &setup.trust_domain_id,
        account_id,
        certificate,
        "unspecified",
    );
    let (left, right) = tokio::join!(
        db::record_private_acme_certificate_revocation(pool, params),
        db::record_private_acme_certificate_revocation(pool, params),
    );
    let left = left?.context("first concurrent revoke did not match the certificate")?;
    let right = right?.context("replayed concurrent revoke did not match the certificate")?;
    ensure!(
        left == right,
        "concurrent exact replay must return one stable row"
    );
    let conflict = db::record_private_acme_certificate_revocation(
        pool,
        revocation_params(
            &setup.trust_domain_id,
            account_id,
            certificate,
            "cessationOfOperation",
        ),
    )
    .await
    .expect_err("a changed reason must conflict with the existing revocation");
    ensure!(conflict
        .to_string()
        .contains("private_acme_certificate_revocation_replay_mismatch"));
    Ok(left)
}

async fn replay_existing_revocation(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    certificate: &PrivateAcmeCertificateMetadata,
    reason: &str,
) -> Result<keylo::models::PrivateAcmeCertificateRevocation> {
    let existing = db::record_private_acme_certificate_revocation(
        pool,
        revocation_params(&setup.trust_domain_id, account_id, certificate, reason),
    )
    .await?
    .context("C2a HTTP revocation row was not available for replay")?;
    ensure!(
        existing.account_id == account_id
            && existing.order_id == certificate.order_id
            && existing.certificate_sha256 == certificate.certificate_sha256
            && existing.serial_number == certificate.serial_number
            && existing.reason == reason,
        "C2a revocation replay returned a different certificate record"
    );
    let conflict = db::record_private_acme_certificate_revocation(
        pool,
        revocation_params(
            &setup.trust_domain_id,
            account_id,
            certificate,
            "cessationOfOperation",
        ),
    )
    .await
    .expect_err("a changed reason must conflict with the C2a revocation");
    ensure!(conflict
        .to_string()
        .contains("private_acme_certificate_revocation_replay_mismatch"));
    Ok(existing)
}

async fn verify_combined_snapshot(
    pool: &PgPool,
    setup: &DomainSetup,
    pki_baseline: &keylo::models::CertificateRevocationListSnapshot,
    first: (
        &keylo::models::PrivateAcmeCertificateRevocation,
        &PrivateAcmeCertificateMetadata,
    ),
    second: (
        &keylo::models::PrivateAcmeCertificateRevocation,
        &PrivateAcmeCertificateMetadata,
    ),
    third: (
        &keylo::models::PrivateAcmeCertificateRevocation,
        &PrivateAcmeCertificateMetadata,
    ),
) -> Result<()> {
    sqlx::raw_sql(include_str!(
        "../../migrations/20261226040000_add_private_acme_certificate_revocations.sql"
    ))
    .execute(pool)
    .await?;
    let snapshot =
        db::list_certificate_revocation_list_snapshot(pool, &setup.trust_domain_id).await?;
    ensure!(
        snapshot.entries.len() == pki_baseline.entries.len() + 3,
        "snapshot must retain the PKI baseline and three ACME entries"
    );
    ensure!(snapshot.canonical_sha256()? != pki_baseline.canonical_sha256()?);
    for baseline_entry in &pki_baseline.entries {
        ensure!(
            snapshot.entries.contains(baseline_entry),
            "adding ACME revocations must preserve each PKI entry"
        );
    }
    verify_snapshot_entry(&snapshot, first.0, first.1)?;
    verify_snapshot_entry(&snapshot, second.0, second.1)?;
    verify_snapshot_entry(&snapshot, third.0, third.1)?;
    ensure_snapshot_metadata_only(&snapshot)?;
    let repeated =
        db::list_certificate_revocation_list_snapshot(pool, &setup.trust_domain_id).await?;
    ensure!(
        repeated.canonical_sha256()? == snapshot.canonical_sha256()?,
        "repeated CRL snapshot must retain the same canonical digest"
    );
    pki_baseline::create_conflicting_pki_revocation(
        pool,
        &setup.trust_domain_id,
        &first.1.issuer_provider_id,
        &first.1.serial_number,
    )
    .await?;
    let duplicate_serial =
        db::list_certificate_revocation_list_snapshot(pool, &setup.trust_domain_id)
            .await
            .expect_err("cross-source duplicate serial must fail snapshot validation");
    ensure!(
        duplicate_serial
            .to_string()
            .contains("private_ca_crl_snapshot_duplicate_serial"),
        "snapshot must report a stable duplicate serial error"
    );
    Ok(())
}

fn ensure_snapshot_metadata_only(
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
) -> Result<()> {
    ensure!(
        snapshot.entries.windows(2).all(|entries| {
            entries[0]
                .revoked_at
                .cmp(&entries[1].revoked_at)
                .then_with(|| entries[0].id.cmp(&entries[1].id))
                .is_le()
        }),
        "snapshot order must stay canonical"
    );
    let encoded = serde_json::to_string(snapshot)?;
    ensure!(
        !encoded.contains("BEGIN CERTIFICATE")
            && !encoded.contains("PRIVATE KEY")
            && !encoded.contains("chain_pem")
            && !encoded.contains("csr"),
        "snapshot must contain metadata only"
    );
    Ok(())
}

fn revocation_params<'a>(
    trust_domain_id: &'a str,
    account_id: &'a str,
    certificate: &'a PrivateAcmeCertificateMetadata,
    reason: &'a str,
) -> keylo::models::RecordPrivateAcmeCertificateRevocationParams<'a> {
    RecordParams::new(
        trust_domain_id,
        account_id,
        &certificate.certificate_sha256,
        &certificate.serial_number,
        reason,
    )
    .params()
}

struct RecordParams<'a> {
    trust_domain_id: &'a str,
    account_id: &'a str,
    certificate_sha256: &'a str,
    serial_number: &'a str,
    reason: &'a str,
}

impl<'a> RecordParams<'a> {
    fn new(
        trust_domain_id: &'a str,
        account_id: &'a str,
        certificate_sha256: &'a str,
        serial_number: &'a str,
        reason: &'a str,
    ) -> Self {
        Self {
            trust_domain_id,
            account_id,
            certificate_sha256,
            serial_number,
            reason,
        }
    }

    fn params(self) -> keylo::models::RecordPrivateAcmeCertificateRevocationParams<'a> {
        keylo::models::RecordPrivateAcmeCertificateRevocationParams {
            trust_domain_id: self.trust_domain_id,
            account_id: self.account_id,
            certificate_sha256: self.certificate_sha256,
            serial_number: self.serial_number,
            reason: self.reason,
        }
    }
}

fn verify_snapshot_entry(
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
    revocation: &keylo::models::PrivateAcmeCertificateRevocation,
    certificate: &PrivateAcmeCertificateMetadata,
) -> Result<()> {
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == format!("private-acme-revocation:{}", revocation.id))
        .context("ACME revocation is missing from CRL snapshot")?;
    ensure!(
        entry.certificate_id == format!("private-acme-certificate:{}", revocation.admission_id)
            && entry.trust_domain_id == revocation.trust_domain_id
            && entry.tenant_id == revocation.tenant_id
            && entry.organization_id == revocation.organization_id
            && entry.serial_number == certificate.serial_number
            && entry.certificate_sha256 == certificate.certificate_sha256
            && entry.reason == revocation.reason
            && entry.revoked_at == revocation.revoked_at,
        "ACME CRL entry does not match the immutable certificate revocation"
    );
    Ok(())
}
