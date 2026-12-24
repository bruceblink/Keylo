//! Publish a separate, verified CRL for each registered issuing CA.

use anyhow::{bail, ensure, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

use crate::{
    db::{
        private_ca::global_transaction,
        private_ca_revocation::list_unvalidated_crl_entries_in_transaction,
    },
    models::CertificateRevocationListSnapshot,
    private_ca_crl_freshness::{default_crl_freshness_policy, validate_verified_crl_freshness},
    private_ca_crl_signer::{bind_verified_crl_signer_result, CrlSignerResult},
};

struct IssuerPin {
    id: String,
    root: String,
    issuer: String,
}

/// Project the domain snapshot onto one issuer. Legacy PKI rows without a
/// verified issuing CA digest cannot be included in a published CRL.
async fn issuer_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    domain: &str,
    issuer_id: &str,
) -> Result<(CertificateRevocationListSnapshot, IssuerPin)> {
    let mut snapshot = list_unvalidated_crl_entries_in_transaction(tx, domain).await?;
    let provider = sqlx::query(
        "SELECT id, trusted_root_sha256, issuing_ca_sha256 FROM issuer_providers
         WHERE id = $1 AND trust_domain_id = $2 AND tenant_id IS NOT DISTINCT FROM $3
           AND organization_id IS NOT DISTINCT FROM $4 AND provider_type = 'external'
           AND status IN ('registered','enabled') FOR SHARE",
    )
    .bind(issuer_id)
    .bind(domain)
    .bind(&snapshot.tenant_id)
    .bind(&snapshot.organization_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_crl_issuer_unavailable"))?;
    let pin = IssuerPin {
        id: provider.get("id"),
        root: provider
            .get::<Option<String>, _>("trusted_root_sha256")
            .ok_or_else(|| anyhow::anyhow!("private_ca_crl_root_missing"))?,
        issuer: provider
            .get::<Option<String>, _>("issuing_ca_sha256")
            .ok_or_else(|| anyhow::anyhow!("private_ca_crl_issuer_pin_missing"))?,
    };
    let bindings = revocation_bindings(tx, domain, issuer_id).await?;
    let mut selected = Vec::new();
    for entry in snapshot.entries {
        let (provider_id, root, issuer) = bindings
            .get(&entry.certificate_id)
            .ok_or_else(|| anyhow::anyhow!("private_ca_crl_certificate_issuer_unbound"))?;
        if provider_id == &pin.id {
            ensure!(
                root.as_deref().is_none_or(|value| value == pin.root)
                    && issuer.as_deref() == Some(pin.issuer.as_str()),
                "private_ca_crl_certificate_issuer_mismatch"
            );
            selected.push(entry);
        }
    }
    snapshot.entries = selected;
    snapshot.validate()?;
    Ok((snapshot, pin))
}

type RevocationBinding = (String, Option<String>, Option<String>);

async fn revocation_bindings(
    tx: &mut Transaction<'_, Postgres>,
    domain: &str,
    selected_issuer: &str,
) -> Result<HashMap<String, RevocationBinding>> {
    let rows = sqlx::query(
        "SELECT c.id AS certificate_id, o.issuer_provider_id, NULL::text AS root_sha256,
                c.issuing_ca_sha256, NULL::text AS chain_pem
         FROM certificate_revocations r JOIN issued_certificates c ON c.id = r.certificate_id
         JOIN certificate_orders o ON o.id = c.order_id WHERE c.trust_domain_id = $1
         UNION ALL
         SELECT 'private-acme-certificate:' || c.admission_id, c.issuer_provider_id,
                c.issuer_root_sha256, NULL::text, c.chain_pem
         FROM private_acme_certificate_revocations r
         JOIN private_acme_certificates c ON c.admission_id = r.admission_id AND c.order_id = r.order_id
         WHERE c.trust_domain_id = $1",
    ).bind(domain).fetch_all(&mut **tx).await?;
    let mut bindings = HashMap::new();
    for row in rows {
        let id: String = row.get("certificate_id");
        let provider: Option<String> = row.get("issuer_provider_id");
        let root: Option<String> = row.get("root_sha256");
        let mut issuer: Option<String> = row.get("issuing_ca_sha256");
        if let Some(pem) = row
            .get::<Option<String>, _>("chain_pem")
            .filter(|_| provider.as_deref() == Some(selected_issuer))
        {
            let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ensure!(
                (2..=3).contains(&certs.len()),
                "private_ca_crl_acme_chain_invalid"
            );
            ensure!(
                root.as_deref()
                    == Some(&hex::encode(Sha256::digest(certs.last().unwrap().as_ref()))),
                "private_ca_crl_acme_root_mismatch"
            );
            issuer = Some(hex::encode(Sha256::digest(certs[1].as_ref())));
        }
        let Some(provider) = provider else {
            bail!("private_ca_crl_certificate_issuer_unbound")
        };
        ensure!(
            bindings.insert(id, (provider, root, issuer)).is_none(),
            "private_ca_crl_duplicate_binding"
        );
    }
    Ok(bindings)
}

fn verify_ca_chain(root: &[u8], issuer: &[u8], pin: &IssuerPin, as_of: i64) -> Result<()> {
    ensure!(
        hex::encode(Sha256::digest(root)) == pin.root
            && hex::encode(Sha256::digest(issuer)) == pin.issuer,
        "private_ca_crl_issuer_pin_mismatch"
    );
    let parse = |der| {
        X509Certificate::from_der(der).map_err(|_| anyhow::anyhow!("private_ca_crl_ca_invalid"))
    };
    let (root_rest, root_cert) = parse(root)?;
    let (issuer_rest, issuer_cert) = parse(issuer)?;
    let at = ASN1Time::from_timestamp(as_of)?;
    ensure!(
        root_rest.is_empty()
            && issuer_rest.is_empty()
            && root_cert.issuer().as_raw() == root_cert.subject().as_raw()
            && issuer_cert.issuer().as_raw() == root_cert.subject().as_raw()
            && root_cert.validity().is_valid_at(at)
            && issuer_cert.validity().is_valid_at(at)
            && issuer_cert.validity.not_before >= root_cert.validity.not_before
            && issuer_cert.validity.not_after <= root_cert.validity.not_after
            && root_cert
                .basic_constraints()?
                .is_some_and(|ext| ext.value.ca)
            && issuer_cert
                .basic_constraints()?
                .is_some_and(|ext| ext.value.ca)
            && root_cert
                .key_usage()?
                .is_some_and(|ext| ext.value.key_cert_sign())
            && issuer_cert
                .key_usage()?
                .is_some_and(|ext| ext.value.crl_sign() && ext.value.key_cert_sign()),
        "private_ca_crl_ca_invalid"
    );
    root_cert
        .verify_signature(None)
        .map_err(|_| anyhow::anyhow!("private_ca_crl_root_signature_invalid"))?;
    issuer_cert
        .verify_signature(Some(root_cert.public_key()))
        .map_err(|_| anyhow::anyhow!("private_ca_crl_issuer_signature_invalid"))?;
    Ok(())
}

/// Load the exact current issuer snapshot used by the signing request.
pub async fn prepare_issuer_crl_snapshot(
    pool: &PgPool,
    domain: &str,
    issuer: &str,
) -> Result<CertificateRevocationListSnapshot> {
    let mut tx = global_transaction(pool).await?;
    let (snapshot, _) = issuer_snapshot(&mut tx, domain, issuer).await?;
    tx.commit().await?;
    Ok(snapshot)
}

/// Public material returned by the issuer's signer.
pub struct CrlPublicationMaterial<'a> {
    pub der: &'a [u8],
    pub issuer_der: &'a [u8],
    pub root_der: &'a [u8],
    pub result: &'a CrlSignerResult,
}

/// Verify and store public material for the exact current issuer snapshot.
pub async fn publish_private_ca_crl(
    pool: &PgPool,
    expected: &CertificateRevocationListSnapshot,
    issuer_id: &str,
    material: CrlPublicationMaterial<'_>,
    as_of: i64,
) -> Result<()> {
    let CrlPublicationMaterial {
        der,
        issuer_der,
        root_der,
        result,
    } = material;
    let mut tx = global_transaction(pool).await?;
    let (snapshot, pin) = issuer_snapshot(&mut tx, &expected.trust_domain_id, issuer_id).await?;
    ensure!(
        snapshot.canonical_sha256()? == expected.canonical_sha256()?,
        "private_ca_crl_publication_snapshot_changed"
    );
    verify_ca_chain(root_der, issuer_der, &pin, as_of)?;
    let artifact = bind_verified_crl_signer_result(der, issuer_der, &snapshot, result)?;
    validate_verified_crl_freshness(&artifact, as_of, default_crl_freshness_policy())?;
    let metadata = artifact.metadata();
    let next = metadata
        .next_update
        .ok_or_else(|| anyhow::anyhow!("private_ca_crl_next_update_missing"))?;
    let changed = sqlx::query(
        "INSERT INTO private_ca_crl_publications
         (trust_domain_id, tenant_id, organization_id, issuer_provider_id, root_sha256, snapshot_sha256,
          artifact_sha256, crl_der, issuer_der, root_der, this_update, next_update)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         ON CONFLICT (trust_domain_id, issuer_provider_id) DO UPDATE SET
           root_sha256 = EXCLUDED.root_sha256, snapshot_sha256 = EXCLUDED.snapshot_sha256,
           artifact_sha256 = EXCLUDED.artifact_sha256, crl_der = EXCLUDED.crl_der,
           issuer_der = EXCLUDED.issuer_der, root_der = EXCLUDED.root_der,
           this_update = EXCLUDED.this_update, next_update = EXCLUDED.next_update,
           published_at = clock_timestamp() AT TIME ZONE 'UTC'
         WHERE private_ca_crl_publications.root_sha256 = EXCLUDED.root_sha256
           AND (private_ca_crl_publications.this_update < EXCLUDED.this_update
             OR (private_ca_crl_publications.this_update = EXCLUDED.this_update
               AND (private_ca_crl_publications.artifact_sha256 = EXCLUDED.artifact_sha256
                 OR private_ca_crl_publications.snapshot_sha256 <> EXCLUDED.snapshot_sha256)))",
    ).bind(&snapshot.trust_domain_id).bind(&snapshot.tenant_id).bind(&snapshot.organization_id)
        .bind(&pin.id).bind(&pin.root).bind(artifact.snapshot_sha256()).bind(artifact.artifact_sha256())
        .bind(der).bind(issuer_der).bind(root_der).bind(metadata.this_update).bind(next)
        .execute(&mut *tx).await?.rows_affected();
    ensure!(changed == 1, "private_ca_crl_publication_rollback");
    tx.commit().await?;
    Ok(())
}

/// Return the public CRL only while its issuer, snapshot and time remain valid.
pub async fn read_private_ca_crl(
    pool: &PgPool,
    domain: &str,
    issuer: &str,
    as_of: i64,
) -> Result<Option<Vec<u8>>> {
    let mut tx = global_transaction(pool).await?;
    let row = sqlx::query(
        "SELECT root_sha256, snapshot_sha256, artifact_sha256, crl_der,
        issuer_der, root_der, this_update, next_update FROM private_ca_crl_publications
        WHERE trust_domain_id = $1 AND issuer_provider_id = $2",
    )
    .bind(domain)
    .bind(issuer)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let (snapshot, pin) = issuer_snapshot(&mut tx, domain, issuer).await?;
    let der: Vec<u8> = row.get("crl_der");
    let issuer_der: Vec<u8> = row.get("issuer_der");
    let root_der: Vec<u8> = row.get("root_der");
    ensure!(
        row.get::<String, _>("root_sha256") == pin.root
            && row.get::<String, _>("snapshot_sha256") == snapshot.canonical_sha256()?,
        "private_ca_crl_publication_stale"
    );
    verify_ca_chain(&root_der, &issuer_der, &pin, as_of)?;
    let artifact = crate::private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer(
        &der,
        &issuer_der,
        &snapshot,
    )?;
    ensure!(
        artifact.artifact_sha256() == row.get::<String, _>("artifact_sha256")
            && artifact.metadata().this_update == row.get::<i64, _>("this_update")
            && artifact.metadata().next_update == Some(row.get("next_update")),
        "private_ca_crl_publication_invalid"
    );
    validate_verified_crl_freshness(&artifact, as_of, default_crl_freshness_policy())?;
    tx.commit().await?;
    Ok(Some(der))
}

async fn registered_issuers(pool: &PgPool, domain: &str) -> Result<Vec<String>> {
    let mut tx = global_transaction(pool).await?;
    let ids = sqlx::query_scalar(
        "SELECT id FROM issuer_providers WHERE trust_domain_id = $1 AND provider_type = 'external'
         AND status IN ('registered','enabled') AND trusted_root_sha256 IS NOT NULL
         AND issuing_ca_sha256 IS NOT NULL ORDER BY id",
    )
    .bind(domain)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ids)
}

async fn publication_due(
    pool: &PgPool,
    domain: &str,
    issuer: &str,
    digest: &str,
    now: i64,
) -> Result<bool> {
    let mut tx = global_transaction(pool).await?;
    let published: Option<(String, i64, i64)> = sqlx::query_as(
        "SELECT snapshot_sha256, this_update, next_update FROM private_ca_crl_publications
         WHERE trust_domain_id = $1 AND issuer_provider_id = $2",
    )
    .bind(domain)
    .bind(issuer)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(published.is_none_or(|(hash, start, end)| {
        hash != digest || start <= now.saturating_sub(86_400) || end <= now.saturating_add(86_400)
    }))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PublicationTask {
    trust_domain_id: String,
    issuer_provider_id: String,
    snapshot_sha256: String,
}

const PUBLICATION_TASK: &str = "private-ca-crl-publish";

/// Schedule each issuer independently, including when serials overlap across CAs.
#[cfg(unix)]
pub async fn schedule_due_crl_publications(pool: &PgPool, as_of: i64) -> Result<()> {
    use crate::models::EnqueueSchedulerTaskRequest;
    let mut tx = global_transaction(pool).await?;
    let domains: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT d.id FROM trust_domains d JOIN issuer_providers p ON p.trust_domain_id = d.id
         WHERE d.status = 'active' AND p.provider_type = 'external' AND p.status IN ('registered','enabled')
           AND p.trusted_root_sha256 IS NOT NULL AND p.issuing_ca_sha256 IS NOT NULL ORDER BY d.id",
    ).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    for domain in domains {
        let issuers = registered_issuers(pool, &domain).await?;
        for issuer in &issuers {
            let snapshot = match prepare_issuer_crl_snapshot(pool, &domain, issuer).await {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    tracing::warn!(trust_domain_id = %domain, issuer_provider_id = %issuer, error = %error, "CRL publication scope unavailable");
                    continue;
                }
            };
            let digest = snapshot.canonical_sha256()?;
            if !publication_due(pool, &domain, issuer, &digest, as_of).await? {
                continue;
            }
            let key = format!(
                "private-ca-crl-publish:{issuer}:{digest}:{}",
                as_of.div_euclid(3600)
            );
            let request = EnqueueSchedulerTaskRequest {
                task_type: PUBLICATION_TASK.to_owned(),
                input: serde_json::to_value(PublicationTask {
                    trust_domain_id: domain.clone(),
                    issuer_provider_id: issuer.clone(),
                    snapshot_sha256: digest,
                })?,
                idempotency_key: Some(key),
            };
            crate::db::enqueue_scheduler_task(pool, &request, "private-ca-crl-publisher").await?;
        }
    }
    Ok(())
}

/// Sign and publish one issuer's live scheduled snapshot.
#[cfg(unix)]
pub async fn run_crl_refresh_with_publication(
    worker: &crate::scheduler_worker::SchedulerWorker,
    pool: &PgPool,
    client: &crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient,
) -> Result<Option<crate::scheduler_worker::SchedulerWorkerReport>> {
    use crate::private_ca_crl_worker::source_failure;
    let pool = pool.clone();
    let client = client.clone();
    worker
        .run_once_for_task_type(PUBLICATION_TASK, move |task, _, _| {
            let pool = pool.clone();
            let client = client.clone();
            async move {
                let input: PublicationTask = serde_json::from_value(task.input)
                    .map_err(|_| source_failure("private_ca_crl_task_invalid", false))?;
                execute_publication(&pool, &client, input).await
            }
        })
        .await
}

#[cfg(unix)]
async fn execute_publication(
    pool: &PgPool,
    client: &crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient,
    input: PublicationTask,
) -> Result<serde_json::Value, crate::scheduler_worker::ExecutionFailure> {
    use crate::{
        private_ca_crl_signer_ipc::CrlSignerIpcRequest, private_ca_crl_worker::source_failure,
    };
    let snapshot =
        prepare_issuer_crl_snapshot(pool, &input.trust_domain_id, &input.issuer_provider_id)
            .await
            .map_err(|_| source_failure("private_ca_crl_issuer_binding_invalid", false))?;
    let digest = snapshot
        .canonical_sha256()
        .map_err(|_| source_failure("private_ca_crl_snapshot_invalid", false))?;
    if digest != input.snapshot_sha256 {
        return Err(source_failure("private_ca_crl_snapshot_stale", false));
    }
    let request = CrlSignerIpcRequest::new_for_issuer(
        snapshot.trust_domain_id.clone(),
        input.issuer_provider_id.clone(),
        digest,
        snapshot
            .entries
            .iter()
            .map(|entry| entry.serial_number.clone())
            .collect(),
    )
    .map_err(|_| source_failure("private_ca_crl_request_invalid", false))?;
    let response = client
        .sign(&request)
        .await
        .map_err(|error| source_failure(error.code(), error.is_retryable()))?;
    let root = response
        .root_der()
        .ok_or_else(|| source_failure("private_ca_crl_root_missing", false))?;
    publish_private_ca_crl(
        pool,
        &snapshot,
        &input.issuer_provider_id,
        CrlPublicationMaterial {
            der: response.der(),
            issuer_der: response.issuer_der(),
            root_der: root,
            result: response.signer_result(),
        },
        chrono::Utc::now().timestamp(),
    )
    .await
    .map_err(|_| source_failure("private_ca_crl_publication_failed", false))?;
    Ok(
        serde_json::json!({"issuer_provider_id": input.issuer_provider_id,
        "artifact_sha256": response.signer_result().artifact_sha256()}),
    )
}

/// Public HTTP retrieval for one explicitly selected issuer.
pub async fn serve_private_ca_crl(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    axum::extract::Path((domain, issuer)): axum::extract::Path<(String, String)>,
) -> axum::response::Response {
    use axum::{body::Body, response::IntoResponse};
    use http::{header, HeaderValue, StatusCode};
    let Some(pool) = state.db.as_deref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if domain.is_empty() || issuer.is_empty() || domain.len() > 255 || issuer.len() > 255 {
        return StatusCode::NOT_FOUND.into_response();
    }
    match read_private_ca_crl(pool, &domain, &issuer, chrono::Utc::now().timestamp()).await {
        Ok(Some(der)) => {
            let mut response = axum::response::Response::new(Body::from(der));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/pkix-crl"),
            );
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::warn!(trust_domain_id = %domain, issuer_provider_id = %issuer, error = %error, "Public CRL unavailable");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
