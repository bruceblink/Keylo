//! Execute renewal with an independently configured policy and protected issuer.
//!
//! The durable claim precedes IPC. Existing claims only permit result lookup.

use std::{collections::HashSet, path::Path, sync::Arc};

use anyhow::{ensure, Result};
use chrono::{Duration, NaiveDateTime};
use serde::Deserialize;
use sqlx::PgPool;
use x509_parser::prelude::ASN1Time;

use crate::{
    db::{
        self,
        private_ca_renewal_signer_call::{
            claim_renewal_signer_call, RenewalSignerCallClaim, RenewalSignerCallIdentity,
        },
    },
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::CsrRequestedExtensions,
    private_ca_issuance::{
        submit_verified_renewal_certificate_issuance, VerifiedCertificateIssuance,
    },
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_csr_source::{RenewalCsrSourceBinding, RenewalCsrSourceClient},
    private_ca_renewal_issuer::{
        renewal_issuer_policy_sha256, RenewalIssuerClient, RenewalIssuerError, RenewalIssuerLookup,
        RenewalIssuerPolicy,
    },
    private_ca_renewal_scheduler::{
        certificate_renewal_idempotency_key, enqueue_certificate_renewal_task,
        prepare_certificate_renewal_task,
    },
    private_ca_renewal_worker::{
        build_renewal_issued_result, map_renewal_database_failure, map_renewal_issuance_failure,
    },
    private_ca_signer::CertificateSignRequest,
    private_ca_signer_ipc::SignerIpcError,
    scheduler_worker::{ExecutionFailure, SchedulerWorker, SchedulerWorkerReport},
};

#[path = "private_ca_renewal_runtime/recovery.rs"]
mod recovery;

/// Operator-approved constraints for one issuer, profile and subject.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalRuntimePolicy {
    pub issuer_provider_id: String,
    pub profile_id: String,
    pub subject: String,
    pub max_validity_seconds: u64,
    pub validity_seconds: u64,
    pub expected_spiffe_uri: Option<String>,
    pub approved_extensions: CsrRequestedExtensions,
}

/// Read a bounded policy file supplied by the worker operator.
pub fn load_renewal_policies(path: &Path) -> Result<Vec<RenewalRuntimePolicy>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_file()
            && (metadata.uid() == uid || metadata.uid() == 0)
            && metadata.mode() & 0o022 == 0,
        "private_ca_renewal_policy_file_permissions"
    );
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 65536,
        "private_ca_renewal_policy_file_too_large"
    );
    let policies: Vec<RenewalRuntimePolicy> = serde_json::from_slice(&bytes)?;
    let mut keys = HashSet::new();
    for policy in &policies {
        ensure!(
            !policy.issuer_provider_id.is_empty()
                && !policy.profile_id.is_empty()
                && !policy.subject.is_empty()
                && policy.validity_seconds > 0
                && policy.validity_seconds <= policy.max_validity_seconds
                && keys.insert((
                    policy.issuer_provider_id.clone(),
                    policy.profile_id.clone(),
                    policy.subject.clone()
                )),
            "private_ca_renewal_policy_invalid"
        );
    }
    ensure!(!policies.is_empty(), "private_ca_renewal_policy_empty");
    Ok(policies)
}

/// Enqueue only due certificates covered by the operator's policy.
pub async fn enqueue_configured_renewals(
    pool: &PgPool,
    policies: &[RenewalRuntimePolicy],
    as_of: NaiveDateTime,
    window_seconds: i64,
    limit: i64,
    actor: &str,
) -> Result<usize> {
    ensure!(
        (1..=31_536_000).contains(&window_seconds)
            && policies
                .iter()
                .all(|p| p.validity_seconds > window_seconds as u64),
        "private_ca_renewal_window_invalid"
    );
    let issuers: Vec<_> = policies
        .iter()
        .map(|p| p.issuer_provider_id.clone())
        .collect();
    let profiles: Vec<_> = policies.iter().map(|p| p.profile_id.clone()).collect();
    let subjects: Vec<_> = policies.iter().map(|p| p.subject.clone()).collect();
    let candidates = db::private_ca_renewal_runtime::due_configured_renewals(
        pool,
        as_of,
        Duration::seconds(window_seconds),
        limit,
        &issuers,
        &profiles,
        &subjects,
    )
    .await?;
    for candidate in &candidates {
        enqueue_certificate_renewal_task(pool, candidate, actor).await?;
    }
    Ok(candidates.len())
}

/// Run one task using the protected CSR source and versioned issuer.
pub async fn run_private_ca_renewal_once_with_issuer(
    worker: &SchedulerWorker,
    pool: &PgPool,
    source: Arc<RenewalCsrSourceClient>,
    issuer: Arc<RenewalIssuerClient>,
    policies: Arc<Vec<RenewalRuntimePolicy>>,
    as_of: NaiveDateTime,
) -> Result<Option<SchedulerWorkerReport>> {
    let pool = pool.clone();
    let issuers: Vec<_> = policies
        .iter()
        .map(|p| p.issuer_provider_id.clone())
        .collect();
    let profiles: Vec<_> = policies.iter().map(|p| p.profile_id.clone()).collect();
    let subjects: Vec<_> = policies.iter().map(|p| p.subject.clone()).collect();
    worker
        .run_once_for_renewal_scopes(
            &issuers,
            &profiles,
            &subjects,
            move |task, _, _| async move {
                if task.task_type == db::private_ca_renewal_operations::RECOVERY_TASK_TYPE {
                    return recovery::run(&pool, &source, &issuer, &policies, &task).await;
                }
                let prepared = prepare_renewal(&pool, &source, &policies, &task, as_of).await?;
                finish_renewal(&pool, &issuer, prepared, as_of).await
            },
        )
        .await
}

struct PreparedRenewal {
    csr: crate::private_ca_renewal_csr_source::VerifiedRenewalCsr,
    issuer_policy: RenewalIssuerPolicy,
}

async fn prepare_renewal(
    pool: &PgPool,
    source: &RenewalCsrSourceClient,
    policies: &[RenewalRuntimePolicy],
    task: &crate::models::SchedulerTaskExecution,
    as_of: NaiveDateTime,
) -> Result<PreparedRenewal, ExecutionFailure> {
    let candidate = prepare_certificate_renewal_task(pool, &task.input, as_of)
        .await
        .map_err(|error| failure(error.code(), error.is_retryable()))?;
    let binding = db::private_ca_renewal_runtime::renewal_runtime_binding(pool, &candidate)
        .await
        .map_err(|error| {
            map_renewal_database_failure("private_ca_renewal_runtime_binding_missing", error)
        })?;
    let approved = policies
        .iter()
        .find(|p| {
            p.issuer_provider_id == binding.issuer_provider_id
                && p.profile_id == candidate.profile_id
                && p.subject == candidate.subject
        })
        .ok_or_else(|| failure("private_ca_renewal_runtime_policy_missing", false))?;
    let profile_type = binding
        .profile_type
        .parse::<ProfileType>()
        .map_err(|_| failure("private_ca_renewal_runtime_profile_invalid", false))?;
    let policy = CertificateRequestPolicy::for_profile(
        &binding.trust_domain,
        &candidate.profile_id,
        profile_type,
        approved.max_validity_seconds,
    );
    let source_binding = RenewalCsrSourceBinding {
        task_id: task.id.clone(),
        source_certificate_id: candidate.id.clone(),
        tenant_id: candidate.tenant_id.clone(),
        organization_id: candidate.organization_id.clone(),
        trust_domain_id: candidate.trust_domain_id.clone(),
        issuer_provider_id: binding.issuer_provider_id.clone(),
        profile_id: candidate.profile_id.clone(),
        subject: candidate.subject.clone(),
    };
    let csr = source
        .fetch(
            &source_binding,
            &policy,
            &approved.approved_extensions,
            approved.expected_spiffe_uri.as_deref(),
        )
        .await
        .map_err(|error| {
            failure(
                &error.to_string(),
                matches!(
                    error,
                    crate::private_ca_renewal_csr_source::RenewalCsrSourceError::Timeout
                        | crate::private_ca_renewal_csr_source::RenewalCsrSourceError::Transport
                ),
            )
        })?;
    let order = db::create_renewal_order(
        pool,
        db::CreateRenewalOrderParams {
            source_certificate_id: &candidate.id,
            request_digest: csr.request.request_sha256(),
            idempotency_key: &certificate_renewal_idempotency_key(&candidate),
            as_of,
        },
    )
    .await
    .map_err(|error| {
        map_renewal_database_failure("private_ca_renewal_order_creation_failed", error)
    })?
    .order;
    let identity = RenewalSignerCallIdentity {
        order_id: order.id,
        source_certificate_id: candidate.id,
        tenant_id: order.tenant_id,
        organization_id: order.organization_id,
        trust_domain_id: order.trust_domain_id,
        profile_id: order.profile_id,
        issuer_provider_id: binding.issuer_provider_id,
        trusted_root_sha256: binding.trusted_root_sha256,
        request_sha256: csr.request.request_sha256().to_owned(),
        policy_sha256: renewal_issuer_policy_sha256(
            &policy,
            approved.expected_spiffe_uri.as_deref(),
            approved.validity_seconds,
        ),
    };
    let issuer_policy = RenewalIssuerPolicy::new(
        identity,
        policy,
        approved.expected_spiffe_uri.clone(),
        approved.validity_seconds,
    )
    .map_err(|_| failure("private_ca_renewal_issuer_policy_invalid", false))?;
    Ok(PreparedRenewal { csr, issuer_policy })
}

async fn finish_renewal(
    pool: &PgPool,
    issuer: &RenewalIssuerClient,
    prepared: PreparedRenewal,
    as_of: NaiveDateTime,
) -> Result<serde_json::Value, ExecutionFailure> {
    let PreparedRenewal { csr, issuer_policy } = prepared;
    let receipt = issue_or_recover(pool, issuer, &issuer_policy, csr.der(), as_of).await?;
    persist_receipt(
        pool,
        issuer,
        PreparedRenewal { csr, issuer_policy },
        receipt,
    )
    .await
}

/// Verify the returned public artifact and commit through the live source lock.
async fn persist_receipt(
    pool: &PgPool,
    issuer: &RenewalIssuerClient,
    prepared: PreparedRenewal,
    receipt: crate::private_ca_renewal_issuer::RenewalIssuerReceipt,
) -> Result<serde_json::Value, ExecutionFailure> {
    let PreparedRenewal { csr, issuer_policy } = prepared;
    let chain = issuer
        .artifact(&issuer_policy, &receipt)
        .await
        .map_err(issuer_failure)?;
    let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let at = ASN1Time::from_timestamp(chrono::Utc::now().timestamp())
        .map_err(|_| failure("private_ca_renewal_time_invalid", false))?;
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &slices,
        receipt.result().certificate_sha256(),
        &csr.request,
        &csr.extensions,
        at,
    )
    .map_err(|_| failure("private_ca_renewal_artifact_invalid", false))?;
    let identity = issuer_policy.identity();
    if artifact.metadata().root_sha256() != identity.trusted_root_sha256 {
        return Err(failure("private_ca_renewal_issuer_root_mismatch", false));
    }
    if (artifact.leaf_not_after() - artifact.leaf_not_before()).num_seconds() as u64
        > issuer_policy.validity_seconds()
    {
        return Err(failure("private_ca_renewal_validity_mismatch", false));
    }
    let policy = issuer_policy.policy();
    let sign_request = CertificateSignRequest::new(
        &policy.trust_domain,
        &identity.profile_id,
        &identity.order_id,
        csr.request.subject(),
        csr.request.public_key_sha256(),
    )
    .map_err(|_| failure("private_ca_renewal_sign_request_invalid", false))?;
    let issued = submit_verified_renewal_certificate_issuance(
        pool,
        &VerifiedCertificateIssuance {
            sign_request: &sign_request,
            verified_request: &csr.request,
            policy,
            requested_extensions: &csr.extensions,
            expected_spiffe_uri: issuer_policy.expected_spiffe_uri(),
            signed: receipt.result(),
            artifact: &artifact,
            not_before: artifact.leaf_not_before(),
            not_after: artifact.leaf_not_after(),
        },
        &identity.source_certificate_id,
        chrono::Utc::now().naive_utc(),
    )
    .await
    .map_err(map_renewal_issuance_failure)?;
    Ok(build_renewal_issued_result(&issued))
}

// Authenticate the connection before creating a claim. A connection failure
// leaves no claim, so a later scheduler attempt can safely try again.
async fn issue_or_recover(
    pool: &PgPool,
    issuer: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
    csr: &[u8],
    as_of: NaiveDateTime,
) -> Result<crate::private_ca_renewal_issuer::RenewalIssuerReceipt, ExecutionFailure> {
    let identity = policy.identity();
    if db::private_ca_renewal_runtime::renewal_claim_matches(pool, identity)
        .await
        .map_err(|error| {
            map_renewal_database_failure("private_ca_renewal_claim_read_failed", error)
        })?
    {
        return lookup_receipt(issuer, policy).await;
    }
    let session = issuer.connect_issue(policy).await.map_err(|error| {
        failure(
            "private_ca_renewal_issuer_connect_failed",
            matches!(
                error,
                crate::private_ca_renewal_issuer::RenewalIssuerError::Transport(
                    SignerIpcError::Connect(_) | SignerIpcError::Timeout
                )
            ),
        )
    })?;
    let claim = claim_renewal_signer_call(pool, identity, as_of)
        .await
        .map_err(|error| map_renewal_database_failure("private_ca_renewal_claim_failed", error))?;
    match claim {
        RenewalSignerCallClaim::Start => match session.issue(csr).await {
            Ok(receipt) => Ok(receipt),
            Err(error) if issuer_error_retryable(&error) => lookup_receipt(issuer, policy).await,
            Err(error) => Err(issuer_failure(error)),
        },
        RenewalSignerCallClaim::Existing => {
            drop(session);
            lookup_receipt(issuer, policy).await
        }
    }
}

async fn lookup_receipt(
    issuer: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
) -> Result<crate::private_ca_renewal_issuer::RenewalIssuerReceipt, ExecutionFailure> {
    match issuer.query(policy).await.map_err(issuer_failure)? {
        RenewalIssuerLookup::Completed(receipt) => Ok(receipt),
        RenewalIssuerLookup::NotFound | RenewalIssuerLookup::Pending => {
            Err(failure("private_ca_renewal_issuer_outcome_unknown", true))
        }
    }
}

fn issuer_error_retryable(error: &RenewalIssuerError) -> bool {
    matches!(
        error,
        RenewalIssuerError::Transport(
            SignerIpcError::Connect(_)
                | SignerIpcError::Read(_)
                | SignerIpcError::Write(_)
                | SignerIpcError::Timeout
        )
    )
}

fn issuer_failure(error: RenewalIssuerError) -> ExecutionFailure {
    failure(
        "private_ca_renewal_issuer_failed",
        issuer_error_retryable(&error),
    )
}

fn failure(code: &str, retryable: bool) -> ExecutionFailure {
    if retryable {
        ExecutionFailure::retryable(code, code)
    } else {
        ExecutionFailure::permanent(code, code)
    }
}
