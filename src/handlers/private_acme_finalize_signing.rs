//! Admission-bound signer execution, chain verification and atomic ACME completion.

use super::{
    private_acme_order_responses::{order_value, success_response},
    private_acme_support::{database_problem, problem},
};
use crate::{
    db,
    models::{
        PrivateAcmeFinalizeAdmission, PrivateAcmeOrderSnapshot, RecordPrivateAcmeCertificateParams,
    },
    private_acme::{PrivateAcmeIssuanceConfig, PrivateAcmeServiceConfig},
    private_acme_certificate::{
        verify_acme_certificate_artifact, verify_acme_issuer_pin, VerifiedAcmeCertificateArtifact,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::{AcmeFinalizeSignerPolicy, AcmeFinalizeSignerResponse},
    private_acme_signer_execution::{
        execute_acme_finalize_certificate_issuance, recover_acme_finalize_certificate_result,
        AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerCallError,
    },
    private_ca_signer_client::PrivateCaSignerClient,
    state::AppState,
};
use anyhow::ensure;
use axum::{http::StatusCode, response::Response};
use std::{time::Duration, vec::Vec};

const PROBLEM_BAD_CSR: &str = "urn:ietf:params:acme:error:badCSR";
const PROBLEM_ORDER_NOT_FOUND: &str = "urn:ietf:params:acme:error:orderNotFound";
const PROBLEM_SERVER_INTERNAL: &str = "urn:ietf:params:acme:error:serverInternal";

struct FinalizeContext<'a> {
    state: &'a AppState,
    config: &'a PrivateAcmeServiceConfig,
    pool: &'a sqlx::PgPool,
    snapshot: PrivateAcmeOrderSnapshot,
    admission: PrivateAcmeFinalizeAdmission,
    issuance: &'a PrivateAcmeIssuanceConfig,
}

enum FinalizePreparation<'a> {
    AlreadyIssued(Box<Response>),
    Ready(Box<FinalizeContext<'a>>),
}

/// Complete one order only after its actual independent-CA artifact passes C1.
pub(super) async fn process_finalize(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account_id: &str,
    order_id: &str,
    csr_der: &[u8],
    csr: &VerifiedAcmeFinalizeCsr,
) -> Response {
    let context = match prepare_finalize_context(state, config, account_id, order_id, csr).await {
        Ok(FinalizePreparation::AlreadyIssued(response)) => return *response,
        Ok(FinalizePreparation::Ready(context)) => context,
        Err(response) => return *response,
    };
    let client = signer_client(context.issuance);
    let (policy, attempt, receipt) =
        match issue_or_recover(&context, account_id, order_id, csr_der, csr, &client).await {
            Ok(result) => result,
            Err(response) => return *response,
        };
    if receipt.admission_id() != context.admission.id {
        return database_problem(state, config).await;
    }
    let verified =
        match verify_signer_artifact(&context, &client, &policy, attempt, &receipt, csr).await {
            Ok(verified) => verified,
            Err(_) => {
                return acme_problem(state, config, StatusCode::BAD_REQUEST, PROBLEM_BAD_CSR).await
            }
        };
    let chain_pem = match String::from_utf8(verified.chain_pem().to_vec()) {
        Ok(chain) => chain,
        Err(_) => return database_problem(state, config).await,
    };
    let policy_sha256 = policy.policy_sha256();
    let params = RecordPrivateAcmeCertificateParams {
        trust_domain_id: context.config.trust_domain_id(),
        account_id,
        order_id,
        admission_id: &context.admission.id,
        attempt,
        issuer_provider_id: &context.snapshot.order.issuer_provider_id,
        request_sha256: &context.admission.request_sha256,
        public_key_sha256: &context.admission.public_key_sha256,
        policy_sha256: &policy_sha256,
        issuer_root_sha256: verified.root_sha256(),
        certificate_sha256: verified.leaf_sha256(),
        serial_number: verified.leaf_serial_number(),
        chain_pem: &chain_pem,
        not_before: verified.leaf_not_before(),
        not_after: verified.leaf_not_after(),
    };
    if db::record_private_acme_certificate(context.pool, params, csr)
        .await
        .is_err()
    {
        return database_problem(state, config).await;
    }
    respond_with_order(state, config, context.pool, account_id, order_id).await
}

async fn prepare_finalize_context<'a>(
    state: &'a AppState,
    config: &'a PrivateAcmeServiceConfig,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<FinalizePreparation<'a>, Box<Response>> {
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(database_problem(state, config).await));
    };
    let snapshot = match db::get_private_acme_order(
        pool,
        config.trust_domain_id(),
        account_id,
        order_id,
    )
    .await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            return Err(Box::new(
                acme_problem(
                    state,
                    config,
                    StatusCode::NOT_FOUND,
                    PROBLEM_ORDER_NOT_FOUND,
                )
                .await,
            ))
        }
        Err(_) => return Err(Box::new(database_problem(state, config).await)),
    };
    if let Some(response) = replay_issued_order(state, config, pool, &snapshot, csr).await {
        return Ok(FinalizePreparation::AlreadyIssued(Box::new(response)));
    }
    let Some(issuance) = config.issuance() else {
        return Err(Box::new(
            acme_problem(
                state,
                config,
                StatusCode::SERVICE_UNAVAILABLE,
                PROBLEM_SERVER_INTERNAL,
            )
            .await,
        ));
    };
    if snapshot.order.issuer_provider_id != issuance.issuer_provider_id() {
        return Err(Box::new(
            acme_problem(state, config, StatusCode::FORBIDDEN, PROBLEM_BAD_CSR).await,
        ));
    }
    let admission = match db::private_acme_finalize::record_private_acme_finalize_request(
        pool,
        config.trust_domain_id(),
        account_id,
        order_id,
        csr,
    )
    .await
    {
        Ok(admission) => admission,
        Err(_) => {
            return Err(Box::new(
                acme_problem(state, config, StatusCode::BAD_REQUEST, PROBLEM_BAD_CSR).await,
            ))
        }
    };
    Ok(FinalizePreparation::Ready(Box::new(FinalizeContext {
        state,
        config,
        pool,
        snapshot,
        admission,
        issuance,
    })))
}

async fn issue_or_recover(
    context: &FinalizeContext<'_>,
    account_id: &str,
    order_id: &str,
    csr_der: &[u8],
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
) -> Result<(AcmeFinalizeSignerPolicy, i64, AcmeFinalizeSignerResponse), Box<Response>> {
    match execute_acme_finalize_certificate_issuance(
        context.pool,
        context.config.trust_domain_id(),
        account_id,
        order_id,
        csr,
        csr_der,
        client,
    )
    .await
    {
        Ok(issue) => Ok((issue.policy, issue.attempt, issue.response)),
        Err(error) => {
            match recover_uncertain_issue(context, account_id, order_id, csr, client, &error).await
            {
                Some(recovered) => Ok(recovered),
                None => Err(Box::new(
                    acme_problem(
                        context.state,
                        context.config,
                        StatusCode::SERVICE_UNAVAILABLE,
                        PROBLEM_SERVER_INTERNAL,
                    )
                    .await,
                )),
            }
        }
    }
}

async fn recover_uncertain_issue(
    context: &FinalizeContext<'_>,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
    error: &PrivateAcmeSignerCallError,
) -> Option<(AcmeFinalizeSignerPolicy, i64, AcmeFinalizeSignerResponse)> {
    let attempt = error.attempt()?;
    match recover_acme_finalize_certificate_result(
        context.pool,
        context.config.trust_domain_id(),
        account_id,
        order_id,
        csr,
        client,
    )
    .await
    {
        Ok(AcmeFinalizeSignerRecoveryResult::Recovered(response)) => {
            let policy = db::private_acme_finalize::prepare_private_acme_signer_policy(
                context.pool,
                context.config.trust_domain_id(),
                account_id,
                order_id,
                csr,
            )
            .await
            .ok()?;
            Some((policy, attempt, response))
        }
        _ => None,
    }
}

async fn verify_signer_artifact(
    context: &FinalizeContext<'_>,
    client: &PrivateCaSignerClient,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    receipt: &AcmeFinalizeSignerResponse,
    csr: &VerifiedAcmeFinalizeCsr,
) -> anyhow::Result<VerifiedAcmeCertificateArtifact> {
    let pool = context.pool;
    let issuance = context.issuance;
    let snapshot = &context.snapshot;
    let sign_result = receipt
        .sign_result()
        .ok_or_else(|| anyhow::anyhow!("private_acme_signer_rejected"))?;
    let artifact = client
        .query_acme_certificate_artifact(policy, attempt, sign_result.certificate_sha256())
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_signer_artifact_missing"))?;
    let provider = db::get_issuer_provider(pool, issuance.issuer_provider_id())
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_issuer_provider_missing"))?;
    verify_acme_issuer_pin(
        &provider,
        issuance.issuer_root_sha256(),
        artifact.chain_der_root_first(),
    )?;
    let chain = artifact
        .chain_der_root_first()
        .iter()
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    let names = snapshot
        .names
        .iter()
        .map(|name| name.dns_name.clone())
        .collect::<Vec<_>>();
    let verified = verify_acme_certificate_artifact(
        &chain,
        issuance.issuer_root_sha256(),
        sign_result.certificate_sha256(),
        csr,
        &names,
    )?;
    ensure!(
        verified.leaf_serial_number() == sign_result.serial_number(),
        "private_acme_certificate_receipt_mismatch"
    );
    Ok(verified)
}

async fn respond_with_order(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    pool: &sqlx::PgPool,
    account_id: &str,
    order_id: &str,
) -> Response {
    match db::get_private_acme_order(pool, config.trust_domain_id(), account_id, order_id).await {
        Ok(Some(snapshot)) => {
            success_response(
                state,
                config,
                StatusCode::OK,
                order_value(config, &snapshot),
                None,
            )
            .await
        }
        _ => database_problem(state, config).await,
    }
}

async fn replay_issued_order(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    pool: &sqlx::PgPool,
    snapshot: &PrivateAcmeOrderSnapshot,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Option<Response> {
    if snapshot.order.status != "valid" {
        return None;
    }
    let certificate = match db::get_private_acme_certificate(
        pool,
        config.trust_domain_id(),
        &snapshot.order.account_id,
        &snapshot.order.id,
    )
    .await
    {
        Ok(Some(certificate)) => certificate,
        _ => return Some(database_problem(state, config).await),
    };
    if certificate.request_sha256 != csr.request().request_sha256()
        || certificate.public_key_sha256 != csr.request().public_key_sha256()
        || csr
            .verify_order_names(
                &snapshot
                    .names
                    .iter()
                    .map(|name| name.dns_name.clone())
                    .collect::<Vec<_>>(),
            )
            .is_err()
    {
        return Some(acme_problem(state, config, StatusCode::BAD_REQUEST, PROBLEM_BAD_CSR).await);
    }
    Some(
        success_response(
            state,
            config,
            StatusCode::OK,
            order_value(config, snapshot),
            None,
        )
        .await,
    )
}

fn signer_client(issuance: &PrivateAcmeIssuanceConfig) -> PrivateCaSignerClient {
    PrivateCaSignerClient::new_with_peer_uid(
        issuance.signer_socket(),
        Duration::from_secs(10),
        issuance.signer_uid(),
    )
}

async fn acme_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    status: StatusCode,
    problem_type: &'static str,
) -> Response {
    problem(
        Some(state),
        config,
        status,
        problem_type,
        "The ACME request could not be completed with the configured issuance policy.",
        true,
    )
    .await
}
