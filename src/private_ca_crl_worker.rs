//! Run one CRL refresh task through the persistent Tokio scheduler.
//!
//! The worker supports an explicit caller-owned artifact source and a Unix-only
//! protected signer client entry point. Both paths pass bounded public material
//! to the existing executor; this module does not store DER, PEM, CSR, private
//! keys or credentials outside the scheduler result metadata.

use std::{error::Error, fmt, future::Future};

use serde_json::Value;
use sqlx::PgPool;

use crate::private_ca_crl_freshness::CrlFreshnessPolicy;
use crate::private_ca_crl_refresh_executor::{
    execute_private_ca_crl_refresh_task, execute_private_ca_crl_refresh_task_with_freshness,
    PrivateCaCrlRefreshExecutorError,
};
use crate::private_ca_crl_scheduler::{
    prepare_private_ca_crl_refresh_task, PrivateCaCrlRefreshTaskPreparationError,
    PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
};
use crate::private_ca_crl_signer::{
    CrlSignerResult, MAX_CRL_SIGNER_DER_BYTES, MAX_CRL_SIGNER_ISSUER_DER_BYTES,
};
#[cfg(unix)]
use crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient;
#[cfg(unix)]
use crate::private_ca_crl_signer_execution::{
    execute_private_ca_crl_signing, PrivateCaCrlSignerExecutionError,
};
use crate::scheduler_worker::{ExecutionFailure, SchedulerWorker, SchedulerWorkerReport};

/// Owned public material supplied by an external CRL artifact source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrlRefreshArtifactInput {
    der: Vec<u8>,
    issuer_der: Vec<u8>,
    signer_result: CrlSignerResult,
}

impl CrlRefreshArtifactInput {
    /// Build a bounded in-memory source result.
    pub fn new(
        der: Vec<u8>,
        issuer_der: Vec<u8>,
        signer_result: CrlSignerResult,
    ) -> Result<Self, CrlRefreshArtifactInputError> {
        validate_bytes(
            &der,
            MAX_CRL_SIGNER_DER_BYTES,
            CrlRefreshArtifactInputError::DerInvalid,
            CrlRefreshArtifactInputError::DerTooLarge,
        )?;
        validate_bytes(
            &issuer_der,
            MAX_CRL_SIGNER_ISSUER_DER_BYTES,
            CrlRefreshArtifactInputError::IssuerDerInvalid,
            CrlRefreshArtifactInputError::IssuerDerTooLarge,
        )?;
        Ok(Self {
            der,
            issuer_der,
            signer_result,
        })
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn issuer_der(&self) -> &[u8] {
        &self.issuer_der
    }

    pub fn signer_result(&self) -> &CrlSignerResult {
        &self.signer_result
    }
}

/// Stable errors for the bounded external artifact source boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrlRefreshArtifactInputError {
    DerInvalid,
    DerTooLarge,
    IssuerDerInvalid,
    IssuerDerTooLarge,
}

impl CrlRefreshArtifactInputError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::DerInvalid => "private_ca_crl_worker_der_invalid",
            Self::DerTooLarge => "private_ca_crl_worker_der_too_large",
            Self::IssuerDerInvalid => "private_ca_crl_worker_issuer_der_invalid",
            Self::IssuerDerTooLarge => "private_ca_crl_worker_issuer_der_too_large",
        }
    }
}

impl fmt::Display for CrlRefreshArtifactInputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CrlRefreshArtifactInputError {}

/// Claim and execute one CRL refresh task through the generic scheduler.
pub async fn run_private_ca_crl_refresh_once<F, Fut>(
    worker: &SchedulerWorker,
    pool: &PgPool,
    source: F,
) -> anyhow::Result<Option<SchedulerWorkerReport>>
where
    F: Fn(Value) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<CrlRefreshArtifactInput, ExecutionFailure>> + Send + 'static,
{
    let pool = pool.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                let source = source.clone();
                async move {
                    let input = source(task.input.clone()).await?;
                    execute_private_ca_crl_refresh_task(
                        &pool,
                        &task,
                        input.der(),
                        input.issuer_der(),
                        input.signer_result(),
                    )
                    .await
                    .map_err(map_refresh_executor_failure)
                }
            },
        )
        .await
}

/// Claim and execute one CRL refresh task with a fixed-time freshness policy.
///
/// The generic scheduler still owns claim, lease, fencing and completion. A
/// freshness rejection is permanent; only live database revalidation remains
/// retryable inside the executor mapping.
pub async fn run_private_ca_crl_refresh_once_with_freshness<F, Fut>(
    worker: &SchedulerWorker,
    pool: &PgPool,
    source: F,
    as_of: i64,
    policy: CrlFreshnessPolicy,
) -> anyhow::Result<Option<SchedulerWorkerReport>>
where
    F: Fn(Value) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<CrlRefreshArtifactInput, ExecutionFailure>> + Send + 'static,
{
    let pool = pool.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                let source = source.clone();
                async move {
                    let input = source(task.input.clone()).await?;
                    execute_private_ca_crl_refresh_task_with_freshness(
                        &pool,
                        &task,
                        input.der(),
                        input.issuer_der(),
                        input.signer_result(),
                        as_of,
                        policy,
                    )
                    .await
                    .map_err(map_refresh_executor_failure)
                }
            },
        )
        .await
}

/// Claim and execute one CRL refresh task through the protected Unix signer
/// client.
///
/// The callback first revalidates the queued metadata snapshot, then builds a
/// bounded signer request through the execution adapter, and finally delegates
/// artifact verification and scheduler result construction to the existing
/// refresh executor. The generic scheduler still owns claim, lease, fencing,
/// completion and retry persistence.
#[cfg(unix)]
pub async fn run_private_ca_crl_refresh_once_with_signer_client(
    worker: &SchedulerWorker,
    pool: &PgPool,
    client: &PrivateCaCrlSignerClient,
) -> anyhow::Result<Option<SchedulerWorkerReport>> {
    let pool = pool.clone();
    let client = client.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                let client = client.clone();
                async move {
                    let snapshot = prepare_private_ca_crl_refresh_task(&pool, &task.input)
                        .await
                        .map_err(map_task_preparation_failure)?;
                    let input = execute_private_ca_crl_signing(&snapshot, &client)
                        .await
                        .map_err(map_signer_execution_failure)?;
                    execute_private_ca_crl_refresh_task(
                        &pool,
                        &task,
                        input.der(),
                        input.issuer_der(),
                        input.signer_result(),
                    )
                    .await
                    .map_err(map_refresh_executor_failure)
                }
            },
        )
        .await
}

/// Claim and execute one CRL refresh task through the protected Unix signer
/// client with a fixed-time freshness policy.
///
/// This keeps the signer-client flow and scheduler ownership from the T5.38
/// entry point, then applies the T5.30 freshness executor to the verified
/// public artifact. Freshness, snapshot, request, peer, protocol and artifact
/// failures are permanent. Database revalidation and signer client
/// connect/read/write/timeout failures retain their retryable classifications.
#[cfg(unix)]
pub async fn run_private_ca_crl_refresh_once_with_signer_client_with_freshness(
    worker: &SchedulerWorker,
    pool: &PgPool,
    client: &PrivateCaCrlSignerClient,
    as_of: i64,
    policy: CrlFreshnessPolicy,
) -> anyhow::Result<Option<SchedulerWorkerReport>> {
    let pool = pool.clone();
    let client = client.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                let client = client.clone();
                async move {
                    let snapshot = prepare_private_ca_crl_refresh_task(&pool, &task.input)
                        .await
                        .map_err(map_task_preparation_failure)?;
                    let input = execute_private_ca_crl_signing(&snapshot, &client)
                        .await
                        .map_err(map_signer_execution_failure)?;
                    execute_private_ca_crl_refresh_task_with_freshness(
                        &pool,
                        &task,
                        input.der(),
                        input.issuer_der(),
                        input.signer_result(),
                        as_of,
                        policy,
                    )
                    .await
                    .map_err(map_refresh_executor_failure)
                }
            },
        )
        .await
}

fn map_task_preparation_failure(
    error: PrivateCaCrlRefreshTaskPreparationError,
) -> ExecutionFailure {
    if error.is_retryable() {
        ExecutionFailure::retryable(error.code(), error.to_string())
    } else {
        ExecutionFailure::permanent(error.code(), error.to_string())
    }
}

fn map_refresh_executor_failure(error: PrivateCaCrlRefreshExecutorError) -> ExecutionFailure {
    if error.is_retryable() {
        ExecutionFailure::retryable(error.code(), error.to_string())
    } else {
        ExecutionFailure::permanent(error.code(), error.to_string())
    }
}

#[cfg(unix)]
fn map_signer_execution_failure(error: PrivateCaCrlSignerExecutionError) -> ExecutionFailure {
    if error.is_retryable() {
        ExecutionFailure::retryable(error.code(), error.to_string())
    } else {
        ExecutionFailure::permanent(error.code(), error.to_string())
    }
}

fn validate_bytes(
    value: &[u8],
    max_bytes: usize,
    empty_error: CrlRefreshArtifactInputError,
    too_large_error: CrlRefreshArtifactInputError,
) -> Result<(), CrlRefreshArtifactInputError> {
    if value.is_empty() {
        return Err(empty_error);
    }
    if value.len() > max_bytes {
        return Err(too_large_error);
    }
    Ok(())
}

/// Convert a source error into an execution failure without exposing details.
pub fn source_failure(code: &'static str, retryable: bool) -> ExecutionFailure {
    if retryable {
        ExecutionFailure::retryable(code, code)
    } else {
        ExecutionFailure::permanent(code, code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer_result() -> CrlSignerResult {
        CrlSignerResult::new(
            &"0".repeat(64),
            &"1".repeat(64),
            &"2".repeat(64),
            0,
            crate::private_ca_crl_artifact::CrlArtifactMetadata {
                issuer: "issuer".to_owned(),
                this_update: 0,
                next_update: None,
            },
        )
        .expect("signer result metadata must validate")
    }

    #[test]
    fn artifact_input_enforces_bounded_public_bytes() {
        assert_eq!(
            CrlRefreshArtifactInput::new(Vec::new(), vec![1], signer_result()),
            Err(CrlRefreshArtifactInputError::DerInvalid)
        );
        assert_eq!(
            CrlRefreshArtifactInput::new(
                vec![0; MAX_CRL_SIGNER_DER_BYTES + 1],
                vec![1],
                signer_result()
            ),
            Err(CrlRefreshArtifactInputError::DerTooLarge)
        );
        assert_eq!(
            CrlRefreshArtifactInput::new(vec![1], Vec::new(), signer_result()),
            Err(CrlRefreshArtifactInputError::IssuerDerInvalid)
        );
    }

    #[test]
    fn source_failure_preserves_retry_classification() {
        let permanent = source_failure("crl_source_unavailable", false);
        assert!(!permanent.retryable);
        assert_eq!(permanent.code, "crl_source_unavailable");
        let retryable = source_failure("crl_source_timeout", true);
        assert!(retryable.retryable);
        assert_eq!(retryable.code, "crl_source_timeout");
    }

    #[test]
    fn signer_client_worker_maps_preparation_failures() {
        let permanent =
            map_task_preparation_failure(PrivateCaCrlRefreshTaskPreparationError::Stale);
        assert!(!permanent.retryable);
        assert_eq!(permanent.code, "private_ca_crl_task_stale");

        let retryable = map_task_preparation_failure(
            PrivateCaCrlRefreshTaskPreparationError::RevalidationFailed(anyhow::anyhow!(
                "database unavailable"
            )),
        );
        assert!(retryable.retryable);
        assert_eq!(retryable.code, "private_ca_crl_revalidation_failed");
    }

    #[test]
    fn signer_client_freshness_worker_maps_executor_failures() {
        let freshness = map_refresh_executor_failure(PrivateCaCrlRefreshExecutorError::Freshness(
            crate::private_ca_crl_freshness::CrlFreshnessError::Stale,
        ));
        assert!(!freshness.retryable);
        assert_eq!(
            freshness.code,
            crate::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE
        );

        let revalidation =
            map_refresh_executor_failure(PrivateCaCrlRefreshExecutorError::RevalidationFailed(
                anyhow::anyhow!("database unavailable"),
            ));
        assert!(revalidation.retryable);
        assert_eq!(
            revalidation.code,
            crate::private_ca_crl_scheduler::PRIVATE_CA_CRL_REVALIDATION_FAILED
        );
    }

    #[cfg(unix)]
    #[test]
    fn signer_client_worker_maps_execution_failures() {
        let permanent = map_signer_execution_failure(PrivateCaCrlSignerExecutionError::Client(
            crate::private_ca_crl_signer_client::PrivateCaCrlSignerClientError::Protocol(
                crate::private_ca_crl_signer_ipc::CrlSignerIpcError::FrameTooLarge,
            ),
        ));
        assert!(!permanent.retryable);
        assert_eq!(permanent.code, "private_ca_crl_signer_client_protocol");

        let retryable = map_signer_execution_failure(PrivateCaCrlSignerExecutionError::Client(
            crate::private_ca_crl_signer_client::PrivateCaCrlSignerClientError::Timeout,
        ));
        assert!(retryable.retryable);
        assert_eq!(retryable.code, "private_ca_crl_signer_client_timeout");
    }
}
