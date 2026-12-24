//! Durable call state for one admission-bound ACME signer request.

use crate::{
    models::{PrivateAcmeFinalizeAdmission, PrivateAcmeOrder},
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::{AcmeFinalizeSignerPolicy, AcmeFinalizeSignerResponse},
    private_ca_signer::CertificateSignResult,
};
use anyhow::{ensure, Result};
use sqlx::{FromRow, PgPool, Postgres, Transaction};

#[cfg(unix)]
use crate::private_acme_signer_ipc::VerifiedAcmeFinalizeSignerResult;

use super::{
    private_acme_finalize::{
        ensure_write_window, find_admission, validate_live_preflight_in_transaction,
        validate_replay,
    },
    private_ca,
};

const CALL_COLUMNS: &str = "admission_id, tenant_id, organization_id, trust_domain_id, account_id,
    order_id, status, attempt, error_code, serial_number, certificate_sha256";

/// Result of atomically claiming the call slot or reading its saved result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PrivateAcmeSignerCallClaim {
    Start {
        policy: Box<AcmeFinalizeSignerPolicy>,
        attempt: i64,
    },
    Existing(PrivateAcmeSignerCallState),
}

/// A committed snapshot for a read-only signer result query.
#[cfg(unix)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PrivateAcmeSignerRecoveryClaim {
    Query {
        policy: Box<AcmeFinalizeSignerPolicy>,
        attempt: i64,
    },
    Existing(PrivateAcmeSignerCallState),
}

/// Persisted state for the admission's one call slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PrivateAcmeSignerCallState {
    InFlight {
        admission_id: String,
        attempt: i64,
    },
    NotSent {
        admission_id: String,
        attempt: i64,
        error_code: String,
    },
    OutcomeUnknown {
        admission_id: String,
        attempt: i64,
        error_code: String,
    },
    Completed {
        admission_id: String,
        attempt: i64,
        result: CertificateSignResult,
    },
    Rejected {
        admission_id: String,
        attempt: i64,
        code: String,
    },
}

/// One terminal result from the protected one-shot IPC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PrivateAcmeSignerCallOutcome {
    NotSent(String),
    OutcomeUnknown(String),
    Response(AcmeFinalizeSignerResponse),
}

#[derive(Clone, Debug, FromRow)]
struct CallStateRow {
    admission_id: String,
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    status: String,
    attempt: i64,
    error_code: Option<String>,
    serial_number: Option<String>,
    certificate_sha256: Option<String>,
}

/// Recheck all live issuance scope and atomically claim one signer attempt.
/// The transaction commits before the caller opens the signer socket.
pub(crate) async fn claim_private_acme_signer_call(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeSignerCallClaim> {
    let mut transaction = private_ca::global_transaction(pool).await?;
    let preflight = validate_live_preflight_in_transaction(
        &mut transaction,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await?;
    let admission = find_admission(&mut transaction, &preflight.order.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_finalize_admission_not_found"))?;
    validate_replay(&admission, &preflight)?;
    ensure_write_window(&mut transaction, &preflight.order).await?;

    let existing = find_call_for_update(&mut transaction, &admission.id).await?;
    let claim = match existing {
        Some(row) => claim_existing(&mut transaction, row, &admission, &preflight).await?,
        None => claim_new(&mut transaction, &admission, &preflight).await?,
    };
    transaction.commit().await?;
    Ok(claim)
}

/// Recheck the live order and admission, then release all locks before querying
/// the signer. This operation never creates or reclaims a signing attempt.
#[cfg(unix)]
pub(crate) async fn prepare_private_acme_signer_result_query(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<PrivateAcmeSignerRecoveryClaim> {
    let mut transaction = private_ca::global_transaction(pool).await?;
    let preflight = validate_live_preflight_in_transaction(
        &mut transaction,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await?;
    let admission = find_admission(&mut transaction, &preflight.order.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_finalize_admission_not_found"))?;
    validate_replay(&admission, &preflight)?;
    ensure_write_window(&mut transaction, &preflight.order).await?;
    let row = find_call_for_update(&mut transaction, &admission.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_signer_call_not_found"))?;
    ensure_call_scope(&row, &admission, &preflight.order)?;
    let claim = if matches!(row.status.as_str(), "in_flight" | "outcome_unknown") {
        let policy = AcmeFinalizeSignerPolicy::from_verified_admission(
            &admission,
            &preflight.order,
            &preflight.names,
            &preflight.csr,
        )?;
        PrivateAcmeSignerRecoveryClaim::Query {
            policy: Box::new(policy),
            attempt: row.attempt,
        }
    } else {
        PrivateAcmeSignerRecoveryClaim::Existing(row.into_state()?)
    };
    transaction.commit().await?;
    Ok(claim)
}

async fn claim_existing(
    transaction: &mut Transaction<'_, Postgres>,
    row: CallStateRow,
    admission: &PrivateAcmeFinalizeAdmission,
    preflight: &super::private_acme_finalize::PrivateAcmeFinalizePreflight,
) -> Result<PrivateAcmeSignerCallClaim> {
    ensure_call_scope(&row, admission, &preflight.order)?;
    if row.status != "not_sent" {
        return Ok(PrivateAcmeSignerCallClaim::Existing(row.into_state()?));
    }

    let query = format!(
        "UPDATE private_acme_signer_calls
         SET status = 'in_flight', attempt = attempt + 1, error_code = NULL,
             updated_at = clock_timestamp() AT TIME ZONE 'UTC'
         WHERE admission_id = $1 AND status = 'not_sent'
         RETURNING {CALL_COLUMNS}"
    );
    let claimed = sqlx::query_as::<_, CallStateRow>(sqlx::AssertSqlSafe(query))
        .bind(&admission.id)
        .fetch_one(&mut **transaction)
        .await?;
    ensure_call_scope(&claimed, admission, &preflight.order)?;
    let policy = AcmeFinalizeSignerPolicy::from_verified_admission(
        admission,
        &preflight.order,
        &preflight.names,
        &preflight.csr,
    )?;
    Ok(PrivateAcmeSignerCallClaim::Start {
        policy: Box::new(policy),
        attempt: claimed.attempt,
    })
}

async fn claim_new(
    transaction: &mut Transaction<'_, Postgres>,
    admission: &PrivateAcmeFinalizeAdmission,
    preflight: &super::private_acme_finalize::PrivateAcmeFinalizePreflight,
) -> Result<PrivateAcmeSignerCallClaim> {
    let order = &preflight.order;
    let query = format!(
        "INSERT INTO private_acme_signer_calls
         (admission_id, tenant_id, organization_id, trust_domain_id, account_id, order_id,
          status, attempt)
         VALUES ($1, $2, $3, $4, $5, $6, 'in_flight', 1)
         RETURNING {CALL_COLUMNS}"
    );
    let row = sqlx::query_as::<_, CallStateRow>(sqlx::AssertSqlSafe(query))
        .bind(&admission.id)
        .bind(&order.tenant_id)
        .bind(&order.organization_id)
        .bind(&order.trust_domain_id)
        .bind(&order.account_id)
        .bind(&order.id)
        .fetch_one(&mut **transaction)
        .await?;
    ensure_call_scope(&row, admission, order)?;
    let policy = AcmeFinalizeSignerPolicy::from_verified_admission(
        admission,
        order,
        &preflight.names,
        &preflight.csr,
    )?;
    Ok(PrivateAcmeSignerCallClaim::Start {
        policy: Box::new(policy),
        attempt: row.attempt,
    })
}

/// Persist one result for the claimed generation. A commit error may mean a
/// rollback or a lost acknowledgement, so callers must query before retrying.
pub(crate) async fn finish_private_acme_signer_call(
    pool: &PgPool,
    admission_id: &str,
    attempt: i64,
    outcome: PrivateAcmeSignerCallOutcome,
) -> Result<PrivateAcmeSignerCallState> {
    let (status, error_code, serial_number, certificate_sha256) = match outcome {
        PrivateAcmeSignerCallOutcome::NotSent(error_code) => {
            ("not_sent", Some(error_code), None, None)
        }
        PrivateAcmeSignerCallOutcome::OutcomeUnknown(error_code) => {
            ("outcome_unknown", Some(error_code), None, None)
        }
        PrivateAcmeSignerCallOutcome::Response(response) => match response {
            AcmeFinalizeSignerResponse::Completed {
                admission_id: response_id,
                result,
            } => {
                ensure!(
                    response_id == admission_id,
                    "signer response admission mismatch"
                );
                (
                    "completed",
                    None,
                    Some(result.serial_number().to_owned()),
                    Some(result.certificate_sha256().to_owned()),
                )
            }
            AcmeFinalizeSignerResponse::Rejected {
                admission_id: response_id,
                code,
            } => {
                ensure!(
                    response_id == admission_id,
                    "signer response admission mismatch"
                );
                ("rejected", Some(code), None, None)
            }
        },
    };
    let mut transaction = private_ca::global_transaction(pool).await?;
    let query = format!(
        "UPDATE private_acme_signer_calls
         SET status = $3, error_code = $4, serial_number = $5, certificate_sha256 = $6,
             updated_at = clock_timestamp() AT TIME ZONE 'UTC'
         WHERE admission_id = $1 AND attempt = $2 AND status = 'in_flight'
         RETURNING {CALL_COLUMNS}"
    );
    let row = sqlx::query_as::<_, CallStateRow>(sqlx::AssertSqlSafe(query))
        .bind(admission_id)
        .bind(attempt)
        .bind(status)
        .bind(error_code)
        .bind(serial_number)
        .bind(certificate_sha256)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_signer_call_attempt_changed"))?;
    let result = row.into_state()?;
    transaction.commit().await?;
    Ok(result)
}

/// Save a verified lookup result only if the same attempt is still unresolved.
/// Concurrent recovery may already have saved the identical result.
#[cfg(unix)]
pub(crate) async fn record_private_acme_signer_recovery(
    pool: &PgPool,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    verified: VerifiedAcmeFinalizeSignerResult,
) -> Result<PrivateAcmeSignerCallState> {
    let admission_id = policy.admission_id();
    let response = verified.into_response_for(policy, attempt)?;
    ensure!(
        response.admission_id() == admission_id,
        "signer response admission mismatch"
    );
    let (status, code, serial, digest) = match &response {
        AcmeFinalizeSignerResponse::Completed { result, .. } => (
            "completed",
            None,
            Some(result.serial_number()),
            Some(result.certificate_sha256()),
        ),
        AcmeFinalizeSignerResponse::Rejected { code, .. } => {
            ("rejected", Some(code.as_str()), None, None)
        }
    };
    let mut transaction = private_ca::global_transaction(pool).await?;
    let query = format!(
        "UPDATE private_acme_signer_calls
         SET status = $3, error_code = $4, serial_number = $5, certificate_sha256 = $6,
             updated_at = clock_timestamp() AT TIME ZONE 'UTC'
         WHERE admission_id = $1 AND attempt = $2 AND status IN ('in_flight', 'outcome_unknown')
         RETURNING {CALL_COLUMNS}"
    );
    let updated = sqlx::query_as::<_, CallStateRow>(sqlx::AssertSqlSafe(query))
        .bind(admission_id)
        .bind(attempt)
        .bind(status)
        .bind(code)
        .bind(serial)
        .bind(digest)
        .fetch_optional(&mut *transaction)
        .await?;
    let state = match updated {
        Some(row) => row.into_state()?,
        None => {
            let row = find_call_for_update(&mut transaction, admission_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("private_acme_signer_call_not_found"))?;
            let state = row.into_state()?;
            ensure!(
                state_matches_response(&state, attempt, &response),
                "private_acme_signer_recovery_state_conflict"
            );
            state
        }
    };
    transaction.commit().await?;
    Ok(state)
}

#[cfg(unix)]
fn state_matches_response(
    state: &PrivateAcmeSignerCallState,
    attempt: i64,
    response: &AcmeFinalizeSignerResponse,
) -> bool {
    match (state, response) {
        (
            PrivateAcmeSignerCallState::Completed {
                admission_id,
                attempt: saved_attempt,
                result,
            },
            AcmeFinalizeSignerResponse::Completed {
                admission_id: response_id,
                result: response_result,
            },
        ) => admission_id == response_id && *saved_attempt == attempt && result == response_result,
        (
            PrivateAcmeSignerCallState::Rejected {
                admission_id,
                attempt: saved_attempt,
                code,
            },
            AcmeFinalizeSignerResponse::Rejected {
                admission_id: response_id,
                code: response_code,
            },
        ) => admission_id == response_id && *saved_attempt == attempt && code == response_code,
        _ => false,
    }
}

async fn find_call_for_update(
    transaction: &mut Transaction<'_, Postgres>,
    admission_id: &str,
) -> Result<Option<CallStateRow>> {
    let query = format!(
        "SELECT {CALL_COLUMNS} FROM private_acme_signer_calls
         WHERE admission_id = $1 FOR UPDATE"
    );
    Ok(
        sqlx::query_as::<_, CallStateRow>(sqlx::AssertSqlSafe(query))
            .bind(admission_id)
            .fetch_optional(&mut **transaction)
            .await?,
    )
}

fn ensure_call_scope(
    row: &CallStateRow,
    admission: &PrivateAcmeFinalizeAdmission,
    order: &PrivateAcmeOrder,
) -> Result<()> {
    ensure!(
        row.admission_id == admission.id
            && admission.order_id == order.id
            && admission.account_id == order.account_id
            && admission.trust_domain_id == order.trust_domain_id
            && row.tenant_id == admission.tenant_id
            && row.organization_id == admission.organization_id
            && row.trust_domain_id == admission.trust_domain_id
            && row.account_id == admission.account_id
            && row.order_id == admission.order_id,
        "private_acme_signer_call_scope_mismatch"
    );
    Ok(())
}

impl CallStateRow {
    fn into_state(self) -> Result<PrivateAcmeSignerCallState> {
        match self.status.as_str() {
            "in_flight" => Ok(PrivateAcmeSignerCallState::InFlight {
                admission_id: self.admission_id,
                attempt: self.attempt,
            }),
            "not_sent" => Ok(PrivateAcmeSignerCallState::NotSent {
                admission_id: self.admission_id,
                attempt: self.attempt,
                error_code: required_text(self.error_code)?,
            }),
            "outcome_unknown" => Ok(PrivateAcmeSignerCallState::OutcomeUnknown {
                admission_id: self.admission_id,
                attempt: self.attempt,
                error_code: required_text(self.error_code)?,
            }),
            "completed" => {
                let result = CertificateSignResult::new(
                    &required_text(self.serial_number)?,
                    &required_text(self.certificate_sha256)?,
                )?;
                Ok(PrivateAcmeSignerCallState::Completed {
                    admission_id: self.admission_id,
                    attempt: self.attempt,
                    result,
                })
            }
            "rejected" => Ok(PrivateAcmeSignerCallState::Rejected {
                admission_id: self.admission_id,
                attempt: self.attempt,
                code: required_text(self.error_code)?,
            }),
            _ => anyhow::bail!("private_acme_signer_call_state_invalid"),
        }
    }
}

fn required_text(value: Option<String>) -> Result<String> {
    value.ok_or_else(|| anyhow::anyhow!("private_acme_signer_call_state_field_missing"))
}
