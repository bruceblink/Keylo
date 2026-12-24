//! Read-only ACME signer result lookup over the protected Unix boundary.

use std::{path::Path, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

use crate::{
    private_acme_signer::{
        valid_result_code, AcmeFinalizeSignerPolicy, AcmeFinalizeSignerResponse,
        AcmeFinalizeSignerStoredOutcome, RestrictedAcmeFinalizeSignerResultReader,
    },
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
    private_ca_signer_frame::{read_json_frame_with_limit, write_json_frame_with_limit},
    private_ca_signer_ipc::{verify_peer_uid, SignerIpcError},
};

const MAX_RESULT_QUERY_FRAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ResultBinding {
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ResultQueryResponseWire {
    NotFound {
        binding: ResultBinding,
    },
    Pending {
        binding: ResultBinding,
    },
    Completed {
        binding: ResultBinding,
        serial_number: String,
        certificate_sha256: String,
    },
    Rejected {
        binding: ResultBinding,
        code: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AcmeFinalizeSignerResultLookup {
    NotFound { admission_id: String, attempt: i64 },
    Pending { admission_id: String, attempt: i64 },
    Response(VerifiedAcmeFinalizeSignerResult),
}

/// A terminal response whose complete binding was checked against the query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedAcmeFinalizeSignerResult {
    binding: ResultBinding,
    response: AcmeFinalizeSignerResponse,
}

impl VerifiedAcmeFinalizeSignerResult {
    pub(crate) fn into_response_for(
        self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<AcmeFinalizeSignerResponse, SignerBoundaryError> {
        if self.binding != ResultBinding::for_policy(policy, attempt) {
            return Err(SignerBoundaryError::InvalidField(
                "acme_result_query_binding",
            ));
        }
        Ok(self.response)
    }
}

/// Build a recovery lookup after another restricted CA protocol validates the
/// same full policy binding on its wire response.
pub(crate) fn certificate_result_lookup(
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    result: Option<CertificateSignResult>,
) -> Result<AcmeFinalizeSignerResultLookup, SignerBoundaryError> {
    if attempt <= 0 {
        return Err(SignerBoundaryError::InvalidField(
            "acme_result_query_attempt",
        ));
    }
    let binding = ResultBinding::for_policy(policy, attempt);
    Ok(match result {
        None => AcmeFinalizeSignerResultLookup::NotFound {
            admission_id: binding.admission_id,
            attempt: binding.attempt,
        },
        Some(result) => {
            AcmeFinalizeSignerResultLookup::Response(VerifiedAcmeFinalizeSignerResult {
                response: AcmeFinalizeSignerResponse::Completed {
                    admission_id: binding.admission_id.clone(),
                    result,
                },
                binding,
            })
        }
    })
}

/// Serve one result query. This entry point has no signing interface.
pub async fn serve_acme_finalize_result_query_one_for_user(
    listener: &UnixListener,
    policy: &AcmeFinalizeSignerPolicy,
    reader: &dyn RestrictedAcmeFinalizeSignerResultReader,
    expected_uid: u32,
) -> Result<(), SignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    verify_peer_uid(&stream, expected_uid)?;
    let binding: ResultBinding =
        read_json_frame_with_limit(&mut stream, MAX_RESULT_QUERY_FRAME_BYTES).await?;
    if binding.attempt <= 0 || binding != ResultBinding::for_policy(policy, binding.attempt) {
        return Err(SignerIpcError::InvalidRequest(
            SignerBoundaryError::InvalidField("acme_result_query_binding"),
        ));
    }
    let stored = reader
        .read_acme_finalize_result(&binding.admission_id, binding.attempt)
        .map_err(SignerIpcError::Signer)?;
    let response = match stored {
        None => ResultQueryResponseWire::NotFound { binding },
        Some(stored) => {
            if !stored.matches_policy(policy, binding.attempt) {
                return Err(SignerIpcError::InvalidResult(
                    SignerBoundaryError::InvalidField("acme_stored_result_binding"),
                ));
            }
            match stored.into_outcome() {
                AcmeFinalizeSignerStoredOutcome::Pending => {
                    ResultQueryResponseWire::Pending { binding }
                }
                AcmeFinalizeSignerStoredOutcome::Completed(result) => {
                    ResultQueryResponseWire::Completed {
                        binding,
                        serial_number: result.serial_number().to_owned(),
                        certificate_sha256: result.certificate_sha256().to_owned(),
                    }
                }
                AcmeFinalizeSignerStoredOutcome::Rejected(code) => {
                    ResultQueryResponseWire::Rejected { binding, code }
                }
            }
        }
    };
    write_json_frame_with_limit(&mut stream, &response, MAX_RESULT_QUERY_FRAME_BYTES).await
}

/// Query the configured signer after verifying its UID. No signing request is sent.
pub(crate) async fn query_acme_finalize_result_once_for_user(
    socket_path: &Path,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<AcmeFinalizeSignerResultLookup, SignerIpcError> {
    match timeout(timeout_duration, async {
        let binding = ResultBinding::for_policy(policy, attempt);
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        write_json_frame_with_limit(&mut stream, &binding, MAX_RESULT_QUERY_FRAME_BYTES).await?;
        let response: ResultQueryResponseWire =
            read_json_frame_with_limit(&mut stream, MAX_RESULT_QUERY_FRAME_BYTES).await?;
        response.into_lookup(&binding)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

impl ResultBinding {
    fn for_policy(policy: &AcmeFinalizeSignerPolicy, attempt: i64) -> Self {
        Self {
            admission_id: policy.admission_id().to_owned(),
            attempt,
            request_sha256: policy.request_sha256().to_owned(),
            public_key_sha256: policy.public_key_sha256().to_owned(),
            policy_sha256: policy.policy_sha256(),
        }
    }
}

impl ResultQueryResponseWire {
    fn into_lookup(
        self,
        expected: &ResultBinding,
    ) -> Result<AcmeFinalizeSignerResultLookup, SignerIpcError> {
        let binding = match &self {
            Self::NotFound { binding }
            | Self::Pending { binding }
            | Self::Completed { binding, .. }
            | Self::Rejected { binding, .. } => binding,
        };
        if binding != expected {
            return Err(SignerIpcError::InvalidResult(
                SignerBoundaryError::InvalidField("acme_result_query_binding"),
            ));
        }
        match self {
            Self::NotFound { binding } => Ok(AcmeFinalizeSignerResultLookup::NotFound {
                admission_id: binding.admission_id,
                attempt: binding.attempt,
            }),
            Self::Pending { binding } => Ok(AcmeFinalizeSignerResultLookup::Pending {
                admission_id: binding.admission_id,
                attempt: binding.attempt,
            }),
            Self::Completed {
                binding,
                serial_number,
                certificate_sha256,
            } => {
                let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
                    .map_err(SignerIpcError::InvalidResult)?;
                let response = AcmeFinalizeSignerResponse::Completed {
                    admission_id: binding.admission_id.clone(),
                    result,
                };
                Ok(AcmeFinalizeSignerResultLookup::Response(
                    VerifiedAcmeFinalizeSignerResult { binding, response },
                ))
            }
            Self::Rejected { binding, code } => {
                if !valid_result_code(&code) {
                    return Err(SignerIpcError::InvalidResult(
                        SignerBoundaryError::InvalidField("acme_result_query_code"),
                    ));
                }
                let response = AcmeFinalizeSignerResponse::Rejected {
                    admission_id: binding.admission_id.clone(),
                    code,
                };
                Ok(AcmeFinalizeSignerResultLookup::Response(
                    VerifiedAcmeFinalizeSignerResult { binding, response },
                ))
            }
        }
    }
}
