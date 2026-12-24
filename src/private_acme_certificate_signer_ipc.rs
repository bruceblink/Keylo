//! UID-checked, bounded D3-C issue and read-only certificate artifact IPC.

use std::{path::Path, sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

use crate::{
    private_acme_certificate_signer::{
        AcmeFinalizeSignedArtifact, RestrictedAcmeCertificateSigner,
    },
    private_acme_finalize::verify_acme_finalize_csr,
    private_acme_signer::{
        valid_result_code, AcmeFinalizeSignerPolicy, AcmeFinalizeSignerRequestWire,
        AcmeFinalizeSignerResponse,
    },
    private_acme_signer_ipc::{certificate_result_lookup, AcmeFinalizeSignerResultLookup},
    private_ca_chain::{MAX_CERTIFICATE_DER_LENGTH, MAX_CHAIN_DER_LENGTH},
    private_ca_csr::MAX_CSR_DER_LENGTH,
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
    private_ca_signer_frame::{read_json_frame_with_limit, write_json_frame_with_limit},
    private_ca_signer_ipc::{verify_peer_uid, SignerIpcError},
};

/// The one issue request includes 64 KiB CSR DER and the existing bounded policy.
pub const MAX_ACME_CERTIFICATE_ISSUE_FRAME_BYTES: usize = 256 * 1024;
/// The artifact response bounds eight DER certificates plus base64 expansion.
pub const MAX_ACME_CERTIFICATE_ARTIFACT_FRAME_BYTES: usize = 256 * 1024;
const MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct IssueRequestWire {
    operation: String,
    policy: AcmeFinalizeSignerRequestWire,
    attempt: i64,
    csr_der: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum IssueResponseWire {
    Completed {
        admission_id: String,
        attempt: i64,
        policy_sha256: String,
        serial_number: String,
        certificate_sha256: String,
    },
    Rejected {
        admission_id: String,
        attempt: i64,
        policy_sha256: String,
        code: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRequestWire {
    operation: String,
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
    receipt_leaf_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ResultRequestWire {
    operation: String,
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ResultResponseWire {
    NotFound {
        binding: ResultRequestWire,
    },
    Completed {
        binding: ResultRequestWire,
        serial_number: String,
        certificate_sha256: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ArtifactResponseWire {
    NotFound {
        binding: ArtifactRequestWire,
    },
    Found {
        binding: ArtifactRequestWire,
        serial_number: String,
        certificate_sha256: String,
        chain_der: Vec<String>,
    },
}

/// Dispatch one authenticated D3-C request on the shared CA socket.
pub async fn serve_acme_certificate_request_one_for_user(
    listener: &UnixListener,
    policy: &AcmeFinalizeSignerPolicy,
    signer: Arc<dyn RestrictedAcmeCertificateSigner>,
    expected_uid: u32,
) -> Result<(), SignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    verify_peer_uid(&stream, expected_uid)?;
    let value: serde_json::Value =
        read_json_frame_with_limit(&mut stream, MAX_ACME_CERTIFICATE_ISSUE_FRAME_BYTES).await?;
    match value.get("operation").and_then(serde_json::Value::as_str) {
        Some("issue") => {
            let request = serde_json::from_value(value).map_err(|_| {
                SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField(
                    "acme_certificate_issue",
                ))
            })?;
            let response = issue_response(policy, signer.as_ref(), request)?;
            write_json_frame_with_limit(
                &mut stream,
                &response,
                MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES,
            )
            .await
        }
        Some("result") => {
            let request = serde_json::from_value(value).map_err(|_| {
                SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField(
                    "acme_certificate_result_query",
                ))
            })?;
            let response = result_response(policy, signer.as_ref(), request)?;
            write_json_frame_with_limit(
                &mut stream,
                &response,
                MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES,
            )
            .await
        }
        Some("artifact") => {
            let request = serde_json::from_value(value).map_err(|_| {
                SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField(
                    "acme_certificate_artifact",
                ))
            })?;
            let response = artifact_response(policy, signer.as_ref(), request)?;
            write_json_frame_with_limit(
                &mut stream,
                &response,
                MAX_ACME_CERTIFICATE_ARTIFACT_FRAME_BYTES,
            )
            .await
        }
        _ => Err(SignerIpcError::InvalidRequest(
            SignerBoundaryError::InvalidField("acme_certificate_operation"),
        )),
    }
}

fn issue_response(
    policy: &AcmeFinalizeSignerPolicy,
    signer: &dyn RestrictedAcmeCertificateSigner,
    request: IssueRequestWire,
) -> Result<IssueResponseWire, SignerIpcError> {
    let binding = issue_binding(policy, request.attempt);
    if request.operation != "issue" || request.attempt <= 0 {
        return Ok(rejected(&binding, "private_acme_signer_request_invalid"));
    }
    let wire_policy = policy.request_wire();
    if request.policy != wire_policy {
        return Ok(rejected(
            &binding,
            "private_acme_signer_admission_binding_mismatch",
        ));
    }
    let csr_der = URL_SAFE_NO_PAD.decode(request.csr_der).map_err(|_| {
        SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField("csr_der"))
    })?;
    if csr_der.is_empty() || csr_der.len() > MAX_CSR_DER_LENGTH {
        return Ok(rejected(&binding, "private_acme_signer_csr_size_invalid"));
    }
    let verified = match verify_acme_finalize_csr(&csr_der) {
        Ok(verified) => verified,
        Err(_) => return Ok(rejected(&binding, "private_acme_signer_csr_invalid")),
    };
    if verified.request().request_sha256() != policy.request_sha256()
        || verified.request().public_key_sha256() != policy.public_key_sha256()
        || verified.request().subject() != policy.subject()
        || verified.verify_order_names(&policy.dns_names()).is_err()
        || verified.effective_eku() != policy.effective_eku()
        || verified.effective_key_usage() != policy.effective_key_usage()
        || requested_san_critical(&verified) != Some(policy.dns_san_critical())
    {
        return Ok(rejected(
            &binding,
            "private_acme_signer_csr_policy_mismatch",
        ));
    }
    let artifact = signer
        .issue(policy, request.attempt, &csr_der)
        .map_err(SignerIpcError::Signer)?;
    Ok(IssueResponseWire::Completed {
        admission_id: binding.admission_id,
        attempt: binding.attempt,
        policy_sha256: binding.policy_sha256,
        serial_number: artifact.result().serial_number().to_owned(),
        certificate_sha256: artifact.result().certificate_sha256().to_owned(),
    })
}

fn result_response(
    policy: &AcmeFinalizeSignerPolicy,
    signer: &dyn RestrictedAcmeCertificateSigner,
    request: ResultRequestWire,
) -> Result<ResultResponseWire, SignerIpcError> {
    let expected = result_binding(policy, request.attempt);
    if request != expected || request.attempt <= 0 {
        return Err(SignerIpcError::InvalidRequest(
            SignerBoundaryError::InvalidField("acme_certificate_result_binding"),
        ));
    }
    let result = signer
        .read_issue_result(policy, request.attempt)
        .map_err(SignerIpcError::Signer)?;
    Ok(match result {
        Some(result) => ResultResponseWire::Completed {
            binding: request,
            serial_number: result.serial_number().to_owned(),
            certificate_sha256: result.certificate_sha256().to_owned(),
        },
        None => ResultResponseWire::NotFound { binding: request },
    })
}

fn artifact_response(
    policy: &AcmeFinalizeSignerPolicy,
    signer: &dyn RestrictedAcmeCertificateSigner,
    request: ArtifactRequestWire,
) -> Result<ArtifactResponseWire, SignerIpcError> {
    let expected = artifact_binding(policy, request.attempt, &request.receipt_leaf_sha256);
    if request != expected || request.attempt <= 0 {
        return Err(SignerIpcError::InvalidRequest(
            SignerBoundaryError::InvalidField("acme_certificate_artifact_binding"),
        ));
    }
    match signer
        .read_artifact(policy, request.attempt, &request.receipt_leaf_sha256)
        .map_err(SignerIpcError::Signer)?
    {
        None => Ok(ArtifactResponseWire::NotFound { binding: request }),
        Some(artifact) => {
            ensure_artifact_matches(&artifact, &request)?;
            Ok(ArtifactResponseWire::Found {
                binding: request,
                serial_number: artifact.result().serial_number().to_owned(),
                certificate_sha256: artifact.result().certificate_sha256().to_owned(),
                chain_der: artifact
                    .chain_der_root_first()
                    .iter()
                    .map(|der| URL_SAFE_NO_PAD.encode(der))
                    .collect(),
            })
        }
    }
}

/// Send the one signing operation after authenticating the CA process UID.
pub(crate) async fn issue_acme_certificate_once_for_user(
    socket_path: &Path,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    csr_der: &[u8],
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<AcmeFinalizeSignerResponse, SignerIpcError> {
    if csr_der.is_empty() || csr_der.len() > MAX_CSR_DER_LENGTH || attempt <= 0 {
        return Err(SignerIpcError::InvalidRequest(
            SignerBoundaryError::InvalidField("acme_certificate_issue"),
        ));
    }
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        let request = IssueRequestWire {
            operation: "issue".to_owned(),
            policy: policy.request_wire(),
            attempt,
            csr_der: URL_SAFE_NO_PAD.encode(csr_der),
        };
        write_json_frame_with_limit(
            &mut stream,
            &request,
            MAX_ACME_CERTIFICATE_ISSUE_FRAME_BYTES,
        )
        .await?;
        let response: IssueResponseWire =
            read_json_frame_with_limit(&mut stream, MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES)
                .await?;
        issue_response_to_result(response, policy, attempt)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

/// Query the completed receipt without sending another signing request.
pub(crate) async fn query_acme_certificate_result_once_for_user(
    socket_path: &Path,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<AcmeFinalizeSignerResultLookup, SignerIpcError> {
    let binding = result_binding(policy, attempt);
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        write_json_frame_with_limit(
            &mut stream,
            &binding,
            MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES,
        )
        .await?;
        let response: ResultResponseWire =
            read_json_frame_with_limit(&mut stream, MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES)
                .await?;
        result_response_to_lookup(response, &binding, policy)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

/// Query only the public chain for an already verified signer receipt.
pub(crate) async fn query_acme_certificate_artifact_once_for_user(
    socket_path: &Path,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    receipt_leaf_sha256: &str,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<Option<AcmeFinalizeSignedArtifact>, SignerIpcError> {
    let binding = artifact_binding(policy, attempt, receipt_leaf_sha256);
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        write_json_frame_with_limit(
            &mut stream,
            &binding,
            MAX_ACME_CERTIFICATE_BINDING_FRAME_BYTES,
        )
        .await?;
        let response: ArtifactResponseWire =
            read_json_frame_with_limit(&mut stream, MAX_ACME_CERTIFICATE_ARTIFACT_FRAME_BYTES)
                .await?;
        artifact_response_to_result(response, &binding)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

fn issue_binding(policy: &AcmeFinalizeSignerPolicy, attempt: i64) -> ArtifactRequestWire {
    artifact_binding(policy, attempt, &"00".repeat(32))
}

fn artifact_binding(
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
    receipt_leaf_sha256: &str,
) -> ArtifactRequestWire {
    ArtifactRequestWire {
        operation: "artifact".to_owned(),
        admission_id: policy.admission_id().to_owned(),
        attempt,
        request_sha256: policy.request_sha256().to_owned(),
        public_key_sha256: policy.public_key_sha256().to_owned(),
        policy_sha256: policy.policy_sha256(),
        receipt_leaf_sha256: receipt_leaf_sha256.to_owned(),
    }
}

fn result_binding(policy: &AcmeFinalizeSignerPolicy, attempt: i64) -> ResultRequestWire {
    ResultRequestWire {
        operation: "result".to_owned(),
        admission_id: policy.admission_id().to_owned(),
        attempt,
        request_sha256: policy.request_sha256().to_owned(),
        public_key_sha256: policy.public_key_sha256().to_owned(),
        policy_sha256: policy.policy_sha256(),
    }
}

fn result_response_to_lookup(
    response: ResultResponseWire,
    expected: &ResultRequestWire,
    policy: &AcmeFinalizeSignerPolicy,
) -> Result<AcmeFinalizeSignerResultLookup, SignerIpcError> {
    match response {
        ResultResponseWire::NotFound { binding } if binding == *expected => {
            certificate_result_lookup(policy, expected.attempt, None)
                .map_err(SignerIpcError::InvalidResult)
        }
        ResultResponseWire::Completed {
            binding,
            serial_number,
            certificate_sha256,
        } if binding == *expected => {
            let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
                .map_err(SignerIpcError::InvalidResult)?;
            certificate_result_lookup(policy, expected.attempt, Some(result))
                .map_err(SignerIpcError::InvalidResult)
        }
        _ => Err(SignerIpcError::InvalidResult(
            SignerBoundaryError::InvalidField("acme_certificate_result_binding"),
        )),
    }
}

fn rejected(binding: &ArtifactRequestWire, code: &str) -> IssueResponseWire {
    IssueResponseWire::Rejected {
        admission_id: binding.admission_id.clone(),
        attempt: binding.attempt,
        policy_sha256: binding.policy_sha256.clone(),
        code: code.to_owned(),
    }
}

fn requested_san_critical(
    csr: &crate::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Option<bool> {
    csr.requested_extensions()
        .extensions()
        .iter()
        .find(|extension| extension.oid() == "2.5.29.17")
        .map(|extension| extension.critical())
}

fn issue_response_to_result(
    response: IssueResponseWire,
    policy: &AcmeFinalizeSignerPolicy,
    attempt: i64,
) -> Result<AcmeFinalizeSignerResponse, SignerIpcError> {
    let expected = issue_binding(policy, attempt);
    match response {
        IssueResponseWire::Completed {
            admission_id,
            attempt: actual_attempt,
            policy_sha256,
            serial_number,
            certificate_sha256,
        } if admission_id == expected.admission_id
            && actual_attempt == expected.attempt
            && policy_sha256 == expected.policy_sha256 =>
        {
            let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
                .map_err(SignerIpcError::InvalidResult)?;
            Ok(AcmeFinalizeSignerResponse::Completed {
                admission_id,
                result,
            })
        }
        IssueResponseWire::Rejected {
            admission_id,
            attempt: actual_attempt,
            policy_sha256,
            code,
        } if admission_id == expected.admission_id
            && actual_attempt == expected.attempt
            && policy_sha256 == expected.policy_sha256
            && valid_result_code(&code) =>
        {
            Ok(AcmeFinalizeSignerResponse::Rejected { admission_id, code })
        }
        _ => Err(SignerIpcError::InvalidResult(
            SignerBoundaryError::InvalidField("acme_certificate_issue_receipt"),
        )),
    }
}

fn artifact_response_to_result(
    response: ArtifactResponseWire,
    expected: &ArtifactRequestWire,
) -> Result<Option<AcmeFinalizeSignedArtifact>, SignerIpcError> {
    match response {
        ArtifactResponseWire::NotFound { binding } if binding == *expected => Ok(None),
        ArtifactResponseWire::Found {
            binding,
            serial_number,
            certificate_sha256,
            chain_der,
        } if binding == *expected => {
            if !(2..=8).contains(&chain_der.len()) {
                return Err(SignerIpcError::InvalidResult(
                    SignerBoundaryError::InvalidField("acme_certificate_chain_length"),
                ));
            }
            let mut total = 0_usize;
            let mut decoded = Vec::with_capacity(chain_der.len());
            for certificate in chain_der {
                let der = URL_SAFE_NO_PAD.decode(certificate).map_err(|_| {
                    SignerIpcError::InvalidResult(SignerBoundaryError::InvalidField(
                        "acme_certificate_der_encoding",
                    ))
                })?;
                if der.is_empty() || der.len() > MAX_CERTIFICATE_DER_LENGTH {
                    return Err(SignerIpcError::InvalidResult(
                        SignerBoundaryError::InvalidField("acme_certificate_der_size"),
                    ));
                }
                total = total.checked_add(der.len()).ok_or({
                    SignerIpcError::InvalidResult(SignerBoundaryError::InvalidField(
                        "acme_certificate_chain_size",
                    ))
                })?;
                decoded.push(der);
            }
            if total > MAX_CHAIN_DER_LENGTH {
                return Err(SignerIpcError::InvalidResult(
                    SignerBoundaryError::InvalidField("acme_certificate_chain_size"),
                ));
            }
            let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
                .map_err(SignerIpcError::InvalidResult)?;
            let artifact = AcmeFinalizeSignedArtifact::new(result, decoded)
                .map_err(SignerIpcError::InvalidResult)?;
            ensure_artifact_matches(&artifact, expected)?;
            Ok(Some(artifact))
        }
        _ => Err(SignerIpcError::InvalidResult(
            SignerBoundaryError::InvalidField("acme_certificate_artifact_binding"),
        )),
    }
}

fn ensure_artifact_matches(
    artifact: &AcmeFinalizeSignedArtifact,
    expected: &ArtifactRequestWire,
) -> Result<(), SignerIpcError> {
    if artifact.result().certificate_sha256() != expected.receipt_leaf_sha256 {
        return Err(SignerIpcError::InvalidResult(
            SignerBoundaryError::InvalidField("acme_certificate_artifact_receipt"),
        ));
    }
    Ok(())
}
