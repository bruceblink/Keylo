//! Explicit ACME admission wire over the existing protected Unix framing.

use std::{sync::Arc, time::Duration};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use serde::{Deserialize, Serialize};

use crate::{
    private_acme_signer::{
        valid_result_code, AcmeFinalizeSignerPolicy, AcmeFinalizeSignerRequestWire,
        AcmeFinalizeSignerResponse, RestrictedAcmeFinalizeSigner,
    },
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
    private_ca_signer_frame::{read_json_frame_with_limit, write_json_frame_with_limit},
    private_ca_signer_ipc::{verify_peer_uid, SignerIpcError},
};

#[path = "private_acme_signer_result_ipc.rs"]
mod result_query;
pub use result_query::serve_acme_finalize_result_query_one_for_user;
pub(crate) use result_query::{
    certificate_result_lookup, query_acme_finalize_result_once_for_user,
    AcmeFinalizeSignerResultLookup, VerifiedAcmeFinalizeSignerResult,
};

/// The largest serialized admission request allowed by the order schema.
/// The bound covers 100 names at 253 bytes each, 100 grant IDs at 255 bytes
/// each with JSON escaping, request metadata, and a 512-byte subject.
pub const MAX_ACME_SIGNER_FRAME_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum AcmeFinalizeSignerResponseWire {
    Completed {
        admission_id: String,
        serial_number: String,
        certificate_sha256: String,
    },
    Rejected {
        admission_id: String,
        code: String,
    },
}

/// Accept one request from the configured Keylo UID and check it against the
/// exact admission policy loaded by this signer process.
#[cfg(unix)]
pub async fn serve_acme_finalize_one_for_user(
    listener: &UnixListener,
    policy: &AcmeFinalizeSignerPolicy,
    signer: Arc<dyn RestrictedAcmeFinalizeSigner>,
    expected_uid: u32,
) -> Result<(), SignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    verify_peer_uid(&stream, expected_uid)?;
    serve_acme_finalize_stream(&mut stream, policy, signer).await
}

async fn serve_acme_finalize_stream(
    stream: &mut UnixStream,
    policy: &AcmeFinalizeSignerPolicy,
    signer: Arc<dyn RestrictedAcmeFinalizeSigner>,
) -> Result<(), SignerIpcError> {
    let wire: AcmeFinalizeSignerRequestWire =
        read_json_frame_with_limit(stream, MAX_ACME_SIGNER_FRAME_BYTES).await?;
    let request = wire.into_request().map_err(|_| {
        SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField("acme_finalize"))
    })?;
    let response = if !policy.accepts(&request) {
        AcmeFinalizeSignerResponseWire::Rejected {
            admission_id: request.admission_id().to_owned(),
            code: "private_acme_signer_admission_binding_mismatch".to_owned(),
        }
    } else {
        let result = signer
            .sign_acme_finalize(&request)
            .map_err(SignerIpcError::Signer)?;
        AcmeFinalizeSignerResponseWire::Completed {
            admission_id: request.admission_id().to_owned(),
            serial_number: result.serial_number().to_owned(),
            certificate_sha256: result.certificate_sha256().to_owned(),
        }
    };
    write_json_frame_with_limit(stream, &response, MAX_ACME_SIGNER_FRAME_BYTES).await
}

/// Send one ACME request after checking the server's effective UID before any
/// request bytes are written. A response is bound to the same admission ID.
#[cfg(unix)]
pub(crate) async fn sign_acme_finalize_once_with_timeout_for_user(
    socket_path: &std::path::Path,
    policy: &AcmeFinalizeSignerPolicy,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<AcmeFinalizeSignerResponse, SignerIpcError> {
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        let wire = policy.request_wire();
        write_json_frame_with_limit(&mut stream, &wire, MAX_ACME_SIGNER_FRAME_BYTES).await?;
        let response: AcmeFinalizeSignerResponseWire =
            read_json_frame_with_limit(&mut stream, MAX_ACME_SIGNER_FRAME_BYTES).await?;
        response.into_response(policy.admission_id())
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

impl AcmeFinalizeSignerResponseWire {
    fn into_response(
        self,
        expected_admission_id: &str,
    ) -> Result<AcmeFinalizeSignerResponse, SignerIpcError> {
        match self {
            Self::Completed {
                admission_id,
                serial_number,
                certificate_sha256,
            } => {
                validate_response_id(&admission_id, expected_admission_id)?;
                let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
                    .map_err(SignerIpcError::InvalidResult)?;
                Ok(AcmeFinalizeSignerResponse::Completed {
                    admission_id,
                    result,
                })
            }
            Self::Rejected { admission_id, code } => {
                validate_response_id(&admission_id, expected_admission_id)?;
                if !valid_result_code(&code) {
                    return Err(SignerIpcError::InvalidResult(
                        SignerBoundaryError::InvalidField("response_code"),
                    ));
                }
                Ok(AcmeFinalizeSignerResponse::Rejected { admission_id, code })
            }
        }
    }
}

fn validate_response_id(admission_id: &str, expected: &str) -> Result<(), SignerIpcError> {
    if admission_id != expected {
        return Err(SignerIpcError::InvalidResult(
            SignerBoundaryError::InvalidField("admission_id"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_acme_signer::{AcmeFinalizeSignerRequestWire, AcmeSignerAuthorizedNameWire};

    #[test]
    fn largest_schema_bounded_acme_name_set_fits_its_own_frame_limit() {
        let names = (0..100)
            .map(|index| AcmeSignerAuthorizedNameWire {
                dns_name: max_dns_name(index),
                grant_id: format!("{index:03}{}", "\\".repeat(252)),
            })
            .collect();
        let request = AcmeFinalizeSignerRequestWire {
            admission_id: padded_identifier(1),
            tenant_id: Some(padded_identifier(2)),
            organization_id: Some(padded_identifier(3)),
            trust_domain_id: padded_identifier(4),
            account_id: padded_identifier(5),
            order_id: padded_identifier(6),
            profile_id: padded_identifier(7),
            profile_version: 1,
            issuer_provider_id: padded_identifier(8),
            request_sha256: "ab".repeat(32),
            public_key_sha256: "cd".repeat(32),
            subject: "\\".repeat(512),
            names,
            dns_san_critical: true,
            effective_eku: vec!["serverauth".to_owned()],
            effective_key_usage: vec!["digitalsignature".to_owned()],
        };
        let encoded = serde_json::to_vec(&request).expect("wire request must serialize");
        assert!(encoded.len() <= MAX_ACME_SIGNER_FRAME_BYTES);
    }

    fn padded_identifier(seed: u8) -> String {
        format!("{}{}", (b'a' + seed) as char, "\\".repeat(254))
    }

    fn max_dns_name(index: usize) -> String {
        format!(
            "{}.{}.{}.{:02}{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            index,
            "d".repeat(59)
        )
    }
}
