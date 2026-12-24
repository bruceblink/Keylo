//! Read-only CSR source for renewal preflight over a UID-checked Unix socket.
//!
//! The caller supplies binding and policy from revalidated Keylo records.
//! The source supplies only a raw CSR and echoes the binding. Signing and
//! certificate delivery require separate checks after this preflight.

use std::{path::PathBuf, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use tokio::{net::UnixStream, time::timeout};

use crate::{
    private_ca_csr::{
        verify_csr_and_extract_extensions, CsrRequestedExtensions, VerifiedCertificateRequest,
        MAX_CSR_DER_LENGTH,
    },
    private_ca_policy::CertificateRequestPolicy,
    private_ca_signer_frame::{read_json_frame_with_limit, write_json_frame_with_limit},
    private_ca_signer_ipc::verify_peer_uid,
};

/// Maximum JSON frame size, including a base64-encoded 64 KiB CSR.
pub const MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES: usize = 96 * 1024;

/// Binding derived from the live renewal task and its source certificate.
/// The source must return this exact binding with its CSR.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalCsrSourceBinding {
    pub task_id: String,
    pub source_certificate_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub issuer_provider_id: String,
    pub profile_id: String,
    pub subject: String,
}

/// Response wire format. CSR is standard base64 DER. It must never contain a key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalCsrSourceResponse {
    pub binding: RenewalCsrSourceBinding,
    pub csr_der_base64: String,
}

/// Verified metadata returned to the caller after local policy checks.
pub struct VerifiedRenewalCsr {
    pub request: VerifiedCertificateRequest,
    pub extensions: CsrRequestedExtensions,
    der: Vec<u8>,
}

impl VerifiedRenewalCsr {
    /// Return the verified public CSR for the issuer request. It is never logged.
    pub fn der(&self) -> &[u8] {
        &self.der
    }
}

/// Failures at the read-only renewal source boundary.
#[derive(Debug)]
pub enum RenewalCsrSourceError {
    Timeout,
    Transport,
    PeerIdentity,
    Binding,
    Csr,
    Policy,
}

impl std::fmt::Display for RenewalCsrSourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Timeout => "private_ca_renewal_csr_source_timeout",
            Self::Transport => "private_ca_renewal_csr_source_transport",
            Self::PeerIdentity => "private_ca_renewal_csr_source_peer_identity",
            Self::Binding => "private_ca_renewal_csr_source_binding",
            Self::Csr => "private_ca_renewal_csr_source_csr",
            Self::Policy => "private_ca_renewal_csr_source_policy",
        })
    }
}

impl std::error::Error for RenewalCsrSourceError {}

/// Client for a configured local source. Dropping the future closes the
/// connection. The timeout covers connect, peer verification, write and read.
pub struct RenewalCsrSourceClient {
    socket: PathBuf,
    peer_uid: u32,
    timeout: Duration,
}

impl RenewalCsrSourceClient {
    pub fn new(socket: PathBuf, peer_uid: u32, timeout: Duration) -> Self {
        Self {
            socket,
            peer_uid,
            timeout,
        }
    }

    /// Fetch and verify a CSR using caller-owned policy and expected identity.
    /// No source-provided policy or verified metadata is accepted.
    pub async fn fetch(
        &self,
        binding: &RenewalCsrSourceBinding,
        policy: &CertificateRequestPolicy,
        approved_extensions: &CsrRequestedExtensions,
        expected_spiffe_uri: Option<&str>,
    ) -> Result<VerifiedRenewalCsr, RenewalCsrSourceError> {
        if binding.profile_id != policy.profile_id {
            return Err(RenewalCsrSourceError::Binding);
        }
        let response = timeout(self.timeout, self.exchange(binding))
            .await
            .map_err(|_| RenewalCsrSourceError::Timeout)??;
        verify_response(
            response,
            binding,
            policy,
            approved_extensions,
            expected_spiffe_uri,
        )
    }

    async fn exchange(
        &self,
        binding: &RenewalCsrSourceBinding,
    ) -> Result<RenewalCsrSourceResponse, RenewalCsrSourceError> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| RenewalCsrSourceError::Transport)?;
        verify_peer_uid(&stream, self.peer_uid).map_err(|_| RenewalCsrSourceError::PeerIdentity)?;
        write_json_frame_with_limit(&mut stream, binding, MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES)
            .await
            .map_err(|_| RenewalCsrSourceError::Transport)?;
        read_json_frame_with_limit(&mut stream, MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES)
            .await
            .map_err(|_| RenewalCsrSourceError::Transport)
    }
}

fn verify_response(
    response: RenewalCsrSourceResponse,
    binding: &RenewalCsrSourceBinding,
    policy: &CertificateRequestPolicy,
    approved_extensions: &CsrRequestedExtensions,
    expected_spiffe_uri: Option<&str>,
) -> Result<VerifiedRenewalCsr, RenewalCsrSourceError> {
    if response.binding != *binding {
        return Err(RenewalCsrSourceError::Binding);
    }
    let max_encoded = MAX_CSR_DER_LENGTH.div_ceil(3) * 4;
    if response.csr_der_base64.len() > max_encoded {
        return Err(RenewalCsrSourceError::Csr);
    }
    let der = STANDARD
        .decode(response.csr_der_base64)
        .map_err(|_| RenewalCsrSourceError::Csr)?;
    let (request, extensions) =
        verify_csr_and_extract_extensions(&der).map_err(|_| RenewalCsrSourceError::Csr)?;
    if request.subject() != binding.subject {
        return Err(RenewalCsrSourceError::Binding);
    }
    if extensions != *approved_extensions {
        return Err(RenewalCsrSourceError::Policy);
    }
    policy
        .validate_csr_extensions_with_expected_spiffe_uri(&extensions, expected_spiffe_uri)
        .map_err(|_| RenewalCsrSourceError::Policy)?;
    Ok(VerifiedRenewalCsr {
        request,
        extensions,
        der,
    })
}
