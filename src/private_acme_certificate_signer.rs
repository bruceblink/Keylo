//! Restricted D3-C issue and read-only artifact boundary for an independent CA process.

use sha2::{Digest, Sha256};

use crate::{
    private_acme_signer::AcmeFinalizeSignerPolicy,
    private_ca_chain::{MAX_CERTIFICATE_DER_LENGTH, MAX_CHAIN_DER_LENGTH},
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
};

const MAX_CERTIFICATE_COUNT: usize = 8;

/// Public DER chain and receipt metadata produced by one bound CA operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeFinalizeSignedArtifact {
    result: CertificateSignResult,
    chain_der_root_first: Vec<Vec<u8>>,
}

impl AcmeFinalizeSignedArtifact {
    pub fn new(
        result: CertificateSignResult,
        chain_der_root_first: Vec<Vec<u8>>,
    ) -> std::result::Result<Self, SignerBoundaryError> {
        if !(2..=MAX_CERTIFICATE_COUNT).contains(&chain_der_root_first.len())
            || chain_der_root_first
                .iter()
                .any(|der| der.is_empty() || der.len() > MAX_CERTIFICATE_DER_LENGTH)
            || chain_der_root_first.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_DER_LENGTH
        {
            return Err(SignerBoundaryError::InvalidField("acme_certificate_chain"));
        }
        let leaf = chain_der_root_first
            .last()
            .expect("certificate count checked");
        ensure_leaf_digest(&result, leaf)?;
        Ok(Self {
            result,
            chain_der_root_first,
        })
    }

    pub fn result(&self) -> &CertificateSignResult {
        &self.result
    }

    pub fn chain_der_root_first(&self) -> &[Vec<u8>] {
        &self.chain_der_root_first
    }
}

/// CA process operations are exact admission-bound issue and artifact read.
/// The CSR is public request data and is never persisted by the Keylo database.
pub trait RestrictedAcmeCertificateSigner: Send + Sync {
    fn issue(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        csr_der: &[u8],
    ) -> Result<AcmeFinalizeSignedArtifact, SignerBoundaryError>;

    /// Read a completed receipt by its admission and attempt without signing.
    fn read_issue_result(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<Option<CertificateSignResult>, SignerBoundaryError>;

    fn read_artifact(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        receipt_leaf_sha256: &str,
    ) -> Result<Option<AcmeFinalizeSignedArtifact>, SignerBoundaryError>;
}

pub(crate) fn ensure_leaf_digest(
    result: &CertificateSignResult,
    leaf_der: &[u8],
) -> std::result::Result<(), SignerBoundaryError> {
    let observed = hex::encode(Sha256::digest(leaf_der));
    if observed == result.certificate_sha256() {
        Ok(())
    } else {
        Err(SignerBoundaryError::InvalidField("acme_leaf_digest"))
    }
}
