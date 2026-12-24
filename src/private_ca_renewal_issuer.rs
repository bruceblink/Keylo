//! Protected, versioned renewal issuance and read-only result recovery.
//!
//! A configured issuer validates the complete binding and CSR before signing.
//! A durable claim remains unresolved after any ambiguous signing failure.

use std::{path::PathBuf, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    db::private_ca_renewal_signer_call::RenewalSignerCallIdentity,
    private_ca_csr::{verify_csr_and_extract_extensions, VerifiedCertificateRequest},
    private_ca_policy::CertificateRequestPolicy,
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
};

#[path = "private_ca_renewal_issuer/ipc.rs"]
mod ipc;
#[path = "private_ca_renewal_issuer/store.rs"]
mod store;

pub use ipc::serve_renewal_issuer_one_for_user;
pub use store::DurableRenewalIssuer;

/// Hash the server-owned policy using a length-prefixed, versioned encoding.
pub fn renewal_issuer_policy_sha256(
    policy: &CertificateRequestPolicy,
    expected_spiffe_uri: Option<&str>,
    validity_seconds: u64,
) -> String {
    let mut hash = Sha256::new();
    for field in [
        "keylo-renewal-policy-v1",
        &policy.trust_domain,
        &policy.profile_id,
        policy.profile_type.as_str(),
        &policy.max_validity_seconds.to_string(),
        if policy.allow_wildcard {
            "true"
        } else {
            "false"
        },
        if expected_spiffe_uri.is_some() {
            "present"
        } else {
            "absent"
        },
        expected_spiffe_uri.unwrap_or_default(),
        &validity_seconds.to_string(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hex::encode(hash.finalize())
}

/// Independently configured policy for one immutable renewal claim.
#[derive(Clone, Debug)]
pub struct RenewalIssuerPolicy {
    identity: RenewalSignerCallIdentity,
    policy: CertificateRequestPolicy,
    expected_spiffe_uri: Option<String>,
    validity_seconds: u64,
}

/// Resolve a request against issuer-owned configuration after peer authentication.
pub trait RenewalIssuerPolicyResolver: Send + Sync {
    fn resolve(
        &self,
        identity: RenewalSignerCallIdentity,
    ) -> Result<RenewalIssuerPolicy, SignerBoundaryError>;
}

/// Issuer-owned scope and profile constraints for dynamically arriving orders.
/// The authenticated Keylo peer supplies order and source IDs and the CSR digest.
pub struct RenewalIssuerConfiguration {
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub issuer_provider_id: String,
    pub trusted_root_sha256: String,
    pub policy: CertificateRequestPolicy,
    pub expected_spiffe_uri: Option<String>,
    pub validity_seconds: u64,
}

impl RenewalIssuerPolicyResolver for RenewalIssuerConfiguration {
    fn resolve(
        &self,
        identity: RenewalSignerCallIdentity,
    ) -> Result<RenewalIssuerPolicy, SignerBoundaryError> {
        if identity.tenant_id != self.tenant_id
            || identity.organization_id != self.organization_id
            || identity.trust_domain_id != self.trust_domain_id
            || identity.issuer_provider_id != self.issuer_provider_id
            || identity.trusted_root_sha256 != self.trusted_root_sha256
        {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_scope"));
        }
        RenewalIssuerPolicy::new(
            identity,
            self.policy.clone(),
            self.expected_spiffe_uri.clone(),
            self.validity_seconds,
        )
    }
}

/// A fixed policy can also serve a single preconfigured order.
impl RenewalIssuerPolicyResolver for RenewalIssuerPolicy {
    fn resolve(
        &self,
        identity: RenewalSignerCallIdentity,
    ) -> Result<RenewalIssuerPolicy, SignerBoundaryError> {
        if identity != self.identity {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_binding"));
        }
        Ok(self.clone())
    }
}

impl RenewalIssuerPolicy {
    pub fn new(
        identity: RenewalSignerCallIdentity,
        policy: CertificateRequestPolicy,
        expected_spiffe_uri: Option<String>,
        validity_seconds: u64,
    ) -> Result<Self, SignerBoundaryError> {
        if identity.profile_id != policy.profile_id
            || !valid_identity(&identity)
            || validity_seconds == 0
            || validity_seconds > policy.max_validity_seconds
            || identity.policy_sha256
                != renewal_issuer_policy_sha256(
                    &policy,
                    expected_spiffe_uri.as_deref(),
                    validity_seconds,
                )
            || !is_digest(&identity.request_sha256)
            || !is_digest(&identity.trusted_root_sha256)
        {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_policy"));
        }
        Ok(Self {
            identity,
            policy,
            expected_spiffe_uri,
            validity_seconds,
        })
    }

    pub fn identity(&self) -> &RenewalSignerCallIdentity {
        &self.identity
    }
    pub fn policy(&self) -> &CertificateRequestPolicy {
        &self.policy
    }
    pub fn expected_spiffe_uri(&self) -> Option<&str> {
        self.expected_spiffe_uri.as_deref()
    }
    pub fn validity_seconds(&self) -> u64 {
        self.validity_seconds
    }

    fn verify_csr(&self, der: &[u8]) -> Result<VerifiedCertificateRequest, SignerBoundaryError> {
        let (request, extensions) = verify_csr_and_extract_extensions(der)
            .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_csr"))?;
        if request.request_sha256() != self.identity.request_sha256 {
            return Err(SignerBoundaryError::InvalidField(
                "renewal_issuer_csr_binding",
            ));
        }
        self.policy
            .validate_csr_extensions_with_expected_spiffe_uri(
                &extensions,
                self.expected_spiffe_uri(),
            )
            .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_policy"))?;
        Ok(request)
    }
}

fn valid_identity(identity: &RenewalSignerCallIdentity) -> bool {
    let valid = |value: &str| {
        !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control)
    };
    valid(&identity.order_id)
        && valid(&identity.source_certificate_id)
        && valid(&identity.trust_domain_id)
        && valid(&identity.profile_id)
        && valid(&identity.issuer_provider_id)
        && identity.tenant_id.is_some() == identity.organization_id.is_some()
        && identity.tenant_id.as_deref().is_none_or(valid)
        && identity.organization_id.as_deref().is_none_or(valid)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A result bound to the exact claim that returned it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalIssuerReceipt {
    identity: Box<RenewalSignerCallIdentity>,
    result: CertificateSignResult,
}

impl RenewalIssuerReceipt {
    pub fn result(&self) -> &CertificateSignResult {
        &self.result
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenewalIssuerLookup {
    NotFound,
    Pending,
    Completed(RenewalIssuerReceipt),
}

/// The CA implementation owns its keys and enforces the requested validity.
/// The durable wrapper invokes it at most once per claim, including after crashes.
pub trait RenewalCertificateAuthority: Send + Sync {
    /// Root fingerprint provisioned independently with the CA credentials.
    fn root_sha256(&self) -> &str;

    fn sign(
        &self,
        policy: &RenewalIssuerPolicy,
        csr_der: &[u8],
    ) -> Result<Vec<Vec<u8>>, SignerBoundaryError>;
}

/// UID-checked client. A failed issue call has an unknown outcome. Use query.
pub struct RenewalIssuerClient {
    socket: PathBuf,
    uid: u32,
    timeout: Duration,
}

impl RenewalIssuerClient {
    pub fn new(socket: PathBuf, uid: u32, timeout: Duration) -> Self {
        Self {
            socket,
            uid,
            timeout,
        }
    }

    pub async fn issue(
        &self,
        policy: &RenewalIssuerPolicy,
        csr_der: &[u8],
    ) -> Result<RenewalIssuerReceipt, RenewalIssuerError> {
        policy
            .verify_csr(csr_der)
            .map_err(RenewalIssuerError::Invalid)?;
        self.connect_issue(policy).await?.issue(csr_der).await
    }

    /// Authenticate the peer before claiming a database slot. No request is sent.
    pub async fn connect_issue(
        &self,
        policy: &RenewalIssuerPolicy,
    ) -> Result<RenewalIssuerIssueSession, RenewalIssuerError> {
        ipc::connect_issue(self, policy).await
    }

    pub async fn query(
        &self,
        policy: &RenewalIssuerPolicy,
    ) -> Result<RenewalIssuerLookup, RenewalIssuerError> {
        ipc::query(self, policy).await
    }

    pub async fn artifact(
        &self,
        policy: &RenewalIssuerPolicy,
        receipt: &RenewalIssuerReceipt,
    ) -> Result<Vec<Vec<u8>>, RenewalIssuerError> {
        if receipt.identity.as_ref() != &policy.identity {
            return Err(RenewalIssuerError::Binding);
        }
        ipc::artifact(self, policy, receipt).await
    }
}

/// An authenticated connection usable for exactly one issue request.
/// The deadline covers connection, the caller's claim and the response.
pub struct RenewalIssuerIssueSession {
    stream: tokio::net::UnixStream,
    deadline: tokio::time::Instant,
    policy: RenewalIssuerPolicy,
}

impl RenewalIssuerIssueSession {
    pub async fn issue(self, csr_der: &[u8]) -> Result<RenewalIssuerReceipt, RenewalIssuerError> {
        self.policy
            .verify_csr(csr_der)
            .map_err(RenewalIssuerError::Invalid)?;
        ipc::issue_connected(self, csr_der).await
    }
}

/// Transport failures during issue require a query of the original claim.
#[derive(Debug)]
pub enum RenewalIssuerError {
    Transport(crate::private_ca_signer_ipc::SignerIpcError),
    Invalid(SignerBoundaryError),
    Binding,
    Unresolved,
}

impl std::fmt::Display for RenewalIssuerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Transport(_) => "private_ca_renewal_issuer_transport",
            Self::Invalid(_) => "private_ca_renewal_issuer_invalid",
            Self::Binding => "private_ca_renewal_issuer_binding",
            Self::Unresolved => "private_ca_renewal_issuer_unresolved",
        })
    }
}

impl std::error::Error for RenewalIssuerError {}
