//! Bounded UID-checked wire protocol. Queries cannot invoke the CA.

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::{
    DurableRenewalIssuer, RenewalIssuerClient, RenewalIssuerError, RenewalIssuerIssueSession,
    RenewalIssuerLookup, RenewalIssuerPolicy, RenewalIssuerPolicyResolver, RenewalIssuerReceipt,
};
use crate::{
    db::private_ca_renewal_signer_call::RenewalSignerCallIdentity,
    private_ca_chain::{
        verify_certificate_chain, MAX_CERTIFICATE_CHAIN_LENGTH, MAX_CHAIN_DER_LENGTH,
        MIN_CERTIFICATE_CHAIN_LENGTH,
    },
    private_ca_csr::MAX_CSR_DER_LENGTH,
    private_ca_signer::CertificateSignResult,
    private_ca_signer_frame::{read_json_frame_with_limit, write_json_frame_with_limit},
    private_ca_signer_ipc::{verify_peer_uid, SignerIpcError},
};

const VERSION: u8 = 1;
const ISSUE_LIMIT: usize = 128 * 1024;
const ARTIFACT_LIMIT: usize = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    version: u8,
    order_id: String,
    source_certificate_id: String,
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    profile_id: String,
    issuer_provider_id: String,
    trusted_root_sha256: String,
    request_sha256: String,
    policy_sha256: String,
}

impl From<&RenewalSignerCallIdentity> for Binding {
    fn from(id: &RenewalSignerCallIdentity) -> Self {
        Self {
            version: VERSION,
            order_id: id.order_id.clone(),
            source_certificate_id: id.source_certificate_id.clone(),
            tenant_id: id.tenant_id.clone(),
            organization_id: id.organization_id.clone(),
            trust_domain_id: id.trust_domain_id.clone(),
            profile_id: id.profile_id.clone(),
            issuer_provider_id: id.issuer_provider_id.clone(),
            trusted_root_sha256: id.trusted_root_sha256.clone(),
            request_sha256: id.request_sha256.clone(),
            policy_sha256: id.policy_sha256.clone(),
        }
    }
}

impl Binding {
    fn identity(&self) -> RenewalSignerCallIdentity {
        RenewalSignerCallIdentity {
            order_id: self.order_id.clone(),
            source_certificate_id: self.source_certificate_id.clone(),
            tenant_id: self.tenant_id.clone(),
            organization_id: self.organization_id.clone(),
            trust_domain_id: self.trust_domain_id.clone(),
            profile_id: self.profile_id.clone(),
            issuer_provider_id: self.issuer_provider_id.clone(),
            trusted_root_sha256: self.trusted_root_sha256.clone(),
            request_sha256: self.request_sha256.clone(),
            policy_sha256: self.policy_sha256.clone(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Issue {
        binding: Binding,
        csr_der: String,
    },
    Query {
        binding: Binding,
    },
    Artifact {
        binding: Binding,
        leaf_sha256: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
    NotFound {
        binding: Binding,
    },
    Pending {
        binding: Binding,
    },
    Completed {
        binding: Binding,
        serial: String,
        leaf_sha256: String,
    },
    Artifact {
        binding: Binding,
        serial: String,
        leaf_sha256: String,
        chain_der: Vec<String>,
    },
}

/// Serve one request using independently configured policy and durable storage.
pub async fn serve_renewal_issuer_one_for_user(
    listener: &UnixListener,
    resolver: &dyn RenewalIssuerPolicyResolver,
    issuer: &DurableRenewalIssuer,
    uid: u32,
) -> Result<(), SignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    verify_peer_uid(&stream, uid)?;
    let request: Request = timeout(
        IO_TIMEOUT,
        read_json_frame_with_limit(&mut stream, ISSUE_LIMIT),
    )
    .await
    .map_err(|_| SignerIpcError::Timeout)??;
    let binding = match &request {
        Request::Issue { binding, .. }
        | Request::Query { binding }
        | Request::Artifact { binding, .. } => binding,
    };
    if binding.version != VERSION {
        return Err(SignerIpcError::InvalidRequest(
            crate::private_ca_signer::SignerBoundaryError::InvalidField("renewal_issuer_version"),
        ));
    }
    let policy = resolver
        .resolve(binding.identity())
        .map_err(SignerIpcError::InvalidRequest)?;
    let expected = Binding::from(policy.identity());
    let response = match request {
        Request::Issue { binding, csr_der } if binding == expected => {
            let csr = decode_csr(&csr_der)?;
            let issuer = issuer.clone();
            let policy = policy.clone();
            let receipt = tokio::task::spawn_blocking(move || issuer.issue(&policy, &csr))
                .await
                .map_err(|_| {
                    SignerIpcError::Signer(
                        crate::private_ca_signer::SignerBoundaryError::Unavailable,
                    )
                })?
                .map_err(SignerIpcError::Signer)?;
            completed(binding, &receipt)
        }
        Request::Query { binding } if binding == expected => {
            match issuer.query(&policy).map_err(SignerIpcError::Signer)? {
                RenewalIssuerLookup::NotFound => Response::NotFound { binding },
                RenewalIssuerLookup::Pending => Response::Pending { binding },
                RenewalIssuerLookup::Completed(receipt) => completed(binding, &receipt),
            }
        }
        Request::Artifact {
            binding,
            leaf_sha256,
        } if binding == expected => {
            let (receipt, chain) = issuer
                .read_artifact(&policy, &leaf_sha256)
                .map_err(SignerIpcError::Signer)?;
            Response::Artifact {
                binding,
                serial: receipt.result().serial_number().to_owned(),
                leaf_sha256,
                chain_der: chain.iter().map(|der| STANDARD.encode(der)).collect(),
            }
        }
        _ => {
            return Err(SignerIpcError::InvalidRequest(
                crate::private_ca_signer::SignerBoundaryError::InvalidField(
                    "renewal_issuer_binding",
                ),
            ))
        }
    };
    timeout(
        IO_TIMEOUT,
        write_json_frame_with_limit(&mut stream, &response, ARTIFACT_LIMIT),
    )
    .await
    .map_err(|_| SignerIpcError::Timeout)?
}

fn completed(binding: Binding, receipt: &RenewalIssuerReceipt) -> Response {
    Response::Completed {
        binding,
        serial: receipt.result.serial_number().to_owned(),
        leaf_sha256: receipt.result.certificate_sha256().to_owned(),
    }
}

fn decode_csr(encoded: &str) -> Result<Vec<u8>, SignerIpcError> {
    let invalid = || {
        SignerIpcError::InvalidRequest(crate::private_ca_signer::SignerBoundaryError::InvalidField(
            "renewal_issuer_csr",
        ))
    };
    if encoded.len() > MAX_CSR_DER_LENGTH.div_ceil(3) * 4 {
        return Err(invalid());
    }
    let csr = STANDARD.decode(encoded).map_err(|_| invalid())?;
    if csr.is_empty() || csr.len() > MAX_CSR_DER_LENGTH {
        return Err(invalid());
    }
    Ok(csr)
}

async fn exchange(
    client: &RenewalIssuerClient,
    request: Request,
) -> Result<Response, RenewalIssuerError> {
    let operation = async {
        let mut stream = UnixStream::connect(&client.socket)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, client.uid)?;
        write_json_frame_with_limit(&mut stream, &request, ISSUE_LIMIT).await?;
        read_json_frame_with_limit(&mut stream, ARTIFACT_LIMIT).await
    };
    timeout(client.timeout, operation)
        .await
        .map_err(|_| RenewalIssuerError::Transport(SignerIpcError::Timeout))?
        .map_err(RenewalIssuerError::Transport)
}

fn receipt(
    binding: Binding,
    serial: String,
    leaf: String,
    policy: &RenewalIssuerPolicy,
) -> Result<RenewalIssuerReceipt, RenewalIssuerError> {
    if binding != Binding::from(policy.identity()) {
        return Err(RenewalIssuerError::Binding);
    }
    let result = CertificateSignResult::new(&serial, &leaf).map_err(RenewalIssuerError::Invalid)?;
    Ok(RenewalIssuerReceipt {
        identity: Box::new(policy.identity().clone()),
        result,
    })
}

fn lookup(
    response: Response,
    policy: &RenewalIssuerPolicy,
) -> Result<RenewalIssuerLookup, RenewalIssuerError> {
    let expected = Binding::from(policy.identity());
    match response {
        Response::NotFound { binding } if binding == expected => Ok(RenewalIssuerLookup::NotFound),
        Response::Pending { binding } if binding == expected => Ok(RenewalIssuerLookup::Pending),
        Response::Completed {
            binding,
            serial,
            leaf_sha256,
        } if binding == expected => Ok(RenewalIssuerLookup::Completed(receipt(
            binding,
            serial,
            leaf_sha256,
            policy,
        )?)),
        _ => Err(RenewalIssuerError::Binding),
    }
}

pub(super) async fn connect_issue(
    client: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
) -> Result<RenewalIssuerIssueSession, RenewalIssuerError> {
    let deadline = tokio::time::Instant::now()
        .checked_add(client.timeout)
        .ok_or(RenewalIssuerError::Unresolved)?;
    let stream = timeout(client.timeout, UnixStream::connect(&client.socket))
        .await
        .map_err(|_| RenewalIssuerError::Transport(SignerIpcError::Timeout))?
        .map_err(|error| RenewalIssuerError::Transport(SignerIpcError::Connect(error)))?;
    verify_peer_uid(&stream, client.uid).map_err(RenewalIssuerError::Transport)?;
    Ok(RenewalIssuerIssueSession {
        stream,
        deadline,
        policy: policy.clone(),
    })
}

pub(super) async fn issue_connected(
    session: RenewalIssuerIssueSession,
    csr: &[u8],
) -> Result<RenewalIssuerReceipt, RenewalIssuerError> {
    let RenewalIssuerIssueSession {
        mut stream,
        deadline,
        policy,
    } = session;
    if tokio::time::Instant::now() >= deadline {
        return Err(RenewalIssuerError::Transport(SignerIpcError::Timeout));
    }
    let request = Request::Issue {
        binding: Binding::from(policy.identity()),
        csr_der: STANDARD.encode(csr),
    };
    let operation = async {
        write_json_frame_with_limit(&mut stream, &request, ISSUE_LIMIT).await?;
        read_json_frame_with_limit(&mut stream, ARTIFACT_LIMIT).await
    };
    let response = tokio::time::timeout_at(deadline, operation)
        .await
        .map_err(|_| RenewalIssuerError::Transport(SignerIpcError::Timeout))?
        .map_err(RenewalIssuerError::Transport)?;
    match lookup(response, &policy)? {
        RenewalIssuerLookup::Completed(receipt) => Ok(receipt),
        _ => Err(RenewalIssuerError::Unresolved),
    }
}

pub(super) async fn query(
    client: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
) -> Result<RenewalIssuerLookup, RenewalIssuerError> {
    lookup(
        exchange(
            client,
            Request::Query {
                binding: Binding::from(policy.identity()),
            },
        )
        .await?,
        policy,
    )
}

pub(super) async fn artifact(
    client: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
    expected: &RenewalIssuerReceipt,
) -> Result<Vec<Vec<u8>>, RenewalIssuerError> {
    let response = exchange(
        client,
        Request::Artifact {
            binding: Binding::from(policy.identity()),
            leaf_sha256: expected.result().certificate_sha256().to_owned(),
        },
    )
    .await?;
    let Response::Artifact {
        binding,
        serial,
        leaf_sha256,
        chain_der,
    } = response
    else {
        return Err(RenewalIssuerError::Binding);
    };
    let observed = receipt(binding, serial, leaf_sha256, policy)?;
    if observed != *expected
        || !(MIN_CERTIFICATE_CHAIN_LENGTH..=MAX_CERTIFICATE_CHAIN_LENGTH).contains(&chain_der.len())
    {
        return Err(RenewalIssuerError::Binding);
    }
    let chain: Vec<Vec<u8>> = chain_der
        .into_iter()
        .map(|der| STANDARD.decode(der))
        .collect::<Result<_, _>>()
        .map_err(|_| RenewalIssuerError::Binding)?;
    if chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_DER_LENGTH {
        return Err(RenewalIssuerError::Binding);
    }
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let verified = verify_certificate_chain(&refs).map_err(|_| RenewalIssuerError::Binding)?;
    let (_, leaf) = X509Certificate::from_der(refs.last().ok_or(RenewalIssuerError::Binding)?)
        .map_err(|_| RenewalIssuerError::Binding)?;
    if verified.root_sha256() != policy.identity().trusted_root_sha256
        || verified.leaf_sha256() != expected.result().certificate_sha256()
        || leaf.tbs_certificate.raw_serial_as_string() != expected.result().serial_number()
    {
        return Err(RenewalIssuerError::Binding);
    }
    Ok(chain)
}
