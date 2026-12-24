//! Durable issuer-side claim and public result storage.

use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use x509_parser::prelude::ASN1Time;

use super::{
    ipc::Binding, RenewalCertificateAuthority, RenewalIssuerLookup, RenewalIssuerPolicy,
    RenewalIssuerReceipt,
};
use crate::{
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_chain::{
        MAX_CERTIFICATE_CHAIN_LENGTH, MAX_CHAIN_DER_LENGTH, MIN_CERTIFICATE_CHAIN_LENGTH,
    },
    private_ca_csr::{
        verify_csr_and_extract_extensions, CsrRequestedExtensions, VerifiedCertificateRequest,
    },
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
};

const MAX_RECORD_BYTES: u64 = 256 * 1024;

#[derive(serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StoredResult {
    binding: Binding,
    subject: String,
    public_key_sha256: String,
    extensions: CsrRequestedExtensions,
    verified_at: i64,
    serial: String,
    leaf_sha256: String,
    chain_der: Vec<String>,
}

/// A private, persistent directory for one CA's renewal requests.
/// Claim files are synced before signing. A crash leaves the claim pending.
#[derive(Clone)]
pub struct DurableRenewalIssuer {
    directory: PathBuf,
    authority: Arc<dyn RenewalCertificateAuthority>,
}

impl DurableRenewalIssuer {
    /// The directory must already exist, be owned by this UID and have mode 0700.
    pub fn open(
        directory: PathBuf,
        authority: Arc<dyn RenewalCertificateAuthority>,
    ) -> Result<Self, SignerBoundaryError> {
        let metadata =
            fs::symlink_metadata(&directory).map_err(|_| SignerBoundaryError::Unavailable)?;
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(SignerBoundaryError::InvalidField(
                "renewal_issuer_directory",
            ));
        }
        Ok(Self {
            directory,
            authority,
        })
    }

    fn path(&self, policy: &RenewalIssuerPolicy, suffix: &str) -> PathBuf {
        let key = hex::encode(Sha256::digest(policy.identity().order_id.as_bytes()));
        self.directory.join(format!("{key}.{suffix}"))
    }

    pub(super) fn issue(
        &self,
        policy: &RenewalIssuerPolicy,
        csr: &[u8],
    ) -> Result<RenewalIssuerReceipt, SignerBoundaryError> {
        if self.authority.root_sha256() != policy.identity().trusted_root_sha256 {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_root"));
        }
        let request = policy.verify_csr(csr)?;
        let (_, extensions) = verify_csr_and_extract_extensions(csr)
            .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_csr"))?;
        let binding = Binding::from(policy.identity());
        let claim_path = self.path(policy, "claim");
        match publish_new(&claim_path, &binding) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return match self.query(policy)? {
                    RenewalIssuerLookup::Completed(receipt) => Ok(receipt),
                    _ => Err(SignerBoundaryError::Unavailable),
                };
            }
            Err(_) => return Err(SignerBoundaryError::Unavailable),
        }
        // The claim is never removed on failure. Signing may have succeeded.
        let chain = self.authority.sign(policy, csr)?;
        if !(MIN_CERTIFICATE_CHAIN_LENGTH..=MAX_CERTIFICATE_CHAIN_LENGTH).contains(&chain.len())
            || chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_DER_LENGTH
        {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_chain"));
        }
        let leaf = chain
            .last()
            .ok_or(SignerBoundaryError::InvalidField("renewal_issuer_chain"))?;
        let leaf_sha256 = hex::encode(Sha256::digest(leaf));
        let verified_at = chrono::Utc::now().timestamp();
        let serial = validate_chain(
            policy,
            &request,
            &extensions,
            &chain,
            &leaf_sha256,
            verified_at,
        )?;
        let stored = StoredResult {
            binding,
            subject: request.subject().to_owned(),
            public_key_sha256: request.public_key_sha256().to_owned(),
            extensions,
            verified_at,
            serial,
            leaf_sha256: leaf_sha256.clone(),
            chain_der: chain.iter().map(|der| STANDARD.encode(der)).collect(),
        };
        let temporary = self.path(policy, "result-tmp");
        publish_new(&temporary, &stored).map_err(|_| SignerBoundaryError::Unavailable)?;
        self.promote_result(policy, &stored)?;
        Ok(RenewalIssuerReceipt {
            identity: Box::new(policy.identity().clone()),
            result: CertificateSignResult::new(&stored.serial, &leaf_sha256)?,
        })
    }

    pub(super) fn query(
        &self,
        policy: &RenewalIssuerPolicy,
    ) -> Result<RenewalIssuerLookup, SignerBoundaryError> {
        if self.read_claim(policy)?.is_none() {
            return Ok(RenewalIssuerLookup::NotFound);
        }
        match self.completed_record(policy)? {
            None => Ok(RenewalIssuerLookup::Pending),
            Some(record) => {
                if record.binding != Binding::from(policy.identity()) {
                    return Err(SignerBoundaryError::InvalidField("renewal_issuer_binding"));
                }
                let result = CertificateSignResult::new(&record.serial, &record.leaf_sha256)?;
                Ok(RenewalIssuerLookup::Completed(RenewalIssuerReceipt {
                    identity: Box::new(policy.identity().clone()),
                    result,
                }))
            }
        }
    }

    pub(super) fn read_artifact(
        &self,
        policy: &RenewalIssuerPolicy,
        leaf: &str,
    ) -> Result<(RenewalIssuerReceipt, Vec<Vec<u8>>), SignerBoundaryError> {
        self.read_claim(policy)?
            .ok_or(SignerBoundaryError::Unavailable)?;
        let record = self
            .completed_record(policy)?
            .ok_or(SignerBoundaryError::Unavailable)?;
        if record.binding != Binding::from(policy.identity()) || record.leaf_sha256 != leaf {
            return Err(SignerBoundaryError::InvalidField(
                "renewal_issuer_result_binding",
            ));
        }
        let chain = decode_chain(&record)?;
        let receipt = RenewalIssuerReceipt {
            identity: Box::new(policy.identity().clone()),
            result: CertificateSignResult::new(&record.serial, &record.leaf_sha256)?,
        };
        Ok((receipt, chain))
    }

    fn read_claim(
        &self,
        policy: &RenewalIssuerPolicy,
    ) -> Result<Option<Binding>, SignerBoundaryError> {
        let claim: Option<Binding> = read_record(&self.path(policy, "claim"))?;
        if claim
            .as_ref()
            .is_some_and(|value| *value != Binding::from(policy.identity()))
        {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_binding"));
        }
        Ok(claim)
    }

    /// Recover only a fully published, verified temporary result. Concurrent
    /// readers and the original signer may promote the same record safely.
    fn completed_record(
        &self,
        policy: &RenewalIssuerPolicy,
    ) -> Result<Option<StoredResult>, SignerBoundaryError> {
        let result_path = self.path(policy, "result");
        if let Some(record) = read_record::<StoredResult>(&result_path)? {
            return Ok(Some(record));
        }
        let temporary = self.path(policy, "result-tmp");
        let Some(record) = read_record::<StoredResult>(&temporary)? else {
            // The writer may have promoted between the two reads.
            return read_record(&result_path);
        };
        self.validate_stored_result(policy, &record)?;
        self.promote_result(policy, &record)?;
        read_record(&result_path)
    }

    fn validate_stored_result(
        &self,
        policy: &RenewalIssuerPolicy,
        record: &StoredResult,
    ) -> Result<(), SignerBoundaryError> {
        if record.binding != Binding::from(policy.identity())
            || !super::is_digest(&record.public_key_sha256)
        {
            return Err(SignerBoundaryError::InvalidField(
                "renewal_issuer_result_binding",
            ));
        }
        policy
            .policy()
            .validate_csr_extensions_with_expected_spiffe_uri(
                &record.extensions,
                policy.expected_spiffe_uri(),
            )
            .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_policy"))?;
        let chain = decode_chain(record)?;
        let request = VerifiedCertificateRequest {
            subject: record.subject.clone(),
            public_key_sha256: record.public_key_sha256.clone(),
            request_sha256: policy.identity().request_sha256.clone(),
        };
        let serial = validate_chain(
            policy,
            &request,
            &record.extensions,
            &chain,
            &record.leaf_sha256,
            record.verified_at,
        )?;
        if serial != record.serial {
            return Err(SignerBoundaryError::InvalidField("renewal_issuer_serial"));
        }
        Ok(())
    }

    fn promote_result(
        &self,
        policy: &RenewalIssuerPolicy,
        record: &StoredResult,
    ) -> Result<(), SignerBoundaryError> {
        let temporary = self.path(policy, "result-tmp");
        let destination = self.path(policy, "result");
        match fs::hard_link(&temporary, &destination) {
            Ok(()) => {}
            Err(error)
                if error.kind() == ErrorKind::AlreadyExists
                    || error.kind() == ErrorKind::NotFound =>
            {
                let existing: StoredResult =
                    read_record(&destination)?.ok_or(SignerBoundaryError::Unavailable)?;
                if existing != *record {
                    return Err(SignerBoundaryError::InvalidField(
                        "renewal_issuer_result_binding",
                    ));
                }
            }
            Err(_) => return Err(SignerBoundaryError::Unavailable),
        }
        sync_directory(&self.directory)?;
        match fs::remove_file(&temporary) {
            Ok(()) => sync_directory(&self.directory)?,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(SignerBoundaryError::Unavailable),
        }
        Ok(())
    }
}

fn decode_chain(record: &StoredResult) -> Result<Vec<Vec<u8>>, SignerBoundaryError> {
    if !(MIN_CERTIFICATE_CHAIN_LENGTH..=MAX_CERTIFICATE_CHAIN_LENGTH)
        .contains(&record.chain_der.len())
    {
        return Err(SignerBoundaryError::InvalidField("renewal_issuer_chain"));
    }
    let chain = record
        .chain_der
        .iter()
        .map(|der| STANDARD.decode(der))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_chain"))?;
    if chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_DER_LENGTH {
        return Err(SignerBoundaryError::InvalidField("renewal_issuer_chain"));
    }
    Ok(chain)
}

fn validate_chain(
    policy: &RenewalIssuerPolicy,
    request: &VerifiedCertificateRequest,
    extensions: &CsrRequestedExtensions,
    chain: &[Vec<u8>],
    leaf_sha256: &str,
    verified_at: i64,
) -> Result<String, SignerBoundaryError> {
    let at = ASN1Time::from_timestamp(verified_at)
        .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_time"))?;
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &refs,
        leaf_sha256,
        request,
        extensions,
        at,
    )
    .map_err(|_| SignerBoundaryError::InvalidField("renewal_issuer_chain"))?;
    let validity = artifact
        .leaf_not_after()
        .signed_duration_since(artifact.leaf_not_before());
    if artifact.metadata().root_sha256() != policy.identity().trusted_root_sha256
        || validity.num_seconds() <= 0
        || validity.num_seconds() as u64 > policy.validity_seconds()
    {
        return Err(SignerBoundaryError::InvalidField(
            "renewal_issuer_chain_binding",
        ));
    }
    Ok(artifact.leaf_serial_number().to_owned())
}

// Publish only complete, synced records. The hard link is an atomic
// no-replace operation across issuer processes sharing this directory.
fn publish_new<T: serde::Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing directory"))?;
    let staging = directory.join(format!(".renewal-{}", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        write_new(&staging, value)?;
        fs::hard_link(&staging, path)?;
        File::open(directory)?.sync_all()
    })();
    let _ = fs::remove_file(&staging);
    result
}

fn write_new<T: serde::Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut file, value).map_err(std::io::Error::other)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn sync_directory(path: &Path) -> Result<(), SignerBoundaryError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| SignerBoundaryError::Unavailable)
}

fn read_record<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, SignerBoundaryError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(SignerBoundaryError::Unavailable),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SignerBoundaryError::Unavailable)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(SignerBoundaryError::InvalidField("renewal_issuer_record"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| SignerBoundaryError::Unavailable)
}
