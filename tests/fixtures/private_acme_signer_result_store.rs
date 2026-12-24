//! File-backed public metadata for the disposable ACME signer process.

use keylo::{
    private_acme_signer::{
        AcmeFinalizeSignerRequest, AcmeFinalizeSignerStoredOutcome, AcmeFinalizeSignerStoredResult,
        RestrictedAcmeFinalizeSigner, RestrictedAcmeFinalizeSignerResultReader,
    },
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    version: u8,
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
    status: String,
    serial_number: Option<String>,
    certificate_sha256: Option<String>,
    error_code: Option<String>,
    sign_count: u32,
}

pub(super) struct PersistThenCloseSigner {
    signer: SyntheticCertificateSigner,
    path: PathBuf,
    attempt: i64,
    reject: bool,
}

impl PersistThenCloseSigner {
    pub(super) fn new(
        path: PathBuf,
        attempt: i64,
        reject: bool,
    ) -> Result<Self, SignerBoundaryError> {
        Ok(Self {
            signer: SyntheticCertificateSigner::new("process-acceptance")?,
            path,
            attempt,
            reject,
        })
    }
}

impl RestrictedAcmeFinalizeSigner for PersistThenCloseSigner {
    fn sign_acme_finalize(
        &self,
        request: &AcmeFinalizeSignerRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        let result = if self.reject {
            None
        } else {
            Some(self.signer.sign_acme_finalize(request)?)
        };
        let record = StoredRecord {
            version: 1,
            admission_id: request.admission_id().to_owned(),
            attempt: self.attempt,
            request_sha256: request.request_sha256().to_owned(),
            public_key_sha256: request.public_key_sha256().to_owned(),
            policy_sha256: request.policy_sha256(),
            status: if self.reject { "rejected" } else { "completed" }.to_owned(),
            serial_number: result
                .as_ref()
                .map(|value| value.serial_number().to_owned()),
            certificate_sha256: result
                .as_ref()
                .map(|value| value.certificate_sha256().to_owned()),
            error_code: self
                .reject
                .then(|| "private_acme_test_signer_rejected".to_owned()),
            sign_count: 1,
        };
        persist_record(&self.path, &record)?;
        // Simulate losing the response after the signer saved its result.
        Err(SignerBoundaryError::Unavailable)
    }
}

pub(super) struct FileResultReader {
    path: PathBuf,
    attempt: i64,
}

impl FileResultReader {
    pub(super) fn new(path: PathBuf, attempt: i64) -> Self {
        Self { path, attempt }
    }
}

impl RestrictedAcmeFinalizeSignerResultReader for FileResultReader {
    fn read_acme_finalize_result(
        &self,
        _admission_id: &str,
        attempt: i64,
    ) -> Result<Option<AcmeFinalizeSignerStoredResult>, SignerBoundaryError> {
        if attempt != self.attempt {
            return Err(SignerBoundaryError::InvalidField("test_acme_attempt"));
        }
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SignerBoundaryError::Unavailable),
        };
        let record: StoredRecord = serde_json::from_slice(&bytes)
            .map_err(|_| SignerBoundaryError::InvalidField("test_acme_result"))?;
        if record.version != 1 || record.sign_count > 1 {
            return Err(SignerBoundaryError::InvalidField("test_acme_result"));
        }
        let outcome = match (
            record.status.as_str(),
            record.serial_number,
            record.certificate_sha256,
            record.error_code,
        ) {
            ("pending", None, None, None) => AcmeFinalizeSignerStoredOutcome::Pending,
            ("completed", Some(serial), Some(digest), None) => {
                AcmeFinalizeSignerStoredOutcome::Completed(CertificateSignResult::new(
                    &serial, &digest,
                )?)
            }
            ("rejected", None, None, Some(code)) => AcmeFinalizeSignerStoredOutcome::Rejected(code),
            _ => return Err(SignerBoundaryError::InvalidField("test_acme_result")),
        };
        Ok(Some(AcmeFinalizeSignerStoredResult::new(
            &record.admission_id,
            record.attempt,
            &record.request_sha256,
            &record.public_key_sha256,
            &record.policy_sha256,
            outcome,
        )?))
    }
}

fn persist_record(path: &Path, record: &StoredRecord) -> Result<(), SignerBoundaryError> {
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        serde_json::to_writer(&mut file, record).map_err(std::io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_all()
    };
    write().map_err(|_| SignerBoundaryError::Unavailable)
}
