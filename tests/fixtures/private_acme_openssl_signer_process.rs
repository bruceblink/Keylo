//! Test-only independent CA process for real D3-C ACME CSR signing.

#[cfg(unix)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(unix)]
use keylo::{
    private_acme_certificate_signer::{
        AcmeFinalizeSignedArtifact, RestrictedAcmeCertificateSigner,
    },
    private_acme_certificate_signer_ipc::serve_acme_certificate_request_one_for_user,
    private_acme_finalize::verify_acme_finalize_csr,
    private_acme_signer::AcmeFinalizeSignerPolicy,
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
    private_ca_signer_ipc::bind_private_socket,
};
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::{
    env,
    error::Error,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
#[cfg(unix)]
use x509_parser::prelude::FromDer;

#[cfg(unix)]
struct OpenSslAcmeSigner {
    issuer_provider_id: String,
    issuer_root_sha256: String,
    root_der: PathBuf,
    issuer_der: PathBuf,
    issuer_certificate: PathBuf,
    issuer_key: PathBuf,
    artifact_directory: PathBuf,
    issue_response_delay_ms: u64,
    issue_count: AtomicUsize,
    result_query_count: AtomicUsize,
    artifact_query_count: AtomicUsize,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredArtifact {
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
    issuer_root_sha256: String,
    serial_number: String,
    certificate_sha256: String,
    chain_der: Vec<String>,
}

#[cfg(unix)]
impl OpenSslAcmeSigner {
    fn new(arguments: &Arguments) -> Result<Self, Box<dyn Error>> {
        validate_private_key_permissions(&arguments.issuer_key)?;
        let root_der = fs::read(&arguments.root_der)?;
        let issuer_root_sha256 = hex::encode(Sha256::digest(&root_der));
        if issuer_root_sha256 != arguments.issuer_root_sha256 {
            return Err("approved root fingerprint does not match the configured test CA".into());
        }
        fs::create_dir_all(&arguments.artifact_directory)?;
        fs::set_permissions(
            &arguments.artifact_directory,
            fs::Permissions::from_mode(0o700),
        )?;
        Ok(Self {
            issuer_provider_id: arguments.issuer_provider_id.clone(),
            issuer_root_sha256,
            root_der: arguments.root_der.clone(),
            issuer_der: arguments.issuer_der.clone(),
            issuer_certificate: arguments.issuer_certificate.clone(),
            issuer_key: arguments.issuer_key.clone(),
            artifact_directory: arguments.artifact_directory.clone(),
            issue_response_delay_ms: arguments.issue_response_delay_ms,
            issue_count: AtomicUsize::new(0),
            result_query_count: AtomicUsize::new(0),
            artifact_query_count: AtomicUsize::new(0),
        })
    }

    fn write_process_metrics(&self) -> Result<(), Box<dyn Error>> {
        let metrics = serde_json::json!({
            "issue_calls": self.issue_count.load(Ordering::Relaxed),
            "result_queries": self.result_query_count.load(Ordering::Relaxed),
            "artifact_queries": self.artifact_query_count.load(Ordering::Relaxed),
        });
        fs::write(
            self.artifact_directory.join("process-metrics.json"),
            serde_json::to_vec(&metrics)?,
        )?;
        Ok(())
    }

    fn artifact_path(&self, policy: &AcmeFinalizeSignerPolicy, attempt: i64) -> PathBuf {
        self.artifact_directory
            .join(format!("{}-{attempt}.json", policy.admission_id()))
    }

    fn validate_policy_and_csr(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        csr_der: &[u8],
    ) -> Result<(), SignerBoundaryError> {
        if policy.issuer_provider_id() != self.issuer_provider_id {
            return Err(SignerBoundaryError::Rejected("issuer_provider_mismatch"));
        }
        let csr = verify_acme_finalize_csr(csr_der)
            .map_err(|_| SignerBoundaryError::Rejected("csr_invalid"))?;
        if csr.request().request_sha256() != policy.request_sha256()
            || csr.request().public_key_sha256() != policy.public_key_sha256()
            || csr.request().subject() != policy.subject()
            || csr.verify_order_names(&policy.dns_names()).is_err()
        {
            return Err(SignerBoundaryError::Rejected("csr_policy_mismatch"));
        }
        Ok(())
    }

    fn sign_csr(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        csr_der: &[u8],
    ) -> Result<AcmeFinalizeSignedArtifact, SignerBoundaryError> {
        self.validate_policy_and_csr(policy, csr_der)?;
        let artifact_path = self.artifact_path(policy, attempt);
        if artifact_path.exists() {
            return self.load_saved(policy, attempt, None);
        }
        let csr_path = self
            .artifact_directory
            .join(format!("request-{attempt}.der"));
        let extensions_path = self.artifact_directory.join(format!("leaf-{attempt}.ext"));
        let leaf_path = self.artifact_directory.join(format!("leaf-{attempt}.der"));
        write_private_file(&csr_path, csr_der).map_err(|_| SignerBoundaryError::Unavailable)?;
        let names = policy
            .dns_names()
            .iter()
            .map(|name| format!("DNS:{name}"))
            .collect::<Vec<_>>()
            .join(",");
        let extensions = format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=critical,{names}\nauthorityKeyIdentifier=keyid,issuer\n"
        );
        fs::write(&extensions_path, extensions).map_err(|_| SignerBoundaryError::Unavailable)?;
        fs::set_permissions(&extensions_path, fs::Permissions::from_mode(0o600))
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        let serial_digest = hex::encode(Sha256::digest(policy.admission_id().as_bytes()));
        let serial = format!("0x{}", &serial_digest[..32]);
        let output = Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-inform",
                "DER",
                "-in",
                path_arg(&csr_path),
                "-CA",
                path_arg(&self.issuer_certificate),
                "-CAkey",
                path_arg(&self.issuer_key),
                "-set_serial",
                &serial,
                "-days",
                "3",
                "-sha256",
                "-extfile",
                path_arg(&extensions_path),
                "-outform",
                "DER",
                "-out",
                path_arg(&leaf_path),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        let _ = fs::remove_file(&csr_path);
        if !output.success() {
            return Err(SignerBoundaryError::Unavailable);
        }
        let leaf_der = fs::read(&leaf_path).map_err(|_| SignerBoundaryError::Unavailable)?;
        let certificate_sha256 = hex::encode(Sha256::digest(&leaf_der));
        let serial_number = x509_serial(&leaf_der)?;
        let result = CertificateSignResult::new(&serial_number, &certificate_sha256)
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        let chain_der = vec![
            fs::read(&self.root_der).map_err(|_| SignerBoundaryError::Unavailable)?,
            fs::read(&self.issuer_der).map_err(|_| SignerBoundaryError::Unavailable)?,
            leaf_der,
        ];
        let artifact = AcmeFinalizeSignedArtifact::new(result, chain_der)
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        self.save_artifact(policy, attempt, &artifact)?;
        Ok(artifact)
    }

    fn save_artifact(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        artifact: &AcmeFinalizeSignedArtifact,
    ) -> Result<(), SignerBoundaryError> {
        let row = StoredArtifact {
            admission_id: policy.admission_id().to_owned(),
            attempt,
            request_sha256: policy.request_sha256().to_owned(),
            public_key_sha256: policy.public_key_sha256().to_owned(),
            policy_sha256: policy.policy_sha256(),
            issuer_root_sha256: self.issuer_root_sha256.clone(),
            serial_number: artifact.result().serial_number().to_owned(),
            certificate_sha256: artifact.result().certificate_sha256().to_owned(),
            chain_der: artifact
                .chain_der_root_first()
                .iter()
                .map(|der| URL_SAFE_NO_PAD.encode(der))
                .collect(),
        };
        let json = serde_json::to_vec(&row).map_err(|_| SignerBoundaryError::Unavailable)?;
        write_private_file(&self.artifact_path(policy, attempt), &json)
            .map_err(|_| SignerBoundaryError::Unavailable)
    }

    fn load_saved(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        receipt_leaf_sha256: Option<&str>,
    ) -> Result<AcmeFinalizeSignedArtifact, SignerBoundaryError> {
        let value = fs::read(self.artifact_path(policy, attempt))
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        let row: StoredArtifact =
            serde_json::from_slice(&value).map_err(|_| SignerBoundaryError::Unavailable)?;
        if row.admission_id != policy.admission_id()
            || row.attempt != attempt
            || row.request_sha256 != policy.request_sha256()
            || row.public_key_sha256 != policy.public_key_sha256()
            || row.policy_sha256 != policy.policy_sha256()
            || row.issuer_root_sha256 != self.issuer_root_sha256
            || receipt_leaf_sha256.is_some_and(|expected| expected != row.certificate_sha256)
        {
            return Err(SignerBoundaryError::Rejected("artifact_binding_mismatch"));
        }
        let chain_der = row
            .chain_der
            .iter()
            .map(|value| {
                URL_SAFE_NO_PAD
                    .decode(value)
                    .map_err(|_| SignerBoundaryError::Unavailable)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let result = CertificateSignResult::new(&row.serial_number, &row.certificate_sha256)
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        AcmeFinalizeSignedArtifact::new(result, chain_der)
            .map_err(|_| SignerBoundaryError::Unavailable)
    }
}

#[cfg(unix)]
impl RestrictedAcmeCertificateSigner for OpenSslAcmeSigner {
    fn issue(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        csr_der: &[u8],
    ) -> Result<AcmeFinalizeSignedArtifact, SignerBoundaryError> {
        self.issue_count.fetch_add(1, Ordering::Relaxed);
        let artifact = self.sign_csr(policy, attempt, csr_der)?;
        if self.issue_response_delay_ms > 0 {
            thread::sleep(Duration::from_millis(self.issue_response_delay_ms));
        }
        Ok(artifact)
    }

    fn read_issue_result(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<Option<CertificateSignResult>, SignerBoundaryError> {
        self.result_query_count.fetch_add(1, Ordering::Relaxed);
        match self.load_saved(policy, attempt, None) {
            Ok(artifact) => Ok(Some(artifact.result().clone())),
            Err(SignerBoundaryError::Unavailable) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn read_artifact(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        receipt_leaf_sha256: &str,
    ) -> Result<Option<AcmeFinalizeSignedArtifact>, SignerBoundaryError> {
        self.artifact_query_count.fetch_add(1, Ordering::Relaxed);
        match self.load_saved(policy, attempt, Some(receipt_leaf_sha256)) {
            Ok(artifact) => Ok(Some(artifact)),
            Err(SignerBoundaryError::Unavailable) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[cfg(unix)]
struct Arguments {
    socket: PathBuf,
    policy: AcmeFinalizeSignerPolicy,
    expected_uid: u32,
    issuer_provider_id: String,
    issuer_root_sha256: String,
    root_der: PathBuf,
    issuer_der: PathBuf,
    issuer_certificate: PathBuf,
    issuer_key: PathBuf,
    artifact_directory: PathBuf,
    issue_response_delay_ms: u64,
}

#[cfg(unix)]
fn parse_arguments() -> Result<Arguments, Box<dyn Error>> {
    let values = env::args_os().skip(1).collect::<Vec<_>>();
    if values.len() != 11 {
        return Err("usage: private_acme_openssl_signer_process <socket> <policy-json> <client-uid> <issuer-provider-id> <root-sha256> <root.der> <issuer.der> <issuer.pem> <issuer.key> <artifact-dir> <issue-response-delay-ms>".into());
    }
    let text = |index: usize| -> Result<String, Box<dyn Error>> {
        Ok(values[index]
            .to_str()
            .ok_or("signer process arguments must be UTF-8")?
            .to_owned())
    };
    Ok(Arguments {
        socket: PathBuf::from(&values[0]),
        policy: AcmeFinalizeSignerPolicy::from_config_json(&text(1)?)?,
        expected_uid: text(2)?.parse()?,
        issuer_provider_id: text(3)?,
        issuer_root_sha256: text(4)?,
        root_der: PathBuf::from(&values[5]),
        issuer_der: PathBuf::from(&values[6]),
        issuer_certificate: PathBuf::from(&values[7]),
        issuer_key: PathBuf::from(&values[8]),
        artifact_directory: PathBuf::from(&values[9]),
        issue_response_delay_ms: text(10)?.parse()?,
    })
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments = parse_arguments()?;
    let signer = Arc::new(OpenSslAcmeSigner::new(&arguments)?);
    let listener = bind_private_socket(&arguments.socket)?;
    let result = async {
        let issue_result = serve_acme_certificate_request_one_for_user(
            &listener,
            &arguments.policy,
            signer.clone(),
            arguments.expected_uid,
        )
        .await;
        if arguments.issue_response_delay_ms > 0 {
            let _lost_issue_ack = issue_result;
            serve_acme_certificate_request_one_for_user(
                &listener,
                &arguments.policy,
                signer.clone(),
                arguments.expected_uid,
            )
            .await?;
        } else {
            issue_result?;
        }
        serve_acme_certificate_request_one_for_user(
            &listener,
            &arguments.policy,
            signer.clone(),
            arguments.expected_uid,
        )
        .await?;
        signer.write_process_metrics()
    }
    .await;
    drop(listener);
    let cleanup = fs::remove_file(&arguments.socket);
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(Box::new(error) as Box<dyn Error>),
    }
}

#[cfg(unix)]
fn validate_private_key_permissions(path: &Path) -> Result<(), Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err("private_acme_signer_key_permissions_invalid".into());
    }
    Ok(())
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn x509_serial(der: &[u8]) -> Result<String, SignerBoundaryError> {
    let (_, certificate) = x509_parser::prelude::X509Certificate::from_der(der)
        .map_err(|_| SignerBoundaryError::Unavailable)?;
    Ok(certificate.tbs_certificate.raw_serial_as_string())
}

#[cfg(unix)]
fn path_arg(path: &Path) -> &str {
    path.to_str().expect("isolated test CA paths are UTF-8")
}

#[cfg(not(unix))]
fn main() {
    eprintln!("private_acme_openssl_signer_process requires a Unix platform");
    std::process::exit(1);
}
