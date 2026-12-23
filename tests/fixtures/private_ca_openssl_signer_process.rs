//! Disposable test-only signer process backed by a local OpenSSL invocation.
//!
//! The process reads only paths supplied by the ignored acceptance test. All
//! private keys, CSRs, and generated certificates stay in the test's private
//! temporary directory. Leaf extensions are copied from the verified CSR by
//! OpenSSL; no independent extension file is accepted. The IPC response
//! carries metadata only.

#[cfg(unix)]
use keylo::{
    private_ca_csr::{verify_csr, VerifiedCertificateRequest},
    private_ca_signer::{
        CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner,
        SignerBoundaryError,
    },
    private_ca_signer_ipc::{bind_private_socket, serve_one},
};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::{
    env,
    error::Error,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
#[cfg(unix)]
use x509_parser::prelude::{FromDer, X509Certificate};

#[cfg(unix)]
struct OpenSslSigner {
    expected_request: CertificateSignRequest,
    verified_request: VerifiedCertificateRequest,
    issuer_certificate: PathBuf,
    issuer_key: PathBuf,
    csr_der: PathBuf,
    output_der: PathBuf,
}

#[cfg(unix)]
impl OpenSslSigner {
    fn from_paths(
        expected_trust_domain: String,
        expected_profile_id: String,
        expected_order_id: String,
        issuer_certificate: PathBuf,
        issuer_key: PathBuf,
        csr_der: PathBuf,
        output_der: PathBuf,
    ) -> Result<Self, Box<dyn Error>> {
        validate_private_key_permissions(&issuer_key)?;
        let csr = fs::read(&csr_der)?;
        let verified_request = verify_csr(&csr)?;
        let expected_request = CertificateSignRequest::new(
            &expected_trust_domain,
            &expected_profile_id,
            &expected_order_id,
            verified_request.subject(),
            verified_request.public_key_sha256(),
        )?;
        Ok(Self {
            expected_request,
            verified_request,
            issuer_certificate,
            issuer_key,
            csr_der,
            output_der,
        })
    }

    fn issue_leaf(&self) -> Result<CertificateSignResult, SignerBoundaryError> {
        if self.output_der.exists() {
            return Err(SignerBoundaryError::Unavailable);
        }
        let arguments = vec![
            "x509".to_owned(),
            "-req".to_owned(),
            "-in".to_owned(),
            path_arg(&self.csr_der),
            "-inform".to_owned(),
            "DER".to_owned(),
            "-CA".to_owned(),
            path_arg(&self.issuer_certificate),
            "-CAkey".to_owned(),
            path_arg(&self.issuer_key),
            "-CAcreateserial".to_owned(),
            "-days".to_owned(),
            "5".to_owned(),
            "-sha256".to_owned(),
            "-copy_extensions".to_owned(),
            "copy".to_owned(),
            "-outform".to_owned(),
            "DER".to_owned(),
            "-out".to_owned(),
            path_arg(&self.output_der),
        ];
        let status = Command::new("openssl")
            .args(arguments)
            .output()
            .map_err(|_| SignerBoundaryError::Unavailable)?;
        if !status.status.success() {
            return Err(SignerBoundaryError::Unavailable);
        }
        let der = fs::read(&self.output_der).map_err(|_| SignerBoundaryError::Unavailable)?;
        let (remaining, certificate) =
            X509Certificate::from_der(&der).map_err(|_| SignerBoundaryError::Unavailable)?;
        if !remaining.is_empty() {
            return Err(SignerBoundaryError::Unavailable);
        }
        let serial = certificate.tbs_certificate.raw_serial_as_string();
        let certificate_sha256 = hex::encode(Sha256::digest(&der));
        CertificateSignResult::new(&serial, &certificate_sha256)
            .map_err(|_| SignerBoundaryError::Unavailable)
    }
}

#[cfg(unix)]
fn validate_private_key_permissions(path: &Path) -> Result<(), Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err("private_ca_signer_private_key_not_regular".into());
    }
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        return Err("private_ca_signer_private_key_owner_mismatch".into());
    }
    if metadata.mode() & 0o077 != 0 {
        return Err("private_ca_signer_private_key_permissions_too_open".into());
    }
    Ok(())
}

#[cfg(unix)]
impl RestrictedCertificateSigner for OpenSslSigner {
    fn sign(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        if request.trust_domain() != self.expected_request.trust_domain() {
            return Err(SignerBoundaryError::Rejected(
                "request_trust_domain_mismatch",
            ));
        }
        if request.profile_id() != self.expected_request.profile_id() {
            return Err(SignerBoundaryError::Rejected("request_profile_id_mismatch"));
        }
        if request.order_id() != self.expected_request.order_id() {
            return Err(SignerBoundaryError::Rejected("request_order_id_mismatch"));
        }
        if request.subject() != self.verified_request.subject() {
            return Err(SignerBoundaryError::Rejected("csr_subject_mismatch"));
        }
        if request.public_key_sha256() != self.verified_request.public_key_sha256() {
            return Err(SignerBoundaryError::Rejected("csr_public_key_mismatch"));
        }
        self.issue_leaf()
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments = signer_arguments()?;
    let signer = Arc::new(OpenSslSigner::from_paths(
        arguments.expected_trust_domain,
        arguments.expected_profile_id,
        arguments.expected_order_id,
        arguments.issuer_certificate,
        arguments.issuer_key,
        arguments.csr_der,
        arguments.output_der,
    )?);
    let listener = bind_private_socket(&arguments.socket_path)?;
    let result: Result<(), Box<dyn Error>> = serve_one(&listener, signer)
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>);
    drop(listener);
    let cleanup = fs::remove_file(&arguments.socket_path);
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(Box::new(error) as Box<dyn Error>),
    }
}

#[cfg(unix)]
struct SignerArguments {
    socket_path: PathBuf,
    csr_der: PathBuf,
    issuer_certificate: PathBuf,
    issuer_key: PathBuf,
    expected_trust_domain: String,
    expected_profile_id: String,
    expected_order_id: String,
    output_der: PathBuf,
}

#[cfg(unix)]
fn signer_arguments() -> Result<SignerArguments, Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let paths = [
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
    ];
    if arguments.next().is_some() || paths.iter().any(Option::is_none) {
        return Err(
            "usage: private_ca_openssl_signer_process <socket> <csr.der> <issuer.crt.pem> <issuer.key.pem> <trust-domain> <profile-id> <order-id> <output.der>"
                .into(),
        );
    }
    let [socket_path, csr_der, issuer_certificate, issuer_key, expected_trust_domain, expected_profile_id, expected_order_id, output_der] =
        paths;
    let expected_trust_domain = expected_trust_domain
        .expect("validated trust-domain argument")
        .into_string()
        .map_err(|_| "trust-domain argument must be UTF-8")?;
    let expected_profile_id = expected_profile_id
        .expect("validated profile argument")
        .into_string()
        .map_err(|_| "profile argument must be UTF-8")?;
    let expected_order_id = expected_order_id
        .expect("validated order argument")
        .into_string()
        .map_err(|_| "order argument must be UTF-8")?;
    Ok(SignerArguments {
        socket_path: socket_path.expect("validated signer socket path").into(),
        csr_der: csr_der.expect("validated CSR path").into(),
        issuer_certificate: issuer_certificate
            .expect("validated issuer certificate path")
            .into(),
        issuer_key: issuer_key.expect("validated issuer key path").into(),
        expected_trust_domain,
        expected_profile_id,
        expected_order_id,
        output_der: output_der.expect("validated output path").into(),
    })
}

#[cfg(unix)]
fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

#[cfg(not(unix))]
fn main() {
    eprintln!("private_ca_openssl_signer_process requires a Unix platform");
    std::process::exit(1);
}
