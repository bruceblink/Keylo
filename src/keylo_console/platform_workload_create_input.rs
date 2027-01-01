//! Parse public certificate metadata without retaining the submitted PEM.

use crate::mtls_identity::{parse_leaf_uri_san, SpiffeUriSanCandidate};
use chrono::{NaiveDateTime, Utc};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateWorkload {
    certificate_pem: String,
    principal: PrincipalChoice,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PrincipalChoice {
    Existing { principal_id: String },
    NewDevice { display_name: String },
}

pub(super) struct CertificateMetadata {
    pub identity: SpiffeUriSanCandidate,
    pub sha256: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

pub(super) struct ValidatedWorkload {
    pub certificate: CertificateMetadata,
    pub principal: PrincipalChoice,
}

impl CreateWorkload {
    pub fn validate(mut self) -> Option<ValidatedWorkload> {
        let field = match &mut self.principal {
            PrincipalChoice::Existing { principal_id } => principal_id,
            PrincipalChoice::NewDevice { display_name } => display_name,
        };
        if field.chars().any(char::is_control) {
            return None;
        }
        *field = field.trim().to_owned();
        if field.is_empty() || field.len() > 255 {
            return None;
        }
        let certificate = parse_certificate(&self.certificate_pem)?;
        Some(ValidatedWorkload {
            certificate,
            principal: self.principal,
        })
    }
}

fn parse_certificate(pem: &str) -> Option<CertificateMetadata> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if pem.len() > 32_768 {
        return None;
    }
    let pem = pem.trim();
    if !pem.starts_with(BEGIN)
        || !pem.ends_with(END)
        || pem.matches("-----BEGIN ").count() != 1
        || pem.matches("-----END ").count() != 1
    {
        return None;
    }
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
    let (remaining, cert) = X509Certificate::from_der(der.as_ref()).ok()?;
    if !remaining.is_empty() || cert.is_ca() {
        return None;
    }
    let not_before =
        chrono::DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0)?.naive_utc();
    let not_after =
        chrono::DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)?.naive_utc();
    let now = Utc::now().naive_utc();
    if not_before > now || not_after <= now || not_after <= not_before {
        return None;
    }
    let identity = parse_leaf_uri_san(der.as_ref()).ok()?;
    Some(CertificateMetadata {
        identity,
        sha256: hex::encode(Sha256::digest(der.as_ref())),
        not_before,
        not_after,
    })
}

impl ValidatedWorkload {
    /// Bind the certificate fingerprint and selected principal to the proof and receipt.
    pub fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&(
            "workload_identity.create",
            &self.certificate.sha256,
            &self.principal,
        ))
        .expect("workload creation serializes");
        hex::encode(Sha256::digest(bytes))
    }
}

#[cfg(test)]
#[path = "platform_workload_create_input_tests.rs"]
mod tests;
