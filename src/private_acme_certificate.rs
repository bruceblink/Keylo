//! Verify an ACME server certificate and encode its public chain.
//!
//! The caller supplies a root fingerprint from trusted configuration and a
//! leaf digest from the verified signer receipt. The input chain is root first,
//! as in the existing private CA boundary. The ACME response is leaf first.
//! This module never signs, persists, or publishes certificate material.

use std::{collections::HashSet, net::IpAddr, sync::Arc};

use anyhow::{ensure, Context, Result};
use rustls::{
    client::{danger::ServerCertVerifier, WebPkiServerVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use x509_parser::{
    extensions::GeneralName,
    prelude::{ASN1Time, FromDer, X509Certificate},
};

use crate::{
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_ca_certificate_delivery::key_usage_values,
    private_ca_certificate_pem::append_certificate_pem,
    private_ca_chain::{MAX_CERTIFICATE_DER_LENGTH, MAX_CHAIN_DER_LENGTH},
};

/// Media type for the RFC 8555 certificate resource.
pub const ACME_CERTIFICATE_CHAIN_MEDIA_TYPE: &str = "application/pem-certificate-chain";

/// Compare the issuing CA in a returned chain to the independently registered
/// provider pin. The caller must also verify the complete certificate chain.
pub fn verify_acme_issuer_pin(
    provider: &crate::models::IssuerProvider,
    configured_root: &str,
    chain: &[Vec<u8>],
) -> Result<()> {
    if let Some(pin) = provider.issuing_ca_sha256.as_deref() {
        ensure!(
            (2..=3).contains(&chain.len()),
            "private_acme_certificate_chain_length"
        );
        ensure!(
            digest(&chain[chain.len() - 2]) == pin,
            "private_acme_issuing_ca_mismatch"
        );
        ensure!(
            provider.trusted_root_sha256.as_deref() == Some(configured_root)
                && digest(&chain[0]) == configured_root,
            "private_acme_issuer_root_mismatch"
        );
    }
    Ok(())
}

/// A public chain whose leaf passed the ACME request and issuer checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAcmeCertificateArtifact {
    chain_pem: Vec<u8>,
    root_sha256: String,
    leaf_sha256: String,
    leaf_serial_number: String,
    leaf_not_before: chrono::NaiveDateTime,
    leaf_not_after: chrono::NaiveDateTime,
}

impl VerifiedAcmeCertificateArtifact {
    /// Return the leaf-first PEM response body.
    pub fn chain_pem(&self) -> &[u8] {
        &self.chain_pem
    }

    /// Return the media type for this response body.
    pub fn content_type(&self) -> &'static str {
        ACME_CERTIFICATE_CHAIN_MEDIA_TYPE
    }

    pub fn root_sha256(&self) -> &str {
        &self.root_sha256
    }

    pub fn leaf_sha256(&self) -> &str {
        &self.leaf_sha256
    }

    pub fn leaf_serial_number(&self) -> &str {
        &self.leaf_serial_number
    }

    pub fn leaf_not_before(&self) -> chrono::NaiveDateTime {
        self.leaf_not_before
    }

    pub fn leaf_not_after(&self) -> chrono::NaiveDateTime {
        self.leaf_not_after
    }
}

/// Verify a root-first chain against a pinned root, signer
/// receipt, verified CSR, and complete approved order names. The root pin and
/// receipt digest must come from trusted server-side records.
pub fn verify_acme_certificate_artifact(
    chain: &[&[u8]],
    approved_root_sha256: &str,
    receipt_leaf_sha256: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    order_names: &[String],
) -> Result<VerifiedAcmeCertificateArtifact> {
    // WebPKI permits up to six subordinate CAs between the root and leaf.
    const MAX_CERTIFICATES: usize = 8;
    ensure!(
        (2..=MAX_CERTIFICATES).contains(&chain.len()),
        "private_acme_certificate_chain_length"
    );
    validate_input(chain)?;
    ensure!(
        digest(chain[0]) == approved_root_sha256,
        "private_acme_certificate_root_mismatch"
    );
    ensure!(
        digest(chain[chain.len() - 1]) == receipt_leaf_sha256,
        "private_acme_certificate_receipt_mismatch"
    );
    csr.verify_order_names(order_names)?;
    let certificates = chain
        .iter()
        .map(|der| parse_certificate(der))
        .collect::<Result<Vec<_>>>()?;
    validate_path(&certificates)?;
    let leaf = certificates.last().expect("chain length checked");
    validate_leaf_identity(leaf, csr, order_names)?;
    validate_leaf_usages(leaf, csr)?;
    verify_server_path(chain, &order_names[0])?;

    let leaf = certificates.last().expect("chain length checked");
    let leaf_not_before = as_naive_utc(leaf.validity.not_before.timestamp())?;
    let leaf_not_after = as_naive_utc(leaf.validity.not_after.timestamp())?;
    let mut chain_pem = Vec::new();
    for der in chain.iter().rev() {
        append_certificate_pem(&mut chain_pem, der);
    }
    Ok(VerifiedAcmeCertificateArtifact {
        chain_pem,
        root_sha256: digest(chain[0]),
        leaf_sha256: digest(chain[chain.len() - 1]),
        leaf_serial_number: leaf.tbs_certificate.raw_serial_as_string(),
        leaf_not_before,
        leaf_not_after,
    })
}

fn as_naive_utc(timestamp: i64) -> Result<chrono::NaiveDateTime> {
    chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp, 0)
        .map(|value| value.naive_utc())
        .context("private_acme_certificate_validity")
}

fn digest(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

fn validate_input(chain: &[&[u8]]) -> Result<()> {
    let mut total = 0_usize;
    let mut seen = HashSet::new();
    for der in chain {
        ensure!(
            !der.is_empty() && der.len() <= MAX_CERTIFICATE_DER_LENGTH,
            "private_acme_certificate_size"
        );
        total += der.len();
        ensure!(
            seen.insert(digest(der)),
            "private_acme_certificate_duplicate"
        );
    }
    ensure!(
        total <= MAX_CHAIN_DER_LENGTH,
        "private_acme_certificate_size"
    );
    Ok(())
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (remaining, certificate) = X509Certificate::from_der(der)
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_parse"))?;
    ensure!(
        remaining.is_empty(),
        "private_acme_certificate_trailing_bytes"
    );
    certificate
        .extensions_map()
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_duplicate_extension"))?;
    Ok(certificate)
}

// Verify the supplied order and signatures directly so the encoded chain
// contains only the path that was checked. Signature verification uses each
// issuer's key, independent of the child's public-key algorithm.
fn validate_path(certificates: &[X509Certificate<'_>]) -> Result<()> {
    let now = ASN1Time::now();
    for certificate in certificates {
        ensure!(
            certificate.validity().is_valid_at(now),
            "private_acme_certificate_validity"
        );
    }
    for (index, issuer) in certificates[..certificates.len() - 1].iter().enumerate() {
        let constraints = issuer
            .basic_constraints()
            .map_err(|_| anyhow::anyhow!("private_acme_certificate_constraints_invalid"))?
            .context("private_acme_certificate_issuer_constraints_missing")?
            .value;
        let subordinate_cas = certificates.len() - index - 2;
        ensure!(
            constraints.ca
                && constraints
                    .path_len_constraint
                    .is_none_or(|limit| { subordinate_cas <= limit as usize }),
            "private_acme_certificate_issuer_constraints"
        );
        let usage = issuer
            .key_usage()
            .map_err(|_| anyhow::anyhow!("private_acme_certificate_key_usage_invalid"))?
            .context("private_acme_certificate_issuer_key_usage_missing")?;
        ensure!(
            usage.value.key_cert_sign(),
            "private_acme_certificate_issuer_key_usage"
        );
        if let Some(eku) = issuer
            .extended_key_usage()
            .map_err(|_| anyhow::anyhow!("private_acme_certificate_eku_invalid"))?
        {
            ensure!(
                eku.value.server_auth || eku.value.any,
                "private_acme_certificate_issuer_eku"
            );
        }
    }
    let root = &certificates[0];
    for extension in root
        .extensions()
        .iter()
        .filter(|extension| extension.critical)
    {
        ensure!(
            matches!(
                extension.oid.to_id_string().as_str(),
                "2.5.29.19" | "2.5.29.15" | "2.5.29.30"
            ),
            "private_acme_certificate_root_critical_extension"
        );
    }
    ensure!(
        root.issuer().as_raw() == root.subject().as_raw(),
        "private_acme_certificate_root_issuer"
    );
    root.verify_signature(None)
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_root_signature"))?;
    for pair in certificates.windows(2) {
        let (issuer, child) = (&pair[0], &pair[1]);
        ensure!(
            child.issuer().as_raw() == issuer.subject().as_raw(),
            "private_acme_certificate_issuer_mismatch"
        );
        ensure!(
            issuer.validity().not_before <= child.validity().not_before
                && issuer.validity().not_after >= child.validity().not_after,
            "private_acme_certificate_validity_not_contained"
        );
        child
            .verify_signature(Some(issuer.public_key()))
            .map_err(|_| anyhow::anyhow!("private_acme_certificate_signature"))?;
    }
    Ok(())
}

fn validate_leaf_identity(
    leaf: &X509Certificate<'_>,
    csr: &VerifiedAcmeFinalizeCsr,
    order_names: &[String],
) -> Result<()> {
    ensure!(
        leaf.subject().as_raw() == csr.subject_der(),
        "private_acme_certificate_subject_mismatch"
    );
    csr.request()
        .verify_expected_public_key_sha256(&digest(leaf.public_key().raw))
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_spki_mismatch"))?;
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_san_invalid"))?
        .context("private_acme_certificate_san_missing")?;
    ensure!(
        leaf.subject().iter().next().is_some() || san.critical,
        "private_acme_certificate_san_not_critical"
    );
    let names = san
        .value
        .general_names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(value) if value.parse::<IpAddr>().is_err() => {
                Ok(value.to_ascii_lowercase())
            }
            _ => Err(anyhow::anyhow!("private_acme_certificate_san_type")),
        })
        .collect::<Result<Vec<_>>>()?;
    csr.verify_order_names(&names)?;
    ensure!(
        names.len() == order_names.len(),
        "private_acme_certificate_san_mismatch"
    );
    Ok(())
}

fn validate_leaf_usages(leaf: &X509Certificate<'_>, csr: &VerifiedAcmeFinalizeCsr) -> Result<()> {
    if let Some(constraints) = leaf
        .basic_constraints()
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_constraints_invalid"))?
    {
        ensure!(
            !constraints.value.ca && constraints.value.path_len_constraint.is_none(),
            "private_acme_certificate_ca_not_allowed"
        );
    }
    let eku = leaf
        .extended_key_usage()
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_eku_invalid"))?
        .context("private_acme_certificate_eku_missing")?
        .value;
    ensure!(
        csr.effective_eku() == ["serverauth"]
            && eku.server_auth
            && !eku.any
            && !eku.client_auth
            && !eku.code_signing
            && !eku.email_protection
            && !eku.time_stamping
            && !eku.ocsp_signing
            && eku.other.is_empty(),
        "private_acme_certificate_eku_mismatch"
    );
    let usage = leaf
        .key_usage()
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_key_usage_invalid"))?
        .context("private_acme_certificate_key_usage_missing")?;
    ensure!(
        key_usage_values(usage.value) == csr.effective_key_usage(),
        "private_acme_certificate_key_usage_mismatch"
    );
    Ok(())
}

// WebPKI additionally checks CA constraints, path policy, server EKU, and
// hostname against the pinned root. The exact SAN set was checked above.
fn verify_server_path(chain: &[&[u8]], name: &str) -> Result<()> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(chain[0].to_vec()))
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_root_invalid"))?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|_| anyhow::anyhow!("private_acme_certificate_verifier"))?;
    let leaf = CertificateDer::from(chain[chain.len() - 1].to_vec());
    let issuers: Vec<_> = chain[1..chain.len() - 1]
        .iter()
        .rev()
        .map(|der| CertificateDer::from(der.to_vec()))
        .collect();
    let name = ServerName::try_from(name.to_owned())
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_name_invalid"))?;
    verifier
        .verify_server_cert(&leaf, &issuers, &name, &[], UnixTime::now())
        .map_err(|_| anyhow::anyhow!("private_acme_certificate_path_invalid"))?;
    Ok(())
}
