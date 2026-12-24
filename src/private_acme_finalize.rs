//! CSR verification and name checks for the private ACME finalize boundary.
//!
//! This module retains verified CSR metadata only. It does not hold CSR bytes,
//! generate a certificate, or call a signer. ACME defaults remain separate
//! from extensions that the client actually requested.

use anyhow::{ensure, Context, Result};
use std::{collections::BTreeSet, net::IpAddr};
use x509_parser::{
    prelude::{FromDer, X509CertificationRequest},
    x509::X509Name,
};

use crate::{
    private_ca_csr::{
        verify_csr_and_extract_extensions, VerifiedCertificateRequest, VerifiedCsrExtensions,
    },
    private_ca_policy::{validate_profile_extensions, ProfileType},
};

const SAN_OID: &str = "2.5.29.17";
const KEY_USAGE_OID: &str = "2.5.29.15";
const BASIC_CONSTRAINTS_OID: &str = "2.5.29.19";

/// A signature-verified CSR plus the profile values used when optional
/// certificate extensions are absent. The requested extension set is retained
/// unchanged so callers can distinguish client declarations from defaults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAcmeFinalizeCsr {
    request: VerifiedCertificateRequest,
    subject_der: Vec<u8>,
    requested_extensions: VerifiedCsrExtensions,
    dns_common_name: Option<String>,
    effective_eku: Vec<String>,
    effective_key_usage: Vec<String>,
}

impl VerifiedAcmeFinalizeCsr {
    pub(crate) fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    pub fn request(&self) -> &VerifiedCertificateRequest {
        &self.request
    }

    pub fn requested_extensions(&self) -> &VerifiedCsrExtensions {
        &self.requested_extensions
    }

    pub fn effective_eku(&self) -> &[String] {
        &self.effective_eku
    }

    pub fn effective_key_usage(&self) -> &[String] {
        &self.effective_key_usage
    }

    pub fn verify_order_names(&self, expected_names: &[String]) -> Result<()> {
        let expected = canonical_name_set(expected_names)?;
        let requested = canonical_name_set(&self.requested_extensions.dns_names)?;
        ensure!(
            expected == requested,
            "private_acme_finalize_csr_identifier_set_mismatch"
        );
        if let Some(common_name) = &self.dns_common_name {
            ensure!(
                expected.contains(common_name),
                "private_acme_finalize_csr_common_name_mismatch"
            );
        }
        Ok(())
    }
}

/// Verify one client CSR and apply the private ACME server profile's request
/// rules. Optional EKU and KeyUsage use server-profile defaults; the CSR
/// metadata itself is never rewritten to include those defaults.
pub fn verify_acme_finalize_csr(der: &[u8]) -> Result<VerifiedAcmeFinalizeCsr> {
    let (request, requested_extensions) =
        verify_csr_and_extract_extensions(der).context("private_acme_finalize_csr_invalid")?;
    validate_acme_extensions(&requested_extensions)?;
    let (dns_common_name, subject_der) = extract_subject(der)?;
    let effective_eku = effective_value(&requested_extensions.eku, "serverauth");
    let effective_key_usage = effective_value(&requested_extensions.key_usage, "digitalsignature");

    Ok(VerifiedAcmeFinalizeCsr {
        request,
        subject_der,
        requested_extensions,
        dns_common_name,
        effective_eku,
        effective_key_usage,
    })
}

fn validate_acme_extensions(extensions: &VerifiedCsrExtensions) -> Result<()> {
    ensure!(
        extensions.ip_addresses.is_empty() && extensions.uri_sans.is_empty(),
        "private_acme_finalize_csr_san_type_unsupported"
    );
    ensure!(
        extensions.dns_names.iter().all(|name| !name.contains('*')),
        "private_acme_finalize_csr_wildcard_not_allowed"
    );
    for extension in &extensions.extensions {
        ensure!(
            !extension.critical
                || matches!(
                    extension.oid.as_str(),
                    SAN_OID | KEY_USAGE_OID | BASIC_CONSTRAINTS_OID
                ),
            "private_acme_finalize_csr_critical_extension_unsupported"
        );
    }
    if let Some(constraints) = &extensions.basic_constraints {
        ensure!(
            !constraints.is_ca && constraints.path_len_constraint.is_none(),
            "private_acme_finalize_csr_ca_constraints_not_allowed"
        );
    }

    let effective_eku = effective_value(&extensions.eku, "serverauth");
    let effective_key_usage = effective_value(&extensions.key_usage, "digitalsignature");
    validate_profile_extensions(
        ProfileType::Server,
        false,
        &effective_eku,
        &effective_key_usage,
    )
    .map_err(|_| anyhow::anyhow!("private_acme_finalize_csr_server_profile_mismatch"))?;
    Ok(())
}

fn effective_value(values: &[String], default: &str) -> Vec<String> {
    if values.is_empty() {
        vec![default.to_owned()]
    } else {
        values.to_vec()
    }
}

fn extract_subject(der: &[u8]) -> Result<(Option<String>, Vec<u8>)> {
    let (remaining, csr) = X509CertificationRequest::from_der(der)
        .map_err(|_| anyhow::anyhow!("private_acme_finalize_csr_subject_invalid"))?;
    ensure!(
        remaining.is_empty(),
        "private_acme_finalize_csr_trailing_bytes"
    );
    let subject = &csr.certification_request_info.subject;
    let subject_der = subject.as_raw().to_vec();
    let common_names = common_names(subject)?;
    let Some(common_name) = common_names.first() else {
        return Ok((None, subject_der));
    };
    ensure!(
        common_names.len() == 1,
        "private_acme_finalize_csr_common_name_ambiguous"
    );
    if common_name.contains('*') || common_name.parse::<IpAddr>().is_ok() {
        anyhow::bail!("private_acme_finalize_csr_common_name_unsupported");
    }
    Ok((canonical_dns_candidate(common_name), subject_der))
}

fn common_names(subject: &X509Name<'_>) -> Result<Vec<String>> {
    subject
        .iter_common_name()
        .map(|attribute| {
            let value = attribute
                .as_str()
                .map_err(|_| anyhow::anyhow!("private_acme_finalize_csr_common_name_invalid"))?;
            ensure!(
                !value.trim().is_empty() && value.len() <= 253,
                "private_acme_finalize_csr_common_name_invalid"
            );
            Ok(value.to_owned())
        })
        .collect()
}

fn canonical_dns_candidate(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 253 || value != value.trim() {
        return None;
    }
    let valid = value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    valid.then(|| value.to_ascii_lowercase())
}

fn canonical_name_set(names: &[String]) -> Result<BTreeSet<String>> {
    ensure!(
        !names.is_empty() && names.len() <= 100,
        "private_acme_finalize_order_names_invalid"
    );
    let mut canonical = BTreeSet::new();
    for name in names {
        ensure!(
            !name.contains('*') && canonical_dns_candidate(name).as_deref() == Some(name),
            "private_acme_finalize_order_names_invalid"
        );
        ensure!(
            canonical.insert(name.clone()),
            "private_acme_finalize_order_names_duplicate"
        );
    }
    Ok(canonical)
}
