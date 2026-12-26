//! Bind the operator's CSR and the returned public chain to the configured DNS names.

use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    RootCertStore,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use super::{config::Config, store};

pub(super) struct Request {
    pub der: Vec<u8>,
    pub sha256: String,
    public_key_sha256: String,
}

/// Re-encode only certificate objects. Ignore any other PEM blocks returned
/// by a provider so private material can never be written to the public output.
pub(super) fn public_pem(pem: &str) -> Result<String> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    ensure!(
        !certs.is_empty() && certs.len() <= 10,
        "invalid ACME certificate chain length"
    );
    let mut result = String::new();
    for cert in certs {
        result.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = STANDARD.encode(cert.as_ref());
        for line in encoded.as_bytes().chunks(64) {
            result.push_str(std::str::from_utf8(line)?);
            result.push('\n');
        }
        result.push_str("-----END CERTIFICATE-----\n");
    }
    Ok(result)
}

pub(super) fn request(config: &Config) -> Result<Request> {
    let der = store::read_bounded(&config.csr_der, 64 * 1024)?;
    let (verified, extensions) = crate::private_ca_csr::verify_csr_and_extract_extensions(&der)
        .context("external ACME CSR signature or structure is invalid")?;
    let mut names = extensions.dns_names;
    names.sort();
    ensure!(
        names == config.dns_names
            && extensions.ip_addresses.is_empty()
            && extensions.uri_sans.is_empty(),
        "CSR SANs must match the configured DNS names exactly"
    );
    ensure!(
        !extensions.basic_constraints.is_some_and(|c| c.is_ca),
        "CA requests are not supported"
    );
    Ok(Request {
        der,
        sha256: verified.request_sha256,
        public_key_sha256: verified.public_key_sha256,
    })
}

/// Validate the chain using the public roots or the explicitly configured test
/// root. The leaf must have exactly the requested DNS SANs and CSR public key.
pub(super) fn chain(config: &Config, request: &Request, pem: &str) -> Result<i64> {
    chain_at(config, request, pem, UnixTime::now())
}

/// Verify a recovered order at a time when its certificate was valid. An
/// expired chain is suitable only for identifying that order, never for output.
pub(super) fn recovered_chain(
    config: &Config,
    request: &Request,
    pem: &str,
    now: i64,
) -> Result<(i64, i64)> {
    ensure!(
        pem.len() <= 1024 * 1024,
        "ACME certificate chain exceeds size limit"
    );
    let leaf = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .context("ACME certificate chain is empty")??;
    let (_, cert) = X509Certificate::from_der(leaf.as_ref()).context("invalid ACME leaf")?;
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    ensure!(
        start > 0 && start <= now && end > start + 1,
        "invalid ACME leaf validity"
    );
    let checked_at = if now >= end { start + 1 } else { now };
    let expiry = chain_at(
        config,
        request,
        pem,
        UnixTime::since_unix_epoch(Duration::from_secs(checked_at as u64)),
    )?;
    Ok((expiry, start))
}

/// Check a previously issued chain at its recorded validation time when
/// migrating a completed order. This does not make the chain valid today.
pub(super) fn chain_at(
    config: &Config,
    request: &Request,
    pem: &str,
    time: UnixTime,
) -> Result<i64> {
    ensure!(
        pem.len() <= 1024 * 1024,
        "ACME certificate chain exceeds size limit"
    );
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("invalid ACME certificate chain PEM")?;
    ensure!(
        !certs.is_empty() && certs.len() <= 10,
        "invalid ACME certificate chain length"
    );
    let (_, cert) = X509Certificate::from_der(certs[0].as_ref()).context("invalid ACME leaf")?;
    let san = cert
        .subject_alternative_name()
        .context("invalid ACME leaf SAN")?
        .context("ACME leaf has no SAN")?;
    let mut names = Vec::new();
    for name in &san.value.general_names {
        let GeneralName::DNSName(name) = name else {
            anyhow::bail!("unexpected ACME leaf SAN type")
        };
        names.push((*name).to_owned());
    }
    names.sort();
    ensure!(
        names == config.dns_names,
        "ACME leaf DNS names do not match the request"
    );
    ensure!(
        hex::encode(Sha256::digest(cert.public_key().raw)) == request.public_key_sha256,
        "ACME leaf public key does not match the CSR"
    );

    let mut roots = RootCertStore::empty();
    if let Some(path) = &config.issuer_ca_pem {
        let root = store::read_bounded(path, 64 * 1024)?;
        let root = CertificateDer::from_pem_slice(&root).context("invalid ACME issuer root")?;
        roots
            .add(root)
            .context("invalid ACME issuer trust anchor")?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let leaf = ParsedCertificate::try_from(&certs[0]).context("invalid ACME leaf")?;
    let provider = rustls::crypto::ring::default_provider();
    verify_server_cert_signed_by_trust_anchor(
        &leaf,
        &roots,
        &certs[1..],
        time,
        provider.signature_verification_algorithms.all,
    )
    .context("ACME certificate chain is not trusted")?;
    for name in &config.dns_names {
        verify_server_name(&leaf, &ServerName::try_from(name.clone())?)
            .context("ACME leaf name verification failed")?;
    }
    Ok(cert.validity().not_after.timestamp())
}
