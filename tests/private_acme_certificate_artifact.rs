//! Real OpenSSL signatures over instant-acme-shaped public CSRs.

#![cfg(unix)]

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_certificate_openssl.rs"]
mod openssl_support;

use anyhow::{Context, Result};
use keylo::{
    private_acme_certificate::{
        verify_acme_certificate_artifact, ACME_CERTIFICATE_CHAIN_MEDIA_TYPE,
    },
    private_acme_finalize::verify_acme_finalize_csr,
};
use rcgen::{CertificateParams, DistinguishedName, DnType};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sha2::{Digest, Sha256};

const EXTENSIONS: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=critical,DNS:api.example.test,DNS:www.example.test\n";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn signed_leaf_is_bound_to_request_and_encoded_leaf_first() -> Result<()> {
    let ca = openssl_support::TestCa::new()?;
    let names = vec!["api.example.test".to_owned(), "www.example.test".to_owned()];
    let csr = finalize_support::instant_acme_shape_csr(names.clone())?;
    let verified = verify_acme_finalize_csr(&csr)?;
    assert!(verified.request().subject().is_empty());
    let chain = ca.sign(&csr, EXTENSIONS, "1")?;
    let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let artifact = verify_acme_certificate_artifact(
        &slices,
        &digest(&chain[0]),
        &digest(&chain[2]),
        &verified,
        &names,
    )?;
    assert_eq!(artifact.content_type(), ACME_CERTIFICATE_CHAIN_MEDIA_TYPE);
    let pem = artifact.chain_pem();
    let certificates = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    assert_eq!(certificates.len(), 3);
    for (certificate, der) in certificates.iter().zip(chain.iter().rev()) {
        assert_eq!(certificate.as_ref(), der);
    }
    ca.verify_pem(pem)?;
    assert!(verify_acme_certificate_artifact(
        &slices,
        &"00".repeat(32),
        &digest(&chain[2]),
        &verified,
        &names,
    )
    .is_err());
    assert!(verify_acme_certificate_artifact(
        &slices,
        &digest(&chain[0]),
        &"00".repeat(32),
        &verified,
        &names,
    )
    .is_err());
    let other_csr = finalize_support::instant_acme_shape_csr(names.clone())?;
    let other = verify_acme_finalize_csr(&other_csr)?;
    assert!(verify_acme_certificate_artifact(
        &slices,
        &digest(&chain[0]),
        &digest(&chain[2]),
        &other,
        &names,
    )
    .is_err());
    let mut damaged = chain.clone();
    *damaged[2].last_mut().expect("leaf signature") ^= 1;
    let damaged_slices: Vec<&[u8]> = damaged.iter().map(Vec::as_slice).collect();
    let error = verify_acme_certificate_artifact(
        &damaged_slices,
        &digest(&damaged[0]),
        &digest(&damaged[2]),
        &verified,
        &names,
    )
    .expect_err("a damaged issuer signature must be rejected");
    assert_eq!(error.to_string(), "private_acme_certificate_signature");
    Ok(())
}

#[test]
fn rejects_wrong_san_criticality_usage_and_expiry() -> Result<()> {
    let ca = openssl_support::TestCa::new()?;
    let names = vec!["api.example.test".to_owned(), "www.example.test".to_owned()];
    let csr = finalize_support::instant_acme_shape_csr(names.clone())?;
    let verified = verify_acme_finalize_csr(&csr)?;
    let variants = [
        (
            EXTENSIONS.replace("www.example.test", "wrong.example.test"),
            "1",
        ),
        (
            EXTENSIONS.replace(
                "DNS:www.example.test",
                "DNS:www.example.test,DNS:extra.example.test",
            ),
            "1",
        ),
        (
            EXTENSIONS.replace("DNS:www.example.test", "DNS:www.example.test,IP:192.0.2.1"),
            "1",
        ),
        (
            EXTENSIONS.replace("DNS:www.example.test", "DNS:*.example.test"),
            "1",
        ),
        (
            EXTENSIONS.replace(
                "DNS:www.example.test",
                "DNS:api.example.test,DNS:www.example.test",
            ),
            "1",
        ),
        (
            EXTENSIONS.replace("subjectAltName=critical,", "subjectAltName="),
            "1",
        ),
        (EXTENSIONS.replace("serverAuth", "clientAuth"), "1"),
        (EXTENSIONS.replace("digitalSignature", "keyCertSign"), "1"),
        (EXTENSIONS.replace("CA:FALSE", "CA:TRUE"), "1"),
        (EXTENSIONS.to_owned(), "-1"),
    ];
    for (index, (extensions, days)) in variants.into_iter().enumerate() {
        let chain = ca
            .sign(&csr, &extensions, days)
            .with_context(|| format!("variant {index}"))?;
        let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        assert!(
            verify_acme_certificate_artifact(
                &slices,
                &digest(&chain[0]),
                &digest(&chain[2]),
                &verified,
                &names,
            )
            .is_err(),
            "unexpectedly accepted {extensions} days={days}"
        );
    }
    Ok(())
}

#[test]
fn accepts_direct_and_multiple_issuers_and_nonempty_subject() -> Result<()> {
    let ca = openssl_support::TestCa::new()?;
    let names = vec!["api.example.test".to_owned(), "www.example.test".to_owned()];
    let key = finalize_support::p384_key()?;
    let mut params = CertificateParams::new(names.clone())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "api.example.test");
    let csr = finalize_support::csr_from_params_with_key(params.clone(), &key)?;
    let verified = verify_acme_finalize_csr(&csr)?;
    let extensions = EXTENSIONS.replace("subjectAltName=critical,", "subjectAltName=");
    let direct = ca.sign_direct(&csr, &extensions)?;
    let deep = ca.sign_with_subissuer(&csr, &extensions)?;
    for chain in [direct, deep] {
        let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let artifact = verify_acme_certificate_artifact(
            &slices,
            &digest(&chain[0]),
            &digest(chain.last().expect("leaf")),
            &verified,
            &names,
        )?;
        let encoded =
            CertificateDer::pem_slice_iter(artifact.chain_pem()).collect::<Result<Vec<_>, _>>()?;
        assert_eq!(encoded.len(), chain.len());
        for (certificate, der) in encoded.iter().zip(chain.iter().rev()) {
            assert_eq!(certificate.as_ref(), der);
        }
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "www.example.test");
        let other_csr = finalize_support::csr_from_params_with_key(params.clone(), &key)?;
        let other = verify_acme_finalize_csr(&other_csr)?;
        let error = verify_acme_certificate_artifact(
            &slices,
            &digest(&chain[0]),
            &digest(chain.last().expect("leaf")),
            &other,
            &names,
        )
        .expect_err("a different subject must be rejected");
        assert_eq!(
            error.to_string(),
            "private_acme_certificate_subject_mismatch"
        );
    }
    Ok(())
}
