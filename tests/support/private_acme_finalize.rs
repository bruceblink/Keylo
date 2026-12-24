use anyhow::Result;
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P384_SHA384};

/// Generate the same empty-subject P-384 CSR shape used by instant-acme 0.8.6.
/// The key stays in memory and the helper returns only public CSR DER.
pub(crate) fn instant_acme_shape_csr(names: Vec<String>) -> Result<Vec<u8>> {
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = DistinguishedName::new();
    csr_from_params(params)
}

pub(crate) fn csr_from_params(params: CertificateParams) -> Result<Vec<u8>> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    Ok(params.serialize_request(&key)?.der().to_vec())
}
