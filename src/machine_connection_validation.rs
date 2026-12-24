//! Validation of identifiers and certificate fingerprints used by the registry.

use super::MachineConnectionError;

pub(super) fn normalize_identifier(
    value: String,
    field: &'static str,
) -> Result<String, MachineConnectionError> {
    let value = value.trim().to_owned();
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(MachineConnectionError::InvalidIdentifier(field));
    }
    Ok(value)
}

pub(super) fn certificate_fingerprint(value: String) -> Result<String, MachineConnectionError> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MachineConnectionError::InvalidCertificateFingerprint);
    }
    Ok(value)
}
