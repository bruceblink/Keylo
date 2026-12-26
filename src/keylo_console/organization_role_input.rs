//! Parse and canonicalize role changes before opening the write transaction.

use super::operations::valid_operation_key;
use axum::http::{header, HeaderMap};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceRoles {
    role_ids: Vec<String>,
}

impl ReplaceRoles {
    pub fn normalize(mut self) -> Option<Vec<String>> {
        if self
            .role_ids
            .iter()
            .any(|id| id.is_empty() || id.contains('\0'))
        {
            return None;
        }
        self.role_ids.sort();
        if self.role_ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
        Some(self.role_ids)
    }
}

fn single_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(Some(value.into()))
}

pub(super) fn strong_version(headers: &HeaderMap) -> Result<Option<String>, ()> {
    let Some(value) = single_header(headers, header::IF_MATCH.as_str())? else {
        return Ok(None);
    };
    let bytes = value.as_bytes();
    if bytes.len() != 66
        || bytes[0] != b'"'
        || bytes[65] != b'"'
        || !bytes[1..65]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(());
    }
    Ok(Some(value))
}

pub(super) fn operation_key(headers: &HeaderMap) -> Result<String, ()> {
    single_header(headers, "idempotency-key")?
        .filter(|value| valid_operation_key(value))
        .ok_or(())
}

pub(super) fn step_up_proof(headers: &HeaderMap) -> Result<Option<String>, ()> {
    let proof = single_header(headers, "x-step-up-proof")?;
    if proof.as_ref().is_some_and(|value| {
        value.is_empty()
            || value.len() > 256
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }) {
        return Err(());
    }
    Ok(proof)
}

/// The digest covers the action, resource, original version and sorted role set.
pub(super) fn fingerprint(
    organization: &str,
    member: &str,
    version: &str,
    roles: &[String],
) -> String {
    let data = serde_json::to_vec(&("member.roles.replace", organization, member, version, roles))
        .expect("string fields serialize");
    hex::encode(Sha256::digest(data))
}
