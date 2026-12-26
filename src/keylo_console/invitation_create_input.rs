//! Normalize invitation recipients and bind requests to their canonical content.

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InvitationRequest {
    pub recipient: String,
}

impl InvitationRequest {
    pub fn normalize(self) -> Option<String> {
        let recipient = self.recipient.trim().to_ascii_lowercase();
        if recipient.len() > 254 || !recipient.is_ascii() {
            return None;
        }
        let (local, domain) = recipient.split_once('@')?;
        let local_valid = !local.is_empty()
            && local.len() <= 64
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b));
        let labels: Vec<_> = domain.split('.').collect();
        let domain_valid = labels.len() >= 2
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        (local_valid && domain_valid).then_some(recipient)
    }
}

/// The same canonical digest binds the receipt and the step-up proof.
pub(super) fn fingerprint(organization: &str, recipient: &str) -> String {
    let bytes = serde_json::to_vec(&("invitation.create", organization, recipient))
        .expect("string fields serialize");
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "invitation_create_input_tests.rs"]
mod tests;
