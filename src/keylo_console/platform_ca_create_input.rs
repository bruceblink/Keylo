//! Validate platform CA creation inputs before authorizing the operation.

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateDomain {
    pub name: String,
}

impl CreateDomain {
    pub fn validate(mut self) -> Option<Self> {
        if self.name.chars().any(char::is_control) {
            return None;
        }
        self.name = self.name.trim().to_ascii_lowercase();
        let bytes = self.name.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 253
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || self.name.split('.').any(|label| {
                let b = label.as_bytes();
                b.is_empty()
                    || b.len() > 63
                    || !b[0].is_ascii_alphanumeric()
                    || !b[b.len() - 1].is_ascii_alphanumeric()
            })
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-')
        {
            return None;
        }
        Some(self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateProfile {
    pub trust_domain_id: String,
    pub name: String,
    pub version: String,
    pub profile_type: String,
}

impl CreateProfile {
    pub fn validate(mut self) -> Option<Self> {
        if self.name.chars().any(char::is_control)
            || self.trust_domain_id.chars().any(char::is_control)
        {
            return None;
        }
        self.name = self.name.trim().to_owned();
        self.trust_domain_id = self.trust_domain_id.trim().to_owned();
        let version = self.version.parse::<i64>().ok()?;
        if self.name.is_empty()
            || self.name.len() > 255
            || self.trust_domain_id.is_empty()
            || self.trust_domain_id.len() > 255
            || version <= 0
            || version.to_string() != self.version
            || !matches!(
                self.profile_type.as_str(),
                "server" | "client" | "machine" | "intermediate"
            )
        {
            return None;
        }
        Some(self)
    }

    pub fn version_number(&self) -> i64 {
        self.version.parse().expect("validated profile version")
    }
}

pub(super) enum CreateResource {
    Domain(CreateDomain),
    Profile(CreateProfile),
}

impl CreateResource {
    pub fn permission(&self) -> &'static str {
        match self {
            Self::Domain(_) => "platform.private_ca.trust_domains.write",
            Self::Profile(_) => "platform.private_ca.profiles.write",
        }
    }

    pub fn action(&self) -> &'static str {
        match self {
            Self::Domain(_) => "trust_domain.create",
            Self::Profile(_) => "certificate_profile.create",
        }
    }

    pub fn target(&self) -> &str {
        match self {
            Self::Domain(domain) => &domain.name,
            Self::Profile(profile) => &profile.trust_domain_id,
        }
    }

    pub fn fingerprint(&self) -> String {
        let bytes = match self {
            Self::Domain(d) => serde_json::to_vec(&(self.action(), &d.name)),
            Self::Profile(p) => serde_json::to_vec(&(
                self.action(),
                &p.trust_domain_id,
                &p.name,
                &p.version,
                &p.profile_type,
            )),
        }
        .expect("platform CA creation serializes");
        hex::encode(Sha256::digest(bytes))
    }
}

#[cfg(test)]
#[path = "platform_ca_create_input_tests.rs"]
mod tests;
