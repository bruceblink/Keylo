use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Public metadata for a registered Passkey. The public key itself is never
/// returned by the account API.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub last_used_at: Option<NaiveDateTime>,
}

#[derive(Debug, Deserialize)]
pub struct CompletePasskeyRegistrationRequest {
    pub challenge_id: String,
    pub credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CompletePasskeyAuthenticationRequest {
    pub challenge_id: String,
    pub credential: webauthn_rs::prelude::PublicKeyCredential,
}

#[derive(Debug, Deserialize)]
pub struct DeletePasskeyRequest {
    pub expected_version: Option<i64>,
}

pub const PASSKEY_CHALLENGE_TTL_SECONDS: i64 = 300;

#[cfg(test)]
mod tests {
    use super::PASSKEY_CHALLENGE_TTL_SECONDS;

    #[test]
    fn challenge_ttl_is_bounded_for_replay_protection() {
        assert!((60..=600).contains(&PASSKEY_CHALLENGE_TTL_SECONDS));
    }
}
