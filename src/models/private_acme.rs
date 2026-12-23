use chrono::NaiveDateTime;
use serde::Serialize;
use serde_json::Value;
use sqlx::FromRow;

pub const PRIVATE_ACME_ACCOUNT_STATUS_VALID: &str = "valid";
pub const PRIVATE_ACME_ACCOUNT_STATUS_DEACTIVATED: &str = "deactivated";

/// Public ACME account state. The record contains no account private key.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeAccount {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub key_thumbprint: String,
    pub public_jwk: Value,
    pub contacts: Value,
    pub terms_of_service_agreed: bool,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct RegisterPrivateAcmeAccountParams<'a> {
    pub trust_domain_id: &'a str,
    pub public_jwk: &'a jsonwebtoken::jwk::Jwk,
    pub contacts: &'a [String],
    pub terms_of_service_agreed: bool,
}

#[derive(Clone, Copy)]
pub struct UpdatePrivateAcmeAccountParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub contacts: Option<&'a [String]>,
    pub deactivate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateAcmeNonceConsumeResult {
    Consumed,
    AlreadyUsed,
    Expired,
    NotFound,
}
