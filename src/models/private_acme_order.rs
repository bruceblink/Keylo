use chrono::NaiveDateTime;
use serde::Serialize;
use serde_json::Value;
use sqlx::FromRow;

pub const PRIVATE_ACME_ORDER_STATUS_PENDING: &str = "pending";
pub const PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING: &str = "pending";

/// One explicit, time-bounded DNS permission for an ACME account.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeDnsGrant {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub dns_name: String,
    pub approval_reference: String,
    pub approved_by: String,
    pub approved_at: NaiveDateTime,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreatePrivateAcmeDnsGrantParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub profile_id: &'a str,
    pub profile_version: i64,
    pub issuer_provider_id: &'a str,
    pub dns_name: &'a str,
    pub approval_reference: &'a str,
    pub approved_by: &'a str,
    pub expires_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeOrder {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub request_digest: String,
    pub idempotency_key: String,
    pub names_snapshot: Value,
    pub status: String,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeOrderName {
    pub order_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub grant_id: String,
    pub dns_name: String,
    pub authorization_status: String,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrivateAcmeOrderSnapshot {
    pub order: PrivateAcmeOrder,
    pub names: Vec<PrivateAcmeOrderName>,
}

#[derive(Clone, Copy)]
pub struct PrivateAcmeRequestedName<'a> {
    pub dns_name: &'a str,
    pub grant_id: &'a str,
}

#[derive(Clone, Copy)]
pub struct CreatePrivateAcmeOrderParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub idempotency_key: &'a str,
    pub names: &'a [PrivateAcmeRequestedName<'a>],
}
