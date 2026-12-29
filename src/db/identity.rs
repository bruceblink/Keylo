use anyhow::Result;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    IdentitySource, LinkedOidcIdentitySource, OidcIdentitySourceLink,
    IDENTITY_SOURCE_ORGANIZATION_STRATEGY_FIXED, IDENTITY_SOURCE_ORGANIZATION_STRATEGY_NONE,
    IDENTITY_SOURCE_USER_CLASS_EXTERNAL_CUSTOMER, IDENTITY_SOURCE_USER_CLASS_INTERNAL_EMPLOYEE,
};

pub struct CreateIdentitySourceParams<'a> {
    pub name: &'a str,
    pub source_type: &'a str,
    pub display_name: &'a str,
    pub description: Option<&'a str>,
    pub config: &'a Value,
    pub claim_mapping: &'a Value,
    pub jit_enabled: bool,
    pub auto_link_enabled: bool,
    pub active: bool,
    pub allowed_user_class: &'a str,
    pub organization_strategy: &'a str,
    pub organization_id: Option<&'a str>,
}

pub struct UpdateIdentitySourceParams<'a> {
    pub id: &'a str,
    pub display_name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub config: Option<&'a Value>,
    pub claim_mapping: Option<&'a Value>,
    pub jit_enabled: Option<bool>,
    pub auto_link_enabled: Option<bool>,
    pub active: Option<bool>,
    pub allowed_user_class: Option<&'a str>,
    pub organization_strategy: Option<&'a str>,
    pub organization_id: Option<&'a str>,
}

/// Audit and session-revocation metadata for one external identity unlink.
#[derive(Debug, Clone, Copy)]
pub struct ExternalIdentityUnlinkAudit<'a> {
    pub revoke_reason: &'a str,
    pub audit_event: &'a str,
    pub audit_actor: Option<&'a str>,
    pub audit_detail: Option<&'a str>,
}

pub(crate) mod invalidation;
mod links;
mod membership;
mod scope;
mod sources;

pub use links::*;
pub use membership::*;
use scope::{
    begin_identity_scope_transaction, begin_identity_source_public_scope_transaction,
    begin_user_identity_scope_transaction, validate_fixed_organization,
};
pub use scope::{
    get_active_identity_source_by_name, get_active_identity_source_by_name_public,
    get_identity_source_for_public_callback,
};
pub use sources::*;
