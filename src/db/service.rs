//! Compatibility facade for service-client database operations.
//!
//! The implementation lives in [`service_client`] so service-client storage,
//! token policy reads and organization-scoped management stay in one module
//! without growing this compatibility path. Existing callers can continue to
//! use both `crate::db::service::*` and the root `crate::db::*` exports.

pub use crate::db::service_client::*;
pub use crate::db::service_client_admin::*;
